"""
Tool Registry Upload & Management Client (`tool_registry_client.py`).

Provides:
1. `ToolRegistryClient` & `upload_tools(...)`: Upload, list, retrieve, and delete tool
   definitions in **Redis** (`redis` / `valkey`), **Google Cloud Firestore** (`firestore`),
   **MongoDB** (`mongo` / `mongodb`), or **PostgreSQL** (`postgre` / `postgres` / `postgresql`,
   with optional `pgvector` embeddings).
2. Tool definition schema normalization & error resolution:
   - `identity.tags`: Normalized comma-separated string (`"tag1,tag2"`).
   - `errors`: Declarative HTTP status code / API error code -> description mapping on tool
     definitions, resolved at runtime by `execute` / `execute_from_config` / `call_from_config`
     so callers receive structured error descriptions whenever an execution fails.
3. CLI (`python3 tool_registry_client.py upload|list|get|delete ...`).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
from http import HTTPStatus
import json
import logging
import math
import os
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union
import urllib.parse

try:
    from tls_utils import (
        _env_truthy,
        enrich_mongo_tls_uri,
        enrich_postgres_tls_dsn,
        enrich_redis_tls_url,
        resolve_ca_certs_path,
        resolve_client_cert_pair,
    )
except ImportError:
    from .tls_utils import (
        _env_truthy,
        enrich_mongo_tls_uri,
        enrich_postgres_tls_dsn,
        enrich_redis_tls_url,
        resolve_ca_certs_path,
        resolve_client_cert_pair,
    )

logger = logging.getLogger("secure-mcp.tool_registry_client")

BACKEND_ALIASES: Dict[str, str] = {
    "redis": "redis",
    "valkey": "redis",
    "firestore": "firestore",
    "gcp_firestore": "firestore",
    "google_firestore": "firestore",
    "mongo": "mongodb",
    "mongodb": "mongodb",
    "postgre": "postgres",
    "postgres": "postgres",
    "postgresql": "postgres",
    "pg": "postgres",
}

STANDARD_HTTP_ERROR_DESCRIPTIONS: Dict[str, str] = {
    "400": "Bad request: invalid or malformed input parameters.",
    "401": "Unauthorized: authentication credentials are missing, invalid, or expired.",
    "403": "Forbidden: insufficient permissions to access the requested resource.",
    "404": "Not found: the requested resource does not exist.",
    "409": "Conflict: request conflicts with the current state of the target resource.",
    "422": "Unprocessable entity: semantic validation failed on request payload.",
    "429": "Too many requests: upstream or gateway rate limit exceeded.",
    "500": "Internal server error: upstream API encountered an unexpected failure.",
    "502": "Bad gateway: upstream API returned an invalid response.",
    "503": "Service unavailable: upstream API is temporarily unavailable.",
    "504": "Gateway timeout: upstream API did not respond in time.",
}

_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PLACEHOLDER_RE = re.compile(r"\{+([A-Za-z0-9_.-]+)\}+")

IDENTITY_COLUMNS: Tuple[str, ...] = (
    "name",
    "description",
    "version",
    "tags",
    "group",
    "category",
    "author",
    "editor",
)

BLOCK_COLUMNS: Tuple[str, ...] = (
    "identity",
    "connection",
    "data",
    "schema_control",
    "errors",
    "throttling",
    "rate_limiting",
    "annotations",
    "idempotency",
)


def _validate_column_or_block(name: str) -> str:
    """Validates and quotes column or block names for safe SQL queries."""
    clean = str(name or "").strip().lower()
    if clean == "group":
        return '"group"'
    if not _SQL_IDENT_RE.match(clean):
        raise ValueError(f"Invalid column or block identifier: '{name}'.")
    return clean


def _parse_json_or_val(val: Any) -> Any:
    """Safely deserializes a JSON string or returns the value if already parsed."""
    if val is None:
        return None
    if isinstance(val, (dict, list)):
        return val
    if isinstance(val, str):
        trimmed = val.strip()
        if (trimmed.startswith("{") and trimmed.endswith("}")) or (
            trimmed.startswith("[") and trimmed.endswith("]")
        ):
            try:
                return json.loads(trimmed)
            except Exception:
                pass
    return val


def compute_semantic_embedding(text: str, dimensions: int = 1536) -> List[float]:
    """
    Computes a deterministic, unit-normalized dense feature embedding (default 1536 dims).
    Uses token n-grams and character n-grams with signed hashing to capture
    semantic, syntactic, and morphological similarities without external API calls.
    Guarantees non-empty embeddings across all environments.
    """
    vec = [0.0] * dimensions
    cleaned = re.sub(r"[^a-zA-Z0-9_\s]", " ", str(text or "").lower()).strip()
    tokens = [t for t in cleaned.split() if t]
    if not tokens:
        return vec

    ngrams = list(tokens)
    for i in range(len(tokens) - 1):
        ngrams.append(tokens[i] + "_" + tokens[i + 1])
    for token in tokens:
        if len(token) >= 3:
            for n in (3, 4):
                for i in range(len(token) - n + 1):
                    ngrams.append(token[i : i + n])

    counts: Dict[str, int] = {}
    for g in ngrams:
        counts[g] = counts.get(g, 0) + 1

    for g, cnt in counts.items():
        weight = 1.0 + math.log(cnt)
        h = int(hashlib.sha256(g.encode("utf-8")).hexdigest(), 16)
        idx = h % dimensions
        sign = 1.0 if ((h >> 32) & 1) == 0 else -1.0
        vec[idx] += sign * weight
        idx2 = (h >> 33) % dimensions
        sign2 = 1.0 if ((h >> 64) & 1) == 0 else -1.0
        vec[idx2] += sign2 * weight * 0.5

    norm = math.sqrt(sum(x * x for x in vec))
    if norm > 0.0:
        vec = [round(x / norm, 6) for x in vec]
    return vec


def cosine_similarity(v1: Sequence[float], v2: Sequence[float]) -> float:
    """Calculates cosine similarity between two numeric vectors."""
    if not v1 or not v2 or len(v1) != len(v2):
        return 0.0
    dot = sum(a * b for a, b in zip(v1, v2))
    norm1 = math.sqrt(sum(a * a for a in v1))
    norm2 = math.sqrt(sum(b * b for b in v2))
    if norm1 == 0.0 or norm2 == 0.0:
        return 0.0
    return float(dot / (norm1 * norm2))


def resolve_default_embed_fn(dimensions: int = 1536) -> Callable[[str], List[float]]:
    """
    Resolves an embedding function:
    1. Checks Gemini API (GEMINI_API_KEY / GOOGLE_API_KEY) if google.genai is installed.
    2. Checks OpenAI API (OPENAI_API_KEY) if openai is installed.
    3. Falls back to deterministic semantic feature-hashing embedding (dimensions=1536).
    """
    gemini_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    if gemini_key:
        try:
            from google import genai

            client = genai.Client(api_key=gemini_key)

            def _gemini_embed(text: str) -> List[float]:
                resp = client.models.embed_content(
                    model="text-embedding-004",
                    contents=text,
                )
                if hasattr(resp, "embedding") and hasattr(resp.embedding, "values"):
                    return list(resp.embedding.values)
                if hasattr(resp, "embeddings") and resp.embeddings:
                    return list(resp.embeddings[0].values)
                return compute_semantic_embedding(text, dimensions=dimensions)

            return _gemini_embed
        except Exception:
            pass

    openai_key = os.getenv("OPENAI_API_KEY")
    if openai_key:
        try:
            import openai

            client = openai.OpenAI(api_key=openai_key)

            def _openai_embed(text: str) -> List[float]:
                resp = client.embeddings.create(input=text, model="text-embedding-3-small")
                return list(resp.data[0].embedding)

            return _openai_embed
        except Exception:
            pass

    return lambda text: compute_semantic_embedding(text, dimensions=dimensions)


def normalize_backend_name(backend: str) -> str:
    """Normalizes backend aliases ('redis', 'firestore', 'mongo'/'mongodb', 'postgre'/'postgres')."""
    raw = str(backend or "").strip().lower().replace("-", "_")
    if raw not in BACKEND_ALIASES:
        raise ValueError(
            f"Unsupported target backend '{backend}'. "
            f"Expected one of: 'redis', 'firestore', 'mongo' ('mongodb'), or 'postgre' ('postgres')."
        )
    return BACKEND_ALIASES[raw]


def _validate_sql_identifier(identifier: str, label: str = "SQL identifier") -> str:
    clean = str(identifier or "").strip()
    if not _SQL_IDENT_RE.match(clean):
        raise ValueError(
            f"Unsafe {label} '{identifier}': must match '^[A-Za-z_][A-Za-z0-9_]*$'."
        )
    return clean


def parse_postgres_dsn(dsn: str) -> Optional[Dict[str, Any]]:
    """
    Parses a `postgres://` or `postgresql://` URI into component parameters
    ('user', 'password', 'host', 'port', 'dbname', plus any query options), safely
    handling unencoded special characters (e.g. '@', '#', '/', '%', '?') in credentials.
    Returns None if the input is not a postgres URI.
    """
    trimmed = str(dsn or "").strip()
    lower = trimmed.lower()
    if not (lower.startswith("postgres://") or lower.startswith("postgresql://")):
        return None

    scheme, rest = trimmed.split("://", 1)

    query_str = ""
    if "?" in rest:
        rest, query_str = rest.split("?", 1)

    if "@" in rest:
        userinfo, hostpath = rest.rsplit("@", 1)
        if ":" in userinfo:
            user, password = userinfo.split(":", 1)
        else:
            user, password = userinfo, None
    else:
        user, password = None, None
        hostpath = rest

    if "/" in hostpath:
        hostport, dbname = hostpath.split("/", 1)
    else:
        hostport, dbname = hostpath, ""

    if hostport.startswith("["):
        host, _, rest_hp = hostport[1:].partition("]")
        port = rest_hp[1:] if rest_hp.startswith(":") else None
    elif ":" in hostport:
        host, port = hostport.split(":", 1)
    else:
        host, port = hostport, None

    result: Dict[str, Any] = {}
    if user is not None:
        result["user"] = urllib.parse.unquote(user)
    if password is not None:
        result["password"] = urllib.parse.unquote(password)
    if host:
        result["host"] = host
    if port:
        try:
            result["port"] = int(port)
        except ValueError:
            result["port"] = port
    if dbname:
        result["dbname"] = urllib.parse.unquote(dbname)

    if query_str:
        for k, v in urllib.parse.parse_qsl(query_str, keep_blank_values=True):
            result[k] = v

    return result


# ---------------------------------------------------------------------------
# Tool Tags (`identity.tags` — comma-separated string) & Error Descriptions
# ---------------------------------------------------------------------------


def parse_tags(tags: Any) -> List[str]:
    """Parses a comma-separated string or iterable of strings into a deduplicated list of tags."""
    if tags is None:
        return []
    raw_items: List[str] = []
    if isinstance(tags, str):
        raw_items.extend(tags.split(","))
    elif isinstance(tags, Iterable) and not isinstance(tags, (dict, bytes)):
        for item in tags:
            if item is None:
                continue
            raw_items.extend(str(item).split(","))
    else:
        raw_items.extend(str(tags).split(","))

    seen: set[str] = set()
    cleaned: List[str] = []
    for raw_tag in raw_items:
        tok = raw_tag.strip()
        if not tok:
            continue
        key = tok.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(tok)
    return cleaned


def normalize_tags(
    tags: Any,
    *,
    extra_tags: Any = None,
    default_tags: Any = None,
) -> str:
    """
    Normalizes tool `identity.tags` into a comma-separated string (e.g. `'identities,kyc,read'`).

    - Uses `default_tags` only when `tags` has no entries.
    - Appends `extra_tags` (deduplicated) when provided.
    """
    base = parse_tags(tags)
    if not base and default_tags is not None:
        base = parse_tags(default_tags)
    if extra_tags is not None:
        existing_lower = {t.lower() for t in base}
        for et in parse_tags(extra_tags):
            if et.lower() not in existing_lower:
                existing_lower.add(et.lower())
                base.append(et)
    return ",".join(base)


def normalize_tool_errors(
    errors: Any,
    *,
    default_errors: Optional[Dict[str, Any]] = None,
    include_standard_http_errors: bool = False,
) -> Dict[str, Union[str, Dict[str, Any]]]:
    """
    Normalizes a tool's `errors` definition into a canonical dictionary mapping status codes /
    error codes (as strings, e.g. `'400'`, `'404'`, `'INSUFFICIENT_FUNDS'`, `'default'`) to
    error descriptions (or structured dicts containing `'description'`).
    """
    merged: Dict[str, Union[str, Dict[str, Any]]] = {}

    if include_standard_http_errors:
        merged.update(STANDARD_HTTP_ERROR_DESCRIPTIONS)

    if default_errors:
        merged.update(_coerce_errors_mapping(default_errors))

    merged.update(_coerce_errors_mapping(errors))
    return merged


def _coerce_errors_mapping(raw_errors: Any) -> Dict[str, Union[str, Dict[str, Any]]]:
    if raw_errors is None:
        return {}

    out: Dict[str, Union[str, Dict[str, Any]]] = {}
    if isinstance(raw_errors, dict):
        for raw_key, raw_val in raw_errors.items():
            key = str(raw_key).strip()
            if not key or raw_val is None:
                continue
            if isinstance(raw_val, str):
                out[key] = raw_val.strip()
            elif isinstance(raw_val, dict):
                entry = copy.deepcopy(raw_val)
                desc = (
                    entry.get("description")
                    or entry.get("message")
                    or entry.get("detail")
                    or entry.get("summary")
                )
                entry["description"] = str(desc).strip() if desc is not None else ""
                out[key] = entry
            else:
                out[key] = str(raw_val).strip()
        return out

    if isinstance(raw_errors, list):
        for item in raw_errors:
            if not isinstance(item, dict):
                continue
            key_candidate = (
                item.get("status_code")
                if item.get("status_code") is not None
                else (
                    item.get("status")
                    if item.get("status") is not None
                    else item.get("code")
                )
            )
            if key_candidate is None:
                continue
            key = str(key_candidate).strip()
            if not key:
                continue
            desc = (
                item.get("description")
                or item.get("message")
                or item.get("detail")
                or ""
            )
            extra_keys = {
                k: v
                for k, v in item.items()
                if k not in ("status_code", "status", "description", "message", "detail")
            }
            if extra_keys:
                entry = dict(extra_keys)
                entry["description"] = str(desc).strip()
                out[key] = entry
            else:
                out[key] = str(desc).strip()
        return out

    if isinstance(raw_errors, str) and raw_errors.strip():
        return {"default": raw_errors.strip()}

    raise ValueError(
        f"Invalid tool 'errors' format ({type(raw_errors).__name__}): expected a dict or list of error definitions."
    )


def _interpolate_error_template(template: str, context: Dict[str, Any]) -> str:
    if "{" not in template or not context:
        return template

    def _repl(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in context and context[key] is not None:
            return str(context[key])
        return match.group(0)

    return _PLACEHOLDER_RE.sub(_repl, template)


def _extract_upstream_error_clues(
    response_data: Any,
) -> Tuple[List[str], Optional[str]]:
    """Extracts candidate error codes and human-readable message from an upstream API error payload."""
    codes: List[str] = []
    message: Optional[str] = None

    if isinstance(response_data, dict):
        for code_key in ("error_code", "code", "type", "reason", "status"):
            val = response_data.get(code_key)
            if isinstance(val, (str, int)) and str(val).strip():
                codes.append(str(val).strip())

        err_field = response_data.get("error")
        if isinstance(err_field, dict):
            for nested_code_key in ("code", "error_code", "type", "status"):
                nval = err_field.get(nested_code_key)
                if isinstance(nval, (str, int)) and str(nval).strip():
                    codes.append(str(nval).strip())
            for nested_msg_key in ("message", "description", "detail", "title"):
                nmsg = err_field.get(nested_msg_key)
                if isinstance(nmsg, str) and nmsg.strip():
                    message = nmsg.strip()
                    break
        elif isinstance(err_field, str) and err_field.strip():
            # Could be either a short code (e.g. "invalid_grant") or a message
            codes.append(err_field.strip())
            message = err_field.strip()

        for msg_key in ("error_description", "message", "detail", "title"):
            mval = response_data.get(msg_key)
            if isinstance(mval, str) and mval.strip():
                message = mval.strip()
                break
            if isinstance(mval, list) and mval:
                # e.g. FastAPI / Pydantic validation detail list
                first = mval[0]
                if isinstance(first, dict) and first.get("msg"):
                    message = str(first["msg"]).strip()
                    break
    elif isinstance(response_data, str):
        trimmed = response_data.strip()
        if trimmed and not trimmed.lstrip().startswith("<!DOCTYPE") and len(trimmed) <= 500:
            message = trimmed

    return codes, message


def resolve_tool_execution_error(
    tool_def: Optional[Dict[str, Any]],
    *,
    status_code: int,
    response_data: Any = None,
    transport_error: Optional[str] = None,
    inputs: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Resolves the error description for a failed tool execution using `tool_def['errors']`
    (or `tool_def['data']['errors']`), returning structured error fields (`error`,
    `error_description`, `error_code`, plus optional `error_details` / `api_error`).
    """
    tdef = tool_def if isinstance(tool_def, dict) else {}
    ident = tdef.get("identity") if isinstance(tdef.get("identity"), dict) else {}
    tool_name = str(ident.get("name") or "unnamed_tool")
    raw_errors = (
        tdef.get("errors")
        if tdef.get("errors") is not None
        else (tdef.get("data", {}) or {}).get("errors")
    )
    errors_map = normalize_tool_errors(raw_errors)
    lower_key_lookup = {k.lower(): k for k in errors_map}

    upstream_codes, upstream_msg = _extract_upstream_error_clues(response_data)

    candidate_keys: List[str] = []
    candidate_keys.extend(upstream_codes)

    if transport_error:
        low_err = transport_error.lower()
        if "timeout" in low_err or "timed out" in low_err:
            candidate_keys.extend(["timeout", "504", "network_error"])
        else:
            candidate_keys.extend(["network_error", "connection_error"])

    candidate_keys.append(str(status_code))
    if 400 <= status_code < 500:
        candidate_keys.append("4xx")
    elif 500 <= status_code < 600:
        candidate_keys.append("5xx")
    candidate_keys.append("default")

    matched_key: Optional[str] = None
    matched_entry: Optional[Union[str, Dict[str, Any]]] = None
    for cand in candidate_keys:
        if cand in errors_map:
            matched_key = cand
            matched_entry = errors_map[cand]
            break
        canon = lower_key_lookup.get(cand.lower())
        if canon is not None:
            matched_key = canon
            matched_entry = errors_map[canon]
            break

    interp_ctx: Dict[str, Any] = dict(inputs or {})
    interp_ctx.setdefault("status_code", status_code)
    interp_ctx.setdefault("http_code", status_code)
    interp_ctx.setdefault("tool_name", tool_name)
    if upstream_msg:
        interp_ctx.setdefault("api_error", upstream_msg)

    extra_details: Dict[str, Any] = {}
    resolved_code: Optional[str] = None
    resolved_desc: Optional[str] = None

    if matched_entry is not None:
        if isinstance(matched_entry, dict):
            raw_desc = str(matched_entry.get("description") or "").strip()
            resolved_desc = _interpolate_error_template(raw_desc, interp_ctx) if raw_desc else None
            if matched_entry.get("code"):
                resolved_code = str(matched_entry["code"])
            extra_details = {
                k: v for k, v in matched_entry.items() if k not in ("description",)
            }
        else:
            raw_desc = str(matched_entry).strip()
            resolved_desc = _interpolate_error_template(raw_desc, interp_ctx) if raw_desc else None

        if not resolved_code:
            resolved_code = (
                upstream_codes[0]
                if upstream_codes and matched_key == "default"
                else (matched_key if matched_key and matched_key != "default" else f"HTTP_{status_code}")
            )

    if not resolved_desc:
        if transport_error:
            resolved_desc = transport_error
        elif upstream_msg:
            resolved_desc = upstream_msg
        else:
            try:
                phrase = HTTPStatus(status_code).phrase
                resolved_desc = f"HTTP {status_code} ({phrase}) error executing tool '{tool_name}'."
            except ValueError:
                resolved_desc = f"HTTP {status_code} error executing tool '{tool_name}'."

    if not resolved_code:
        if transport_error:
            resolved_code = (
                "timeout"
                if ("timeout" in transport_error.lower() or "timed out" in transport_error.lower())
                else "network_error"
            )
        elif upstream_codes:
            resolved_code = upstream_codes[0]
        else:
            resolved_code = f"HTTP_{status_code}"

    result: Dict[str, Any] = {
        "error": resolved_desc,
        "error_description": resolved_desc,
        "error_code": resolved_code,
    }
    if extra_details:
        result["error_details"] = extra_details
    if upstream_msg and upstream_msg != resolved_desc:
        result["api_error"] = upstream_msg
    return result


# ---------------------------------------------------------------------------
# Tool Preparation & Extraction
# ---------------------------------------------------------------------------


def prepare_tool_definition(
    tool: Dict[str, Any],
    *,
    default_tags: Any = None,
    extra_tags: Any = None,
    default_errors: Optional[Dict[str, Any]] = None,
    include_standard_http_errors: bool = False,
) -> Dict[str, Any]:
    """
    Validates and normalizes a single tool definition prior to database upload:
    - Ensures `identity.name` and `connection.url` exist.
    - Ensures `identity.tags` is a comma-separated string (`'tag1,tag2'`).
    - Ensures `errors` is a normalized dictionary of error descriptions.
    """
    if not isinstance(tool, dict):
        raise ValueError(f"Tool definition must be a dict, got {type(tool).__name__}.")

    normalized = copy.deepcopy(tool)
    ident = dict(normalized.get("identity") or {})
    conn = dict(normalized.get("connection") or {})
    data = dict(normalized.get("data") or {})

    name = str(ident.get("name") or "").strip()
    if not name:
        raise ValueError("Tool definition is missing required 'identity.name'.")
    url = str(conn.get("url") or "").strip()
    if not url:
        raise ValueError(f"Tool '{name}' is missing required 'connection.url'.")

    ident["name"] = name
    ident["tags"] = normalize_tags(
        ident.get("tags"),
        extra_tags=extra_tags,
        default_tags=default_tags,
    )
    conn["method"] = str(conn.get("method") or "GET").strip().upper()
    conn["url"] = url

    data.setdefault("input", {})
    data.setdefault("output", {"result": "object"})

    raw_errors = normalized.get("errors")
    if raw_errors is None and "errors" in data:
        raw_errors = data.pop("errors")

    normalized["identity"] = ident
    normalized["connection"] = conn
    normalized["data"] = data
    normalized["errors"] = normalize_tool_errors(
        raw_errors,
        default_errors=default_errors,
        include_standard_http_errors=include_standard_http_errors,
    )
    return normalized


def extract_tools_from_source(
    source: Union[Dict[str, Any], Sequence[Dict[str, Any]], str, os.PathLike[str]],
    *,
    deduplicate: bool = True,
) -> List[Dict[str, Any]]:
    """
    Extracts tool dictionaries from a dict (`{'tools': [...]}` or single tool),
    a list of tool dicts, a JSON string, a `.json` file, or a directory of `.json` files.
    """
    raw_tools: List[Dict[str, Any]] = []

    if isinstance(source, os.PathLike):
        source = os.fspath(source)

    if isinstance(source, str):
        trimmed = source.strip()
        if "\n" not in trimmed and os.path.isdir(trimmed):
            for root, dirs, files in os.walk(trimmed):
                dirs.sort()
                for fname in sorted(files):
                    if not fname.endswith(".json"):
                        continue
                    fpath = os.path.join(root, fname)
                    with open(fpath, "r", encoding="utf-8") as fh:
                        file_data = json.load(fh)
                    raw_tools.extend(extract_tools_from_source(file_data, deduplicate=False))
        elif (trimmed.endswith(".json") or "\n" not in trimmed) and os.path.isfile(trimmed):
            with open(trimmed, "r", encoding="utf-8") as fh:
                file_data = json.load(fh)
            raw_tools.extend(extract_tools_from_source(file_data, deduplicate=False))
        else:
            parsed = json.loads(trimmed)
            raw_tools.extend(extract_tools_from_source(parsed, deduplicate=False))
    elif isinstance(source, dict):
        if "tools" in source and isinstance(source["tools"], list):
            raw_tools.extend(t for t in source["tools"] if isinstance(t, dict))
        elif "identity" in source or "connection" in source:
            raw_tools.append(source)
        else:
            raise ValueError(
                "Tool dictionary must either contain a 'tools' list or be a single tool definition with 'identity'/'connection'."
            )
    elif isinstance(source, Sequence):
        for item in source:
            if isinstance(item, dict):
                if "tools" in item and isinstance(item["tools"], list):
                    raw_tools.extend(t for t in item["tools"] if isinstance(t, dict))
                else:
                    raw_tools.append(item)
    else:
        raise ValueError(f"Unsupported tools source type: {type(source).__name__}.")

    if not deduplicate:
        return raw_tools

    seen_names: Dict[str, int] = {}
    deduped: List[Dict[str, Any]] = []
    for tool in raw_tools:
        name = str((tool.get("identity") or {}).get("name") or "").strip()
        if name:
            if name in seen_names:
                # Latest definition wins when deduplicating inline dictionaries/files
                deduped[seen_names[name]] = tool
                continue
            seen_names[name] = len(deduped)
        deduped.append(tool)
    return deduped


def _tool_embedding_text(tool: Dict[str, Any]) -> str:
    """Builds the rich semantic search text used for generating embeddings."""
    ident = tool.get("identity") or {}
    conn = tool.get("connection") or {}
    data = tool.get("data") or {}
    errors = tool.get("errors") or {}
    parts = [
        str(ident.get("name") or ""),
        str(ident.get("description") or ""),
        str(ident.get("category") or ""),
        str(ident.get("group") or ""),
        str(ident.get("tags") or ""),
        str(ident.get("author") or ""),
        str(conn.get("method") or ""),
    ]
    inputs = data.get("input")
    if isinstance(inputs, dict) and inputs:
        parts.append("parameters: " + ", ".join(inputs.keys()))
    if isinstance(errors, dict) and errors:
        err_texts = [
            f"{k}: {v.get('description', '') if isinstance(v, dict) else v}"
            for k, v in errors.items()
        ]
        parts.append(" | ".join(err_texts))
    return " ".join(p for p in parts if p).strip()


# ---------------------------------------------------------------------------
# ToolRegistryClient (Redis, Firestore, MongoDB, PostgreSQL)
# ---------------------------------------------------------------------------


class ToolRegistryClient:
    """
    Client to upload, list, get, and delete tool dictionaries in:
    - `redis` (`valkey`)
    - `firestore`
    - `mongodb` (`mongo`)
    - `postgres` (`postgre` / `postgresql`)

    Storage formats match `ToolRegistry` (`tool_registry.py`) and the `secure-mcp` Helm chart.
    """

    def __init__(
        self,
        backend: str,
        *,
        # Redis options
        redis_client: Any = None,
        redis_url: Optional[str] = None,
        redis_collection: Optional[str] = None,
        redis_mode: str = "hash",
        # Firestore options
        firestore_collection: Any = None,
        firestore_client: Any = None,
        project_id: Optional[str] = None,
        firestore_database: Optional[str] = None,
        firestore_credentials: Any = None,
        # MongoDB options
        mongo_collection: Any = None,
        mongo_client: Any = None,
        mongo_uri: Optional[str] = None,
        mongo_db: Optional[str] = None,
        # Shared collection/table name override
        collection: Optional[str] = None,
        # PostgreSQL options
        postgres_conn: Any = None,
        postgres_dsn: Optional[str] = None,
        postgres_host: Optional[str] = None,
        postgres_port: Optional[Union[int, str]] = None,
        postgres_user: Optional[str] = None,
        postgres_password: Optional[str] = None,
        postgres_dbname: Optional[str] = None,
        postgres_db: Optional[str] = None,
        postgres_sslmode: Optional[str] = None,
        # Direct keyword aliases for PostgreSQL connection
        host: Optional[str] = None,
        port: Optional[Union[int, str]] = None,
        user: Optional[str] = None,
        password: Optional[str] = None,
        dbname: Optional[str] = None,
        database: Optional[str] = None,
        sslmode: Optional[str] = None,
        table: Optional[str] = None,
        embed_fn: Optional[Callable[[str], Sequence[float]]] = None,
        vector_column: Optional[str] = None,
        vector_dimensions: Optional[int] = None,
        # General options
        ensure_schema: bool = True,
        ca_certs: Optional[str] = None,
        **extra_kwargs: Any,
    ) -> None:
        self.backend = normalize_backend_name(backend)
        self.ensure_schema = ensure_schema
        self.ca_certs = ca_certs
        self.vector_column = _validate_sql_identifier(
            vector_column or os.getenv("POSTGRES_VECTOR_COLUMN") or "embedding",
            label="vector column",
        )
        self.vector_dimensions = int(vector_dimensions or 1536)
        self.embed_fn = embed_fn or resolve_default_embed_fn(dimensions=self.vector_dimensions)

        self._owns_connection = False
        self._redis_client: Any = None
        self._firestore_collection: Any = None
        self._firestore_client: Any = None
        self._mongo_collection: Any = None
        self._mongo_client: Any = None
        self._postgres_conn: Any = None

        self.redis_mode = redis_mode.strip().lower()
        if self.redis_mode not in ("hash", "json", "string"):
            raise ValueError("redis_mode must be 'hash' or 'json' ('string').")

        if self.backend == "redis":
            self.collection_name = (
                collection
                or redis_collection
                or os.getenv("REDIS_COLLECTION")
                or "tools"
            )
            if redis_client is not None:
                self._redis_client = redis_client
            else:
                import redis

                raw_url = redis_url or os.getenv("REDIS_URL") or "redis://localhost:6379/0"
                enriched_url = enrich_redis_tls_url(raw_url, ca_certs=ca_certs)
                self._redis_client = redis.from_url(enriched_url)
                self._owns_connection = True

        elif self.backend == "firestore":
            self.collection_name = (
                (collection if isinstance(collection, str) else None)
                or (firestore_collection if isinstance(firestore_collection, str) else None)
                or os.getenv("FIRESTORE_COLLECTION")
                or "tools"
            )
            if firestore_collection is not None and not isinstance(firestore_collection, str):
                self._firestore_collection = firestore_collection
            elif collection is not None and not isinstance(collection, str):
                self._firestore_collection = collection
            elif firestore_client is not None:
                self._firestore_client = firestore_client
                self._firestore_collection = firestore_client.collection(self.collection_name)
            else:
                from google.cloud import firestore

                eff_project = project_id or os.getenv("GOOGLE_CLOUD_PROJECT")
                fs_kwargs: Dict[str, Any] = {}
                if eff_project:
                    fs_kwargs["project"] = eff_project
                if firestore_database:
                    fs_kwargs["database"] = firestore_database
                if firestore_credentials is not None:
                    fs_kwargs["credentials"] = firestore_credentials
                self._firestore_client = firestore.Client(**fs_kwargs)
                self._firestore_collection = self._firestore_client.collection(self.collection_name)
                self._owns_connection = True

        elif self.backend == "mongodb":
            self.collection_name = (
                (collection if isinstance(collection, str) else None)
                or (mongo_collection if isinstance(mongo_collection, str) else None)
                or os.getenv("MONGO_COLLECTION")
                or "tools"
            )
            self.mongo_db_name = mongo_db or os.getenv("MONGO_DB") or "mcp"
            if mongo_collection is not None and not isinstance(mongo_collection, str):
                self._mongo_collection = mongo_collection
            elif collection is not None and not isinstance(collection, str):
                self._mongo_collection = collection
            elif mongo_client is not None:
                self._mongo_client = mongo_client
                self._mongo_collection = mongo_client[self.mongo_db_name][self.collection_name]
            else:
                import pymongo

                raw_uri = mongo_uri or os.getenv("MONGO_URI") or "mongodb://localhost:27017"
                enriched_uri = enrich_mongo_tls_uri(raw_uri, ca_certs=ca_certs)
                self._mongo_client = pymongo.MongoClient(enriched_uri)
                self._mongo_collection = self._mongo_client[self.mongo_db_name][self.collection_name]
                self._owns_connection = True

        elif self.backend == "postgres":
            self.table_name = _validate_sql_identifier(
                table or collection or os.getenv("POSTGRES_TABLE") or "tools",
                label="PostgreSQL table",
            )
            self.collection_name = self.table_name
            self.vector_column = _validate_sql_identifier(
                vector_column or os.getenv("POSTGRES_VECTOR_COLUMN") or "embedding",
                label="PostgreSQL vector column",
            )
            self.vector_dimensions = int(
                vector_dimensions or self.vector_dimensions or 1536
            )
            if postgres_conn is not None:
                self._postgres_conn = postgres_conn
            else:
                # 1. Resolve explicit arguments / kwargs
                eff_host: Optional[str] = postgres_host or host or extra_kwargs.get("host")
                eff_port: Any = postgres_port or port or extra_kwargs.get("port")
                eff_user: Optional[str] = postgres_user or user or extra_kwargs.get("user")
                eff_password: Optional[str] = (
                    postgres_password
                    if postgres_password is not None
                    else (password if password is not None else extra_kwargs.get("password"))
                )
                eff_dbname: Optional[str] = (
                    postgres_dbname
                    or postgres_db
                    or dbname
                    or database
                    or extra_kwargs.get("dbname")
                    or extra_kwargs.get("database")
                )
                eff_sslmode: Optional[str] = (
                    postgres_sslmode or sslmode or extra_kwargs.get("sslmode")
                )

                # 2. Extract from DSN if provided (safely parsed so special characters in credentials are preserved)
                raw_dsn = (
                    postgres_dsn
                    or os.getenv("POSTGRES_DSN")
                    or os.getenv("DATABASE_URL")
                )
                parsed_dsn = parse_postgres_dsn(raw_dsn) if raw_dsn else None
                if parsed_dsn:
                    if eff_host is None and "host" in parsed_dsn:
                        eff_host = parsed_dsn["host"]
                    if eff_port is None and "port" in parsed_dsn:
                        eff_port = parsed_dsn["port"]
                    if eff_user is None and "user" in parsed_dsn:
                        eff_user = parsed_dsn["user"]
                    if eff_password is None and "password" in parsed_dsn:
                        eff_password = parsed_dsn["password"]
                    if eff_dbname is None and "dbname" in parsed_dsn:
                        eff_dbname = parsed_dsn["dbname"]
                    if eff_sslmode is None and "sslmode" in parsed_dsn:
                        eff_sslmode = parsed_dsn["sslmode"]

                # 3. Fallback to standard libpq / PostgreSQL environment variables
                if eff_host is None:
                    eff_host = os.getenv("PGHOST") or os.getenv("POSTGRES_HOST")
                if eff_port is None:
                    eff_port = os.getenv("PGPORT") or os.getenv("POSTGRES_PORT")
                if eff_user is None:
                    eff_user = os.getenv("PGUSER") or os.getenv("POSTGRES_USER")
                if eff_password is None:
                    eff_password = os.getenv("PGPASSWORD")
                    if eff_password is None:
                        eff_password = os.getenv("POSTGRES_PASSWORD")
                if eff_dbname is None:
                    eff_dbname = (
                        os.getenv("PGDATABASE")
                        or os.getenv("POSTGRES_DB")
                        or os.getenv("POSTGRES_DATABASE")
                    )
                if eff_sslmode is None:
                    eff_sslmode = os.getenv("PGSSLMODE") or os.getenv("POSTGRES_SSLMODE")

                # 4. Resolve TLS certificates and settings
                resolved_ca = resolve_ca_certs_path(ca_certs) or os.getenv("PGSSLROOTCERT")
                cert_pair = resolve_client_cert_pair(
                    os.getenv("TLS_CLIENT_CERT"), os.getenv("TLS_CLIENT_KEY")
                )
                eff_sslrootcert = (
                    resolved_ca
                    or (parsed_dsn.get("sslrootcert") if parsed_dsn else None)
                )
                eff_sslcert = (
                    os.getenv("PGSSLCERT")
                    or (cert_pair[0] if cert_pair else None)
                    or (parsed_dsn.get("sslcert") if parsed_dsn else None)
                )
                eff_sslkey = (
                    os.getenv("PGSSLKEY")
                    or (cert_pair[1] if cert_pair else None)
                    or (parsed_dsn.get("sslkey") if parsed_dsn else None)
                )
                if eff_sslrootcert and not eff_sslmode:
                    eff_sslmode = "require" if _env_truthy(os.getenv("TLS_SKIP_VERIFY")) else "verify-full"

                # 5. Validate that sufficient connection settings are provided
                has_conn_params = any(
                    x is not None
                    for x in (
                        raw_dsn,
                        eff_host,
                        eff_user,
                        eff_dbname,
                        eff_password,
                        os.getenv("PGHOST"),
                        os.getenv("PGDATABASE"),
                        os.getenv("PGUSER"),
                    )
                )
                if not has_conn_params:
                    raise ValueError(
                        "PostgreSQL backend requires connection settings: provide either 'postgres_dsn' "
                        "(or POSTGRES_DSN / DATABASE_URL), or individual connection parameters "
                        "('host', 'user', 'password', 'dbname' / PGHOST, PGUSER, PGPASSWORD, PGDATABASE env vars)."
                    )

                # 6. Build connection keyword arguments
                conn_kwargs: Dict[str, Any] = {}
                if eff_host:
                    conn_kwargs["host"] = eff_host
                if eff_port is not None:
                    try:
                        conn_kwargs["port"] = int(eff_port)
                    except (ValueError, TypeError):
                        conn_kwargs["port"] = eff_port
                if eff_user:
                    conn_kwargs["user"] = eff_user
                if eff_password is not None:
                    conn_kwargs["password"] = eff_password
                if eff_dbname:
                    conn_kwargs["dbname"] = eff_dbname
                if eff_sslmode:
                    conn_kwargs["sslmode"] = eff_sslmode
                if eff_sslrootcert:
                    conn_kwargs["sslrootcert"] = eff_sslrootcert
                if eff_sslcert:
                    conn_kwargs["sslcert"] = eff_sslcert
                if eff_sslkey:
                    conn_kwargs["sslkey"] = eff_sslkey

                # Extra connection options from parsed DSN (e.g. connect_timeout)
                if parsed_dsn:
                    for dk, dv in parsed_dsn.items():
                        if (
                            dk
                            not in (
                                "user",
                                "password",
                                "host",
                                "port",
                                "dbname",
                                "sslmode",
                                "sslrootcert",
                                "sslcert",
                                "sslkey",
                            )
                            and dk not in conn_kwargs
                        ):
                            conn_kwargs[dk] = dv

                # 7. Connect via psycopg (v3) or psycopg2 fallback
                is_key_value_dsn = bool(
                    raw_dsn
                    and not raw_dsn.strip().lower().startswith(("postgres://", "postgresql://"))
                )

                try:
                    import psycopg

                    if is_key_value_dsn:
                        enriched_dsn = enrich_postgres_tls_dsn(raw_dsn, ca_certs=ca_certs)
                        self._postgres_conn = psycopg.connect(conninfo=enriched_dsn, **conn_kwargs)
                    else:
                        self._postgres_conn = psycopg.connect(**conn_kwargs)
                except ImportError:
                    import psycopg2

                    if is_key_value_dsn:
                        enriched_dsn = enrich_postgres_tls_dsn(raw_dsn, ca_certs=ca_certs)
                        self._postgres_conn = psycopg2.connect(enriched_dsn, **conn_kwargs)
                    else:
                        self._postgres_conn = psycopg2.connect(**conn_kwargs)
                self._owns_connection = True

    def __enter__(self) -> "ToolRegistryClient":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Closes any database/cache connection created internally by this client."""
        if not self._owns_connection:
            return
        try:
            if self._redis_client is not None and hasattr(self._redis_client, "close"):
                self._redis_client.close()
            if self._mongo_client is not None and hasattr(self._mongo_client, "close"):
                self._mongo_client.close()
            if self._firestore_client is not None and hasattr(self._firestore_client, "close"):
                self._firestore_client.close()
            if self._postgres_conn is not None and hasattr(self._postgres_conn, "close"):
                self._postgres_conn.close()
        finally:
            self._owns_connection = False

    def _compute_tool_embedding(self, tool: Dict[str, Any]) -> List[float]:
        """Computes or extracts the embedding vector for a tool dictionary."""
        existing = tool.get("embedding")
        if (
            isinstance(existing, list)
            and len(existing) == self.vector_dimensions
            and all(isinstance(x, (int, float)) for x in existing)
        ):
            return [float(x) for x in existing]
        text = _tool_embedding_text(tool)
        embed = self.embed_fn or resolve_default_embed_fn(dimensions=self.vector_dimensions)
        try:
            vec = list(embed(text))
        except Exception:
            vec = compute_semantic_embedding(text, dimensions=self.vector_dimensions)
        if len(vec) != self.vector_dimensions:
            vec = compute_semantic_embedding(text, dimensions=self.vector_dimensions)
        return vec

    def _compute_query_embedding(self, query: str) -> List[float]:
        """Computes the embedding vector for a search query string."""
        embed = self.embed_fn or resolve_default_embed_fn(dimensions=self.vector_dimensions)
        try:
            vec = list(embed(query))
        except Exception:
            vec = compute_semantic_embedding(query, dimensions=self.vector_dimensions)
        if len(vec) != self.vector_dimensions:
            vec = compute_semantic_embedding(query, dimensions=self.vector_dimensions)
        return vec

    # ------------------------------------------------------------------
    # Public CRUD / Upload API
    # ------------------------------------------------------------------

    def upload(
        self,
        tools_source: Union[Dict[str, Any], Sequence[Dict[str, Any]], str, os.PathLike[str]],
        *,
        replace: bool = False,
        default_tags: Any = None,
        extra_tags: Any = None,
        default_errors: Optional[Dict[str, Any]] = None,
        include_standard_http_errors: bool = False,
        deduplicate: bool = True,
    ) -> Dict[str, Any]:
        """
        Validates, normalizes (`identity.tags` + `errors`), computes embeddings,
        and uploads a tool dictionary (single tool, `{'tools': [...]}`, list,
        JSON file, or directory) to the target backend.
        """
        extracted = extract_tools_from_source(tools_source, deduplicate=deduplicate)
        prepared = [
            prepare_tool_definition(
                t,
                default_tags=default_tags,
                extra_tags=extra_tags,
                default_errors=default_errors,
                include_standard_http_errors=include_standard_http_errors,
            )
            for t in extracted
        ]

        # Ensure embeddings are computed for every tool across all backends
        for t in prepared:
            vec = self._compute_tool_embedding(t)
            t["embedding"] = vec

        if self.backend == "redis":
            self._upload_redis(prepared, replace=replace)
        elif self.backend == "firestore":
            self._upload_firestore(prepared, replace=replace)
        elif self.backend == "mongodb":
            self._upload_mongo(prepared, replace=replace)
        elif self.backend == "postgres":
            self._upload_postgres(prepared, replace=replace)

        names = [t["identity"]["name"] for t in prepared]
        self._ensure_tool_policies(names)
        return {
            "success": True,
            "backend": self.backend,
            "collection": self.collection_name,
            "uploaded": len(prepared),
            "tool_names": names,
            "replaced": replace,
        }

    def _ensure_tool_policies(self, names: Sequence[str]) -> None:
        """Sets an associated empty policy item in tool_policies table for newly defined tools."""
        for name in names:
            clean = str(name or "").strip()
            if not clean:
                continue
            empty_policy = {
                "policy_id": f"tpol_{clean}",
                "type": "tool",
                "tool_name": clean,
                "enabled": True,
                "is_empty": True,
            }
            try:
                if self.backend == "redis" and self._redis_client is not None:
                    self._redis_client.hsetnx("tool_policies", clean, json.dumps(empty_policy))
                elif self.backend == "postgres" and self._postgres_conn is not None:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(
                            """
                            CREATE TABLE IF NOT EXISTS tool_policies (
                                tool_name VARCHAR(128) PRIMARY KEY,
                                definition JSONB NOT NULL,
                                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                            );
                            INSERT INTO tool_policies (tool_name, definition)
                            VALUES (%s, %s)
                            ON CONFLICT (tool_name) DO NOTHING;
                            """,
                            (clean, json.dumps(empty_policy)),
                        )
                    self._postgres_conn.commit()
                elif self.backend == "mongodb" and self._mongo_collection is not None:
                    db = self._mongo_collection.database
                    col = db["tool_policies"]
                    col.update_one(
                        {"tool_name": clean},
                        {"$setOnInsert": empty_policy},
                        upsert=True,
                    )
                elif self.backend == "firestore" and self._firestore_client is not None:
                    col = self._firestore_client.collection("tool_policies")
                    doc_ref = col.document(clean)
                    if not doc_ref.get().exists:
                        doc_ref.set(empty_policy)
            except Exception as exc:
                logger.debug("Could not ensure empty tool policy for '%s': %s", clean, exc)

    def upload_tool(
        self,
        tool: Dict[str, Any],
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Uploads a single tool definition dictionary."""
        return self.upload([tool], **kwargs)

    def list_tools(self) -> List[Dict[str, Any]]:
        """Lists all tool definitions currently stored in the target backend."""
        if self.backend == "redis":
            return self._list_redis()
        if self.backend == "firestore":
            return self._list_firestore()
        if self.backend == "mongodb":
            return self._list_mongo()
        if self.backend == "postgres":
            return self._list_postgres()
        raise RuntimeError(f"Unexpected backend: {self.backend}")

    def get_tool(
        self,
        name: str,
        *,
        block: Optional[str] = None,
        blocks: Optional[Sequence[str]] = None,
    ) -> Optional[Any]:
        """
        Retrieves a tool definition by `identity.name`.
        If `block` is specified, returns only that specific block (e.g. `connection`).
        If `blocks` is specified, returns a dictionary containing only those requested blocks.
        """
        target = str(name or "").strip()
        if not target:
            return None

        if self.backend == "postgres":
            if block:
                b_col = _validate_column_or_block(block)
                with self._postgres_conn.cursor() as cur:
                    cur.execute(
                        f"SELECT {b_col} FROM {self.table_name} WHERE name = %s LIMIT 1",
                        (target,),
                    )
                    row = cur.fetchone()
                    if row:
                        return _parse_json_or_val(row[0])
                return None
            elif blocks:
                b_cols = [_validate_column_or_block(b) for b in blocks]
                cols_str = ", ".join(b_cols)
                with self._postgres_conn.cursor() as cur:
                    cur.execute(
                        f"SELECT {cols_str} FROM {self.table_name} WHERE name = %s LIMIT 1",
                        (target,),
                    )
                    row = cur.fetchone()
                    if row:
                        return {b: _parse_json_or_val(row[i]) for i, b in enumerate(blocks)}
                return None
            else:
                with self._postgres_conn.cursor() as cur:
                    cur.execute(
                        f"SELECT definition FROM {self.table_name} WHERE name = %s LIMIT 1",
                        (target,),
                    )
                    row = cur.fetchone()
                    if row:
                        return row[0] if isinstance(row[0], dict) else json.loads(row[0])
                return None

        # Other backends (redis, firestore, mongo)
        full_tool: Optional[Dict[str, Any]] = None
        if self.backend == "redis":
            kind = self._redis_key_type()
            if kind == "hash":
                raw = self._redis_client.hget(self.collection_name, target)
                if raw is not None:
                    full_tool = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
            else:
                for tool in self.list_tools():
                    if (tool.get("identity") or {}).get("name") == target:
                        full_tool = tool
                        break

        elif self.backend == "firestore":
            doc_ref = self._firestore_collection.document(self._firestore_doc_id(target))
            snap = doc_ref.get()
            if getattr(snap, "exists", False):
                data = snap.to_dict() or {}
                if "identity" in data:
                    full_tool = data

        elif self.backend == "mongodb":
            doc = self._mongo_collection.find_one({"identity.name": target})
            if doc is not None:
                clean = dict(doc)
                clean.pop("_id", None)
                full_tool = clean

        if full_tool is None:
            for tool in self.list_tools():
                if (tool.get("identity") or {}).get("name") == target:
                    full_tool = tool
                    break

        if full_tool is None:
            return None

        if block:
            return full_tool.get(block)
        if blocks:
            return {b: full_tool.get(b) for b in blocks}
        return full_tool

    def delete_tool(self, name: str) -> bool:
        """Deletes a tool definition by `identity.name`. Returns True if deleted."""
        target = str(name or "").strip()
        if not target:
            return False

        if self.backend == "redis":
            kind = self._redis_key_type()
            if kind == "hash":
                removed = self._redis_client.hdel(self.collection_name, target)
                return bool(removed)
            existing = self._list_redis()
            kept = [t for t in existing if (t.get("identity") or {}).get("name") != target]
            if len(kept) == len(existing):
                return False
            self._redis_client.set(self.collection_name, json.dumps({"tools": kept}))
            return True

        if self.backend == "firestore":
            doc_ref = self._firestore_collection.document(self._firestore_doc_id(target))
            snap = doc_ref.get()
            if not getattr(snap, "exists", False):
                return False
            doc_ref.delete()
            return True

        if self.backend == "mongodb":
            res = self._mongo_collection.delete_one({"identity.name": target})
            return bool(getattr(res, "deleted_count", 0))

        if self.backend == "postgres":
            with self._postgres_conn.cursor() as cur:
                cur.execute(
                    f"DELETE FROM {self.table_name} WHERE name = %s",
                    (target,),
                )
                deleted = cur.rowcount
            self._postgres_conn.commit()
            return bool(deleted and deleted > 0)

        return False

    def search(
        self,
        query: Optional[str] = None,
        *,
        name: Optional[str] = None,
        tags: Optional[Union[str, Sequence[str]]] = None,
        method: Optional[str] = None,
        category: Optional[str] = None,
        group: Optional[str] = None,
        author: Optional[str] = None,
        editor: Optional[str] = None,
        version: Optional[str] = None,
        block: Optional[str] = None,
        blocks: Optional[Sequence[str]] = None,
        limit: int = 10,
        offset: int = 0,
        **keys: Any,
    ) -> Dict[str, Any]:
        """
        Searches registered tools across PostgreSQL, MongoDB, Redis, or Firestore:
        - Query-based semantic search using vector cosine similarity.
        - Key-based filtering by tool identity (name, tags, category, group, author, editor, version),
          connection method, or custom metadata keys.
        - Block projection: returns only the specified block or list of blocks (e.g. block='connection').
        """
        if self.backend == "postgres":
            return self._search_postgres(
                query=query,
                name=name,
                tags=tags,
                method=method,
                category=category,
                group=group,
                author=author,
                editor=editor,
                version=version,
                block=block,
                blocks=blocks,
                limit=limit,
                offset=offset,
                keys=keys,
            )
        if self.backend == "mongodb":
            return self._search_mongo(
                query=query,
                name=name,
                tags=tags,
                method=method,
                category=category,
                group=group,
                author=author,
                editor=editor,
                version=version,
                block=block,
                blocks=blocks,
                limit=limit,
                offset=offset,
                keys=keys,
            )
        if self.backend == "redis":
            return self._search_redis(
                query=query,
                name=name,
                tags=tags,
                method=method,
                category=category,
                group=group,
                author=author,
                editor=editor,
                version=version,
                block=block,
                blocks=blocks,
                limit=limit,
                offset=offset,
                keys=keys,
            )
        if self.backend == "firestore":
            return self._search_firestore(
                query=query,
                name=name,
                tags=tags,
                method=method,
                category=category,
                group=group,
                author=author,
                editor=editor,
                version=version,
                block=block,
                blocks=blocks,
                limit=limit,
                offset=offset,
                keys=keys,
            )
        raise RuntimeError(f"Unexpected backend: {self.backend}")

    def backfill_embeddings(self, batch_size: int = 100) -> int:
        """
        Computes and updates vector embeddings for any tools currently lacking embeddings.
        Returns the count of backfilled tools.
        """
        count = 0
        if self.backend == "postgres":
            with self._postgres_conn.cursor() as cur:
                cur.execute(
                    f"SELECT id, definition FROM {self.table_name} WHERE {self.vector_column} IS NULL"
                )
                rows = cur.fetchall()
                for row in rows:
                    tool_id, defn = row[0], _parse_json_or_val(row[1])
                    vec = self._compute_tool_embedding(defn)
                    defn["embedding"] = vec
                    vec_str = "[" + ",".join(str(float(x)) for x in vec) + "]"
                    payload_json = json.dumps(defn, ensure_ascii=False)
                    cur.execute(
                        f"""
                        UPDATE {self.table_name}
                        SET definition = %s::jsonb,
                            {self.vector_column} = %s::vector,
                            updated_at = NOW()
                        WHERE id = %s
                        """,
                        (payload_json, vec_str, tool_id),
                    )
                    count += 1
            self._postgres_conn.commit()

        elif self.backend == "mongodb":
            cursor = self._mongo_collection.find({
                "$or": [
                    {"embedding": {"$exists": False}},
                    {"embedding": None},
                    {"embedding": []},
                ]
            })
            for doc in cursor:
                doc_id = doc.get("_id")
                d_copy = dict(doc)
                d_copy.pop("_id", None)
                vec = self._compute_tool_embedding(d_copy)
                self._mongo_collection.update_one({"_id": doc_id}, {"$set": {"embedding": vec}})
                count += 1

        elif self.backend == "redis":
            all_tools = self.list_tools()
            updated = False
            for t in all_tools:
                if not t.get("embedding"):
                    t["embedding"] = self._compute_tool_embedding(t)
                    count += 1
                    updated = True
            if updated:
                self._upload_redis(all_tools, replace=True)

        elif self.backend == "firestore":
            for snap in self._firestore_collection.stream():
                data = snap.to_dict() or {}
                if "identity" in data and not data.get("embedding"):
                    vec = self._compute_tool_embedding(data)
                    snap.reference.update({"embedding": vec})
                    count += 1

        return count

    def to_registry(self, **extra_options: Any) -> Any:
        """Instantiates a `ToolRegistry` bound directly to this client's backend store."""
        try:
            from tool_registry import ToolRegistry
        except ImportError:
            from .tool_registry import ToolRegistry

        if self.backend == "redis":
            return ToolRegistry(
                "redis",
                client=self._redis_client,
                collection=self.collection_name,
                **extra_options,
            )
        if self.backend == "firestore":
            return ToolRegistry(
                "firestore",
                collection=self._firestore_collection,
                **extra_options,
            )
        if self.backend == "mongodb":
            return ToolRegistry(
                "mongodb",
                collection=self._mongo_collection,
                **extra_options,
            )
        if self.backend == "postgres":
            opts: Dict[str, Any] = {
                "conn": self._postgres_conn,
                "table": self.table_name,
                "vector_column": self.vector_column,
            }
            if self.embed_fn is not None:
                opts["embed_fn"] = self.embed_fn
            opts.update(extra_options)
            return ToolRegistry("postgres", **opts)
        raise RuntimeError(f"Unexpected backend: {self.backend}")

    # ------------------------------------------------------------------
    # Backend-specific implementations
    # ------------------------------------------------------------------

    def _redis_key_type(self) -> str:
        raw_kind = self._redis_client.type(self.collection_name)
        return raw_kind.decode("utf-8") if isinstance(raw_kind, bytes) else str(raw_kind)

    def _upload_redis(self, tools: List[Dict[str, Any]], *, replace: bool) -> None:
        key = self.collection_name
        kind = self._redis_key_type()
        if self.redis_mode == "hash":
            if replace or kind not in ("none", "hash"):
                self._redis_client.delete(key)
            if tools:
                mapping = {
                    t["identity"]["name"]: json.dumps(t, ensure_ascii=False)
                    for t in tools
                }
                self._redis_client.hset(key, mapping=mapping)
        else:
            if replace or kind not in ("none", "string"):
                merged = tools
            else:
                by_name = {
                    (t.get("identity") or {}).get("name"): t
                    for t in self._list_redis()
                    if (t.get("identity") or {}).get("name")
                }
                for t in tools:
                    by_name[t["identity"]["name"]] = t
                merged = list(by_name.values())
            self._redis_client.set(key, json.dumps({"tools": merged}, ensure_ascii=False))

    def _list_redis(self) -> List[Dict[str, Any]]:
        kind = self._redis_key_type()
        if kind == "hash":
            vals = self._redis_client.hvals(self.collection_name)
            tools = [
                json.loads(v.decode("utf-8") if isinstance(v, bytes) else v)
                for v in vals
            ]
            tools.sort(key=lambda t: (t.get("identity") or {}).get("name", ""))
            return tools
        raw = self._redis_client.get(self.collection_name)
        if not raw:
            return []
        decoded = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        parsed = json.loads(decoded)
        return list(parsed.get("tools", [])) if isinstance(parsed, dict) else []

    @staticmethod
    def _firestore_doc_id(tool_name: str) -> str:
        # Firestore document IDs cannot contain forward slashes
        return tool_name.replace("/", "__")

    def _upload_firestore(self, tools: List[Dict[str, Any]], *, replace: bool) -> None:
        uploaded_ids = {self._firestore_doc_id(t["identity"]["name"]) for t in tools}
        if replace:
            for snap in self._firestore_collection.stream():
                snap_id = getattr(snap, "id", None)
                if snap_id not in uploaded_ids:
                    snap.reference.delete()

        if self._firestore_client is not None and hasattr(self._firestore_client, "batch"):
            # Firestore batches support up to 500 operations per commit
            for start in range(0, len(tools), 450):
                batch = self._firestore_client.batch()
                for tool in tools[start : start + 450]:
                    doc_id = self._firestore_doc_id(tool["identity"]["name"])
                    doc_ref = self._firestore_collection.document(doc_id)
                    batch.set(doc_ref, tool)
                batch.commit()
        else:
            for tool in tools:
                doc_id = self._firestore_doc_id(tool["identity"]["name"])
                self._firestore_collection.document(doc_id).set(tool)

    def _list_firestore(self) -> List[Dict[str, Any]]:
        docs: List[Dict[str, Any]] = []
        for snap in self._firestore_collection.stream():
            d = snap.to_dict() or {}
            if "tools" in d and isinstance(d["tools"], list):
                docs.extend(d["tools"])
            elif d:
                docs.append(d)
        docs.sort(key=lambda t: (t.get("identity") or {}).get("name", ""))
        return docs

    def _upload_mongo(self, tools: List[Dict[str, Any]], *, replace: bool) -> None:
        if self.ensure_schema and hasattr(self._mongo_collection, "create_index"):
            try:
                self._mongo_collection.create_index(
                    [("identity.name", 1)],
                    unique=True,
                    sparse=True,
                )
            except Exception as exc:
                logger.debug("Skipping MongoDB index creation: %s", exc)

        if replace:
            names = [t["identity"]["name"] for t in tools]
            if names:
                self._mongo_collection.delete_many({"identity.name": {"$nin": names}})
            else:
                self._mongo_collection.delete_many({})

        for tool in tools:
            name = tool["identity"]["name"]
            if hasattr(self._mongo_collection, "replace_one"):
                self._mongo_collection.replace_one(
                    {"identity.name": name},
                    copy.deepcopy(tool),
                    upsert=True,
                )
            else:
                self._mongo_collection.update_one(
                    {"identity.name": name},
                    {"$set": copy.deepcopy(tool)},
                    upsert=True,
                )

    def _list_mongo(self) -> List[Dict[str, Any]]:
        docs: List[Dict[str, Any]] = []
        for raw_doc in self._mongo_collection.find():
            d = dict(raw_doc)
            d.pop("_id", None)
            if "tools" in d and isinstance(d["tools"], list):
                docs.extend(d["tools"])
            else:
                docs.append(d)
        docs.sort(key=lambda t: (t.get("identity") or {}).get("name", ""))
        return docs

    @staticmethod
    def _project_blocks(
        tools: List[Dict[str, Any]],
        *,
        block: Optional[str] = None,
        blocks: Optional[Sequence[str]] = None,
    ) -> List[Dict[str, Any]]:
        if not block and not blocks:
            return tools
        req = [block] if block else list(blocks or [])
        res: List[Dict[str, Any]] = []
        for t in tools:
            name = (t.get("identity") or {}).get("name", "")
            item: Dict[str, Any] = {"name": name}
            for b in req:
                item[b] = t.get(b)
            res.append(item)
        return res

    def _search_postgres(
        self,
        *,
        query: Optional[str] = None,
        name: Optional[str] = None,
        tags: Optional[Union[str, Sequence[str]]] = None,
        method: Optional[str] = None,
        category: Optional[str] = None,
        group: Optional[str] = None,
        author: Optional[str] = None,
        editor: Optional[str] = None,
        version: Optional[str] = None,
        block: Optional[str] = None,
        blocks: Optional[Sequence[str]] = None,
        limit: int = 10,
        offset: int = 0,
        keys: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        col_clauses: List[str] = []
        where_params: List[Any] = []

        if name:
            sname = str(name).strip()
            if "%" in sname or "*" in sname:
                col_clauses.append("name ILIKE %s")
                where_params.append(sname.replace("*", "%"))
            else:
                col_clauses.append("name ILIKE %s")
                where_params.append(sname)

        if tags:
            tag_list = parse_tags(tags)
            for t in tag_list:
                col_clauses.append("tags ILIKE %s")
                where_params.append(f"%{t}%")

        if method:
            col_clauses.append("method = UPPER(%s)")
            where_params.append(str(method).strip().upper())

        kw_map = dict(keys or {})
        if category is not None:
            kw_map["category"] = category
        if group is not None:
            kw_map["group"] = group
        if author is not None:
            kw_map["author"] = author
        if editor is not None:
            kw_map["editor"] = editor
        if version is not None:
            kw_map["version"] = version

        for k, v in kw_map.items():
            if v is None:
                continue
            col_id = _validate_column_or_block(k)
            sv = str(v).strip()
            if "%" in sv or "*" in sv:
                col_clauses.append(f"{col_id} ILIKE %s")
                where_params.append(sv.replace("*", "%"))
            else:
                col_clauses.append(f"{col_id} ILIKE %s")
                where_params.append(sv)

        where_sql = ("WHERE " + " AND ".join(col_clauses)) if col_clauses else ""

        requested_blocks: List[str] = []
        if block:
            requested_blocks = [block]
            b_ident = _validate_column_or_block(block)
            select_sql = f"name, {b_ident}"
        elif blocks:
            requested_blocks = list(blocks)
            b_idents = [_validate_column_or_block(b) for b in blocks]
            select_sql = "name, " + ", ".join(b_idents)
        else:
            select_sql = "definition"

        with self._postgres_conn.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) FROM {self.table_name} {where_sql}", tuple(where_params))
            row_count = cur.fetchone()
            total = int(row_count[0]) if row_count else 0

            data_params = list(where_params)
            if query:
                qvec = self._compute_query_embedding(query)
                vec_str = "[" + ",".join(str(float(x)) for x in qvec) + "]"
                order_sql = f"ORDER BY {self.vector_column} <=> %s::vector"
                data_params.append(vec_str)
            else:
                order_sql = "ORDER BY name ASC"

            data_params.extend([int(limit), int(offset)])
            cur.execute(
                f"SELECT {select_sql} FROM {self.table_name} {where_sql} {order_sql} LIMIT %s OFFSET %s",
                tuple(data_params),
            )
            rows = cur.fetchall()

        tools: List[Dict[str, Any]] = []
        if not requested_blocks:
            for r in rows:
                tools.append(r[0] if isinstance(r[0], dict) else json.loads(r[0]))
        elif len(requested_blocks) == 1:
            b_name = requested_blocks[0]
            for r in rows:
                tools.append({"name": r[0], b_name: _parse_json_or_val(r[1])})
        else:
            for r in rows:
                entry = {"name": r[0]}
                for i, b_name in enumerate(requested_blocks):
                    entry[b_name] = _parse_json_or_val(r[i + 1])
                tools.append(entry)

        return {
            "tools": tools,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def _search_mongo(
        self,
        *,
        query: Optional[str] = None,
        name: Optional[str] = None,
        tags: Optional[Union[str, Sequence[str]]] = None,
        method: Optional[str] = None,
        category: Optional[str] = None,
        group: Optional[str] = None,
        author: Optional[str] = None,
        editor: Optional[str] = None,
        version: Optional[str] = None,
        block: Optional[str] = None,
        blocks: Optional[Sequence[str]] = None,
        limit: int = 10,
        offset: int = 0,
        keys: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        flt: Dict[str, Any] = {}
        if name:
            flt["identity.name"] = {"$regex": re.escape(str(name).strip()), "$options": "i"}
        if tags:
            for t in parse_tags(tags):
                flt["identity.tags"] = {"$regex": re.escape(t), "$options": "i"}
        if method:
            flt["connection.method"] = {"$regex": f"^{re.escape(str(method).strip())}$", "$options": "i"}
        kw_map = dict(keys or {})
        if category is not None:
            kw_map["category"] = category
        if group is not None:
            kw_map["group"] = group
        if author is not None:
            kw_map["author"] = author
        if editor is not None:
            kw_map["editor"] = editor
        if version is not None:
            kw_map["version"] = version
        for k, v in kw_map.items():
            if v is not None:
                flt[f"identity.{k}"] = {"$regex": re.escape(str(v).strip()), "$options": "i"}

        docs: List[Dict[str, Any]] = []
        for raw_doc in self._mongo_collection.find(flt):
            d = dict(raw_doc)
            d.pop("_id", None)
            docs.append(d)

        total = len(docs)
        if query:
            qvec = self._compute_query_embedding(query)
            scored = []
            for d in docs:
                emb = d.get("embedding")
                sim = cosine_similarity(qvec, emb) if isinstance(emb, list) else 0.0
                scored.append((sim, d))
            scored.sort(key=lambda x: x[0], reverse=True)
            docs = [d for _, d in scored]
        else:
            docs.sort(key=lambda d: (d.get("identity") or {}).get("name", ""))

        sliced = docs[offset : offset + limit] if limit is not None else docs[offset:]
        tools = self._project_blocks(sliced, block=block, blocks=blocks)
        return {
            "tools": tools,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def _search_redis(
        self,
        *,
        query: Optional[str] = None,
        name: Optional[str] = None,
        tags: Optional[Union[str, Sequence[str]]] = None,
        method: Optional[str] = None,
        category: Optional[str] = None,
        group: Optional[str] = None,
        author: Optional[str] = None,
        editor: Optional[str] = None,
        version: Optional[str] = None,
        block: Optional[str] = None,
        blocks: Optional[Sequence[str]] = None,
        limit: int = 10,
        offset: int = 0,
        keys: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        all_tools = self.list_tools()
        matching: List[Dict[str, Any]] = []
        req_tags = parse_tags(tags) if tags else []
        eff_method = method.strip().upper() if method else None

        kw_map = dict(keys or {})
        if category is not None:
            kw_map["category"] = category
        if group is not None:
            kw_map["group"] = group
        if author is not None:
            kw_map["author"] = author
        if editor is not None:
            kw_map["editor"] = editor
        if version is not None:
            kw_map["version"] = version

        for t in all_tools:
            ident = t.get("identity") or {}
            t_name = str(ident.get("name") or "")
            if name:
                sname = str(name).strip().lower()
                if "%" in sname or "*" in sname:
                    patt = re.escape(sname.replace("%", "*")).replace(r"\*", ".*")
                    if not re.search(patt, t_name.lower()):
                        continue
                elif sname != t_name.lower() and sname not in t_name.lower():
                    continue

            if req_tags:
                t_tags = parse_tags(ident.get("tags"))
                t_tags_set = {x.lower() for x in t_tags}
                if not all(rt.lower() in t_tags_set for rt in req_tags):
                    continue

            if eff_method:
                conn_method = str((t.get("connection") or {}).get("method") or "GET").strip().upper()
                if conn_method != eff_method:
                    continue

            mismatch = False
            for k, v in kw_map.items():
                if v is None:
                    continue
                actual_val = str(ident.get(k) or "").strip().lower()
                expected_val = str(v).strip().lower()
                if expected_val not in actual_val:
                    mismatch = True
                    break
            if mismatch:
                continue

            matching.append(t)

        total = len(matching)
        if query:
            qvec = self._compute_query_embedding(query)
            scored = []
            for t in matching:
                emb = t.get("embedding")
                sim = cosine_similarity(qvec, emb) if isinstance(emb, list) else 0.0
                scored.append((sim, t))
            scored.sort(key=lambda x: x[0], reverse=True)
            matching = [t for _, t in scored]
        else:
            matching.sort(key=lambda t: (t.get("identity") or {}).get("name", ""))

        sliced = matching[offset : offset + limit] if limit is not None else matching[offset:]
        tools = self._project_blocks(sliced, block=block, blocks=blocks)
        return {
            "tools": tools,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def _search_firestore(
        self,
        *,
        query: Optional[str] = None,
        name: Optional[str] = None,
        tags: Optional[Union[str, Sequence[str]]] = None,
        method: Optional[str] = None,
        category: Optional[str] = None,
        group: Optional[str] = None,
        author: Optional[str] = None,
        editor: Optional[str] = None,
        version: Optional[str] = None,
        block: Optional[str] = None,
        blocks: Optional[Sequence[str]] = None,
        limit: int = 10,
        offset: int = 0,
        keys: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        all_tools = self.list_tools()
        matching: List[Dict[str, Any]] = []
        req_tags = parse_tags(tags) if tags else []
        eff_method = method.strip().upper() if method else None

        kw_map = dict(keys or {})
        if category is not None:
            kw_map["category"] = category
        if group is not None:
            kw_map["group"] = group
        if author is not None:
            kw_map["author"] = author
        if editor is not None:
            kw_map["editor"] = editor
        if version is not None:
            kw_map["version"] = version

        for t in all_tools:
            ident = t.get("identity") or {}
            t_name = str(ident.get("name") or "")
            if name:
                sname = str(name).strip().lower()
                if "%" in sname or "*" in sname:
                    patt = re.escape(sname.replace("%", "*")).replace(r"\*", ".*")
                    if not re.search(patt, t_name.lower()):
                        continue
                elif sname != t_name.lower() and sname not in t_name.lower():
                    continue

            if req_tags:
                t_tags = parse_tags(ident.get("tags"))
                t_tags_set = {x.lower() for x in t_tags}
                if not all(rt.lower() in t_tags_set for rt in req_tags):
                    continue

            if eff_method:
                conn_method = str((t.get("connection") or {}).get("method") or "GET").strip().upper()
                if conn_method != eff_method:
                    continue

            mismatch = False
            for k, v in kw_map.items():
                if v is None:
                    continue
                actual_val = str(ident.get(k) or "").strip().lower()
                expected_val = str(v).strip().lower()
                if expected_val not in actual_val:
                    mismatch = True
                    break
            if mismatch:
                continue

            matching.append(t)

        total = len(matching)
        if query:
            qvec = self._compute_query_embedding(query)
            scored = []
            for t in matching:
                emb = t.get("embedding")
                sim = cosine_similarity(qvec, emb) if isinstance(emb, list) else 0.0
                scored.append((sim, t))
            scored.sort(key=lambda x: x[0], reverse=True)
            matching = [t for _, t in scored]
        else:
            matching.sort(key=lambda t: (t.get("identity") or {}).get("name", ""))

        sliced = matching[offset : offset + limit] if limit is not None else matching[offset:]
        tools = self._project_blocks(sliced, block=block, blocks=blocks)
        return {
            "tools": tools,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def _ensure_postgres_schema(self, cur: Any, sample_vector: Optional[Sequence[float]] = None) -> None:
        vec_dim = int(self.vector_dimensions or (len(sample_vector) if sample_vector is not None else 1536))
        try:
            cur.execute("CREATE EXTENSION IF NOT EXISTS vector")
            has_vector = True
        except Exception as exc:
            logger.warning("Could not enable pgvector extension: %s", exc)
            has_vector = False

        table = self.table_name
        vec_col_def = f",\n                    {self.vector_column} vector({vec_dim})" if has_vector else ""

        cur.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {table} (
                id SERIAL PRIMARY KEY,
                definition JSONB NOT NULL,
                name TEXT GENERATED ALWAYS AS (definition->'identity'->>'name') STORED UNIQUE,
                description TEXT GENERATED ALWAYS AS (definition->'identity'->>'description') STORED,
                version TEXT GENERATED ALWAYS AS (definition->'identity'->>'version') STORED,
                tags TEXT GENERATED ALWAYS AS (definition->'identity'->>'tags') STORED,
                "group" TEXT GENERATED ALWAYS AS (definition->'identity'->>'group') STORED,
                category TEXT GENERATED ALWAYS AS (definition->'identity'->>'category') STORED,
                author TEXT GENERATED ALWAYS AS (definition->'identity'->>'author') STORED,
                editor TEXT GENERATED ALWAYS AS (definition->'identity'->>'editor') STORED,
                method TEXT GENERATED ALWAYS AS (UPPER(COALESCE(definition->'connection'->>'method', 'GET'))) STORED,
                identity JSONB GENERATED ALWAYS AS (definition->'identity') STORED,
                connection JSONB GENERATED ALWAYS AS (definition->'connection') STORED,
                data JSONB GENERATED ALWAYS AS (definition->'data') STORED,
                schema_control JSONB GENERATED ALWAYS AS (definition->'schema_control') STORED,
                errors JSONB GENERATED ALWAYS AS (definition->'errors') STORED,
                throttling JSONB GENERATED ALWAYS AS (definition->'throttling') STORED,
                rate_limiting JSONB GENERATED ALWAYS AS (definition->'rate_limiting') STORED,
                annotations JSONB GENERATED ALWAYS AS (definition->'annotations') STORED,
                idempotency JSONB GENERATED ALWAYS AS (definition->'idempotency') STORED{vec_col_def},
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            """
        )

        migration_cols = [
            ("name", "TEXT GENERATED ALWAYS AS (definition->'identity'->>'name') STORED"),
            ("description", "TEXT GENERATED ALWAYS AS (definition->'identity'->>'description') STORED"),
            ("version", "TEXT GENERATED ALWAYS AS (definition->'identity'->>'version') STORED"),
            ("tags", "TEXT GENERATED ALWAYS AS (definition->'identity'->>'tags') STORED"),
            ('"group"', "TEXT GENERATED ALWAYS AS (definition->'identity'->>'group') STORED"),
            ("category", "TEXT GENERATED ALWAYS AS (definition->'identity'->>'category') STORED"),
            ("author", "TEXT GENERATED ALWAYS AS (definition->'identity'->>'author') STORED"),
            ("editor", "TEXT GENERATED ALWAYS AS (definition->'identity'->>'editor') STORED"),
            ("method", "TEXT GENERATED ALWAYS AS (UPPER(COALESCE(definition->'connection'->>'method', 'GET'))) STORED"),
            ("identity", "JSONB GENERATED ALWAYS AS (definition->'identity') STORED"),
            ("connection", "JSONB GENERATED ALWAYS AS (definition->'connection') STORED"),
            ("data", "JSONB GENERATED ALWAYS AS (definition->'data') STORED"),
            ("schema_control", "JSONB GENERATED ALWAYS AS (definition->'schema_control') STORED"),
            ("errors", "JSONB GENERATED ALWAYS AS (definition->'errors') STORED"),
            ("throttling", "JSONB GENERATED ALWAYS AS (definition->'throttling') STORED"),
            ("rate_limiting", "JSONB GENERATED ALWAYS AS (definition->'rate_limiting') STORED"),
            ("annotations", "JSONB GENERATED ALWAYS AS (definition->'annotations') STORED"),
            ("idempotency", "JSONB GENERATED ALWAYS AS (definition->'idempotency') STORED"),
        ]
        if has_vector:
            migration_cols.append((self.vector_column, f"vector({vec_dim})"))

        for col_name, col_type in migration_cols:
            try:
                cur.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {col_name} {col_type}")
            except Exception as exc:
                logger.debug("Column addition check %s on %s skipped: %s", col_name, table, exc)

        try:
            cur.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_definition_gin ON {table} USING GIN (definition)")
            cur.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_name ON {table} (name)")
            cur.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_tags ON {table} (tags)")
            cur.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_method ON {table} (method)")
            cur.execute(f'CREATE INDEX IF NOT EXISTS idx_{table}_group ON {table} ("group")')
            cur.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_category ON {table} (category)")
        except Exception as exc:
            logger.debug("Index creation on %s skipped: %s", table, exc)

    def _upload_postgres(self, tools: List[Dict[str, Any]], *, replace: bool) -> None:
        embeddings: Dict[str, str] = {}
        first_vec: Optional[Sequence[float]] = None
        for tool in tools:
            vec = tool.get("embedding") or self._compute_tool_embedding(tool)
            tool["embedding"] = vec
            if first_vec is None:
                first_vec = vec
            embeddings[tool["identity"]["name"]] = "[" + ",".join(str(float(x)) for x in vec) + "]"

        with self._postgres_conn.cursor() as cur:
            if self.ensure_schema:
                self._ensure_postgres_schema(cur, first_vec)

            if replace:
                if tools:
                    names = [t["identity"]["name"] for t in tools]
                    placeholders = ", ".join(["%s"] * len(names))
                    cur.execute(
                        f"DELETE FROM {self.table_name} WHERE (definition->'identity'->>'name') NOT IN ({placeholders})",
                        tuple(names),
                    )
                else:
                    cur.execute(f"DELETE FROM {self.table_name}")

            for tool in tools:
                name = tool["identity"]["name"]
                payload_json = json.dumps(tool, ensure_ascii=False)
                vec_str = embeddings[name]
                cur.execute(
                    f"""
                    INSERT INTO {self.table_name} (definition, {self.vector_column})
                    VALUES (%s::jsonb, %s::vector)
                    ON CONFLICT (name) DO UPDATE
                      SET definition = EXCLUDED.definition,
                          {self.vector_column} = EXCLUDED.{self.vector_column},
                          updated_at = NOW()
                    """,
                    (payload_json, vec_str),
                )
        self._postgres_conn.commit()

    def _list_postgres(self) -> List[Dict[str, Any]]:
        with self._postgres_conn.cursor() as cur:
            cur.execute(
                f"SELECT definition FROM {self.table_name} ORDER BY name"
            )
            return [
                row[0] if isinstance(row[0], dict) else json.loads(row[0])
                for row in cur.fetchall()
            ]


def upload_tools(
    backend: str,
    tools_source: Union[Dict[str, Any], Sequence[Dict[str, Any]], str, os.PathLike[str]],
    *,
    replace: bool = False,
    default_tags: Any = None,
    extra_tags: Any = None,
    default_errors: Optional[Dict[str, Any]] = None,
    include_standard_http_errors: bool = False,
    **client_options: Any,
) -> Dict[str, Any]:
    """One-shot convenience helper to upload a tool dictionary to Redis, Firestore, Mongo, or Postgres."""
    with ToolRegistryClient(backend, **client_options) as client:
        return client.upload(
            tools_source,
            replace=replace,
            default_tags=default_tags,
            extra_tags=extra_tags,
            default_errors=default_errors,
            include_standard_http_errors=include_standard_http_errors,
        )


# ---------------------------------------------------------------------------
# Command-Line Interface
# ---------------------------------------------------------------------------


def _load_json_arg(raw: Optional[str]) -> Any:
    if raw is None:
        return None
    trimmed = raw.strip()
    if trimmed.startswith("@"):
        with open(trimmed[1:].strip(), "r", encoding="utf-8") as fh:
            return json.load(fh)
    if os.path.isfile(trimmed):
        with open(trimmed, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return json.loads(trimmed)


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Upload, list, retrieve, or delete MCP tool dictionaries in Redis, Firestore, MongoDB, or PostgreSQL."
    )
    parser.add_argument(
        "--backend",
        "-b",
        required=True,
        help="Target store: 'redis', 'firestore', 'mongo' ('mongodb'), or 'postgre' ('postgres').",
    )
    parser.add_argument(
        "--collection",
        "-c",
        default=None,
        help="Redis key, Firestore/MongoDB collection name, or PostgreSQL table name (default: 'tools').",
    )
    parser.add_argument(
        "--redis-url",
        default=None,
        help="Redis/Valkey connection URL (defaults to REDIS_URL env var).",
    )
    parser.add_argument(
        "--redis-mode",
        choices=["hash", "json"],
        default="hash",
        help="Redis storage layout: 'hash' (HSET per tool) or 'json' (single JSON key).",
    )
    parser.add_argument(
        "--project-id",
        default=None,
        help="Google Cloud project ID for Firestore (defaults to GOOGLE_CLOUD_PROJECT).",
    )
    parser.add_argument(
        "--firestore-database",
        default=None,
        help="Optional Firestore database ID.",
    )
    parser.add_argument(
        "--mongo-uri",
        default=None,
        help="MongoDB connection URI (defaults to MONGO_URI env var).",
    )
    parser.add_argument(
        "--mongo-db",
        default=None,
        help="MongoDB database name (defaults to MONGO_DB or 'mcp').",
    )
    parser.add_argument(
        "--postgres-dsn",
        default=None,
        help="PostgreSQL DSN (defaults to POSTGRES_DSN / DATABASE_URL env var).",
    )
    parser.add_argument(
        "--postgres-host",
        default=None,
        help="PostgreSQL host (defaults to PGHOST / POSTGRES_HOST env var).",
    )
    parser.add_argument(
        "--postgres-port",
        default=None,
        type=int,
        help="PostgreSQL port (defaults to PGPORT / POSTGRES_PORT env var).",
    )
    parser.add_argument(
        "--postgres-user",
        default=None,
        help="PostgreSQL user (defaults to PGUSER / POSTGRES_USER env var).",
    )
    parser.add_argument(
        "--postgres-password",
        default=None,
        help="PostgreSQL password (defaults to PGPASSWORD / POSTGRES_PASSWORD env var).",
    )
    parser.add_argument(
        "--postgres-db",
        "--postgres-dbname",
        dest="postgres_db",
        default=None,
        help="PostgreSQL database name (defaults to PGDATABASE / POSTGRES_DB / POSTGRES_DATABASE env var).",
    )
    parser.add_argument(
        "--postgres-sslmode",
        default=None,
        help="PostgreSQL SSL mode (e.g. 'prefer', 'require', 'verify-full'; defaults to PGSSLMODE).",
    )
    parser.add_argument(
        "--ca-certs",
        default=None,
        help="Optional PEM CA bundle path for TLS verification (defaults to TLS_CA_CERTS).",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_up = subparsers.add_parser("upload", help="Upload tool definitions from a JSON file, directory, or inline JSON.")
    p_up.add_argument("source", help="Path to a tool JSON file, directory of JSON files, or inline JSON string.")
    p_up.add_argument(
        "--replace",
        action="store_true",
        default=False,
        help="Replace existing tools in the collection/table that are not in the uploaded source.",
    )
    p_up.add_argument(
        "--default-tags",
        default=None,
        help="Default comma-separated tags applied when a tool has no tags.",
    )
    p_up.add_argument(
        "--extra-tags",
        default=None,
        help="Additional comma-separated tags appended to every uploaded tool's identity.tags.",
    )
    p_up.add_argument(
        "--default-errors",
        default=None,
        help="JSON dict (or @file.json) of default error descriptions merged into each tool.",
    )
    p_up.add_argument(
        "--standard-http-errors",
        action="store_true",
        default=False,
        help="Populate standard 4xx/5xx HTTP error descriptions when not overridden by the tool.",
    )

    subparsers.add_parser("list", help="List all tools in the target store.")

    p_get = subparsers.add_parser("get", help="Retrieve a single tool definition by name.")
    p_get.add_argument("name", help="Tool identity.name to retrieve.")
    p_get.add_argument("--block", default=None, help="Retrieve only a specific block (e.g. 'connection', 'data').")
    p_get.add_argument("--blocks", default=None, help="Comma-separated list of blocks to retrieve (e.g. 'identity,connection').")

    p_del = subparsers.add_parser("delete", help="Delete a single tool definition by name.")
    p_del.add_argument("name", help="Tool identity.name to delete.")

    p_search = subparsers.add_parser("search", help="Search tools via semantic query or metadata keys.")
    p_search.add_argument("query", nargs="?", default=None, help="Optional semantic search query.")
    p_search.add_argument("--query", "-q", dest="query_opt", default=None, help="Optional semantic query flag.")
    p_search.add_argument("--name", default=None, help="Filter by tool identity name.")
    p_search.add_argument("--tags", default=None, help="Filter by comma-separated tags.")
    p_search.add_argument("--method", default=None, help="Filter by HTTP method (GET, POST, etc.).")
    p_search.add_argument("--category", default=None, help="Filter by identity category.")
    p_search.add_argument("--group", default=None, help="Filter by identity group.")
    p_search.add_argument("--block", default=None, help="Return only this specific block for matching tools.")
    p_search.add_argument("--blocks", default=None, help="Comma-separated blocks to return for matching tools.")
    p_search.add_argument("--limit", type=int, default=10, help="Maximum number of tools to return (default: 10).")
    p_search.add_argument("--offset", type=int, default=0, help="Offset for pagination (default: 0).")

    p_back = subparsers.add_parser("backfill-embeddings", help="Backfill missing vector embeddings.")
    p_back.add_argument("--batch-size", type=int, default=100, help="Batch size for backfilling.")

    return parser


def run_cli(argv: Optional[Sequence[str]] = None) -> Any:
    parser = build_cli_parser()
    args = parser.parse_args(argv)

    with ToolRegistryClient(
        args.backend,
        collection=args.collection,
        redis_url=args.redis_url,
        redis_mode=args.redis_mode,
        project_id=args.project_id,
        firestore_database=args.firestore_database,
        mongo_uri=args.mongo_uri,
        mongo_db=args.mongo_db,
        postgres_dsn=args.postgres_dsn,
        postgres_host=args.postgres_host,
        postgres_port=args.postgres_port,
        postgres_user=args.postgres_user,
        postgres_password=args.postgres_password,
        postgres_dbname=args.postgres_db,
        postgres_sslmode=args.postgres_sslmode,
        ca_certs=args.ca_certs,
    ) as client:
        if args.command == "upload":
            def_errors = _load_json_arg(args.default_errors)
            return client.upload(
                args.source,
                replace=args.replace,
                default_tags=args.default_tags,
                extra_tags=args.extra_tags,
                default_errors=def_errors,
                include_standard_http_errors=args.standard_http_errors,
            )
        if args.command == "list":
            tools = client.list_tools()
            return {"tools": tools, "total": len(tools)}
        if args.command == "get":
            blocks_arg = (
                [b.strip() for b in args.blocks.split(",") if b.strip()]
                if getattr(args, "blocks", None)
                else None
            )
            tool = client.get_tool(
                args.name,
                block=getattr(args, "block", None),
                blocks=blocks_arg,
            )
            return {"tool": tool, "found": tool is not None}
        if args.command == "search":
            eff_query = getattr(args, "query_opt", None) or args.query
            blocks_arg = (
                [b.strip() for b in args.blocks.split(",") if b.strip()]
                if getattr(args, "blocks", None)
                else None
            )
            return client.search(
                query=eff_query,
                name=args.name,
                tags=args.tags,
                method=args.method,
                category=getattr(args, "category", None),
                group=getattr(args, "group", None),
                block=getattr(args, "block", None),
                blocks=blocks_arg,
                limit=args.limit,
                offset=args.offset,
            )
        if args.command == "backfill-embeddings":
            count = client.backfill_embeddings(batch_size=args.batch_size)
            return {"backfilled": count, "backend": client.backend}
        if args.command == "delete":
            deleted = client.delete_tool(args.name)
            return {"name": args.name, "deleted": deleted}

    raise ValueError(f"Unsupported command: {args.command}")


def main(argv: Optional[Sequence[str]] = None) -> None:
    res = run_cli(argv)
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
