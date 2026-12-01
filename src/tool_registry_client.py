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
from http import HTTPStatus
import json
import logging
import os
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union

try:
    from tls_utils import (
        enrich_mongo_tls_uri,
        enrich_postgres_tls_dsn,
        enrich_redis_tls_url,
    )
except ImportError:
    from .tls_utils import (
        enrich_mongo_tls_uri,
        enrich_postgres_tls_dsn,
        enrich_redis_tls_url,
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
    """Builds the semantic search text indexed in pgvector when `embed_fn` is provided."""
    ident = tool.get("identity") or {}
    errors = tool.get("errors") or {}
    parts = [
        str(ident.get("name") or ""),
        str(ident.get("description") or ""),
        str(ident.get("group") or ""),
        str(ident.get("tags") or ""),
    ]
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
        table: Optional[str] = None,
        embed_fn: Optional[Callable[[str], Sequence[float]]] = None,
        vector_column: Optional[str] = None,
        vector_dimensions: Optional[int] = None,
        # General options
        ensure_schema: bool = True,
        ca_certs: Optional[str] = None,
    ) -> None:
        self.backend = normalize_backend_name(backend)
        self.ensure_schema = ensure_schema
        self.ca_certs = ca_certs
        self.embed_fn = embed_fn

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
            self.vector_dimensions = vector_dimensions
            if postgres_conn is not None:
                self._postgres_conn = postgres_conn
            else:
                raw_dsn = (
                    postgres_dsn
                    or os.getenv("POSTGRES_DSN")
                    or os.getenv("DATABASE_URL")
                )
                if not raw_dsn:
                    raise ValueError(
                        "PostgreSQL backend requires 'postgres_conn', 'postgres_dsn', or POSTGRES_DSN/DATABASE_URL."
                    )
                enriched_dsn = enrich_postgres_tls_dsn(raw_dsn, ca_certs=ca_certs)
                try:
                    import psycopg

                    self._postgres_conn = psycopg.connect(enriched_dsn)
                except ImportError:
                    import psycopg2

                    self._postgres_conn = psycopg2.connect(enriched_dsn)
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
        Validates, normalizes (`identity.tags` + `errors`), and uploads a tool dictionary
        (single tool, `{'tools': [...]}`, list, JSON file, or directory) to the target backend.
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

        if self.backend == "redis":
            self._upload_redis(prepared, replace=replace)
        elif self.backend == "firestore":
            self._upload_firestore(prepared, replace=replace)
        elif self.backend == "mongodb":
            self._upload_mongo(prepared, replace=replace)
        elif self.backend == "postgres":
            self._upload_postgres(prepared, replace=replace)

        names = [t["identity"]["name"] for t in prepared]
        return {
            "success": True,
            "backend": self.backend,
            "collection": self.collection_name,
            "uploaded": len(prepared),
            "tool_names": names,
            "replaced": replace,
        }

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

    def get_tool(self, name: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single tool definition by `identity.name`."""
        target = str(name or "").strip()
        if not target:
            return None

        if self.backend == "redis":
            kind = self._redis_key_type()
            if kind == "hash":
                raw = self._redis_client.hget(self.collection_name, target)
                if raw is not None:
                    return json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
                return None

        if self.backend == "firestore":
            doc_ref = self._firestore_collection.document(self._firestore_doc_id(target))
            snap = doc_ref.get()
            if getattr(snap, "exists", False):
                data = snap.to_dict() or {}
                if "identity" in data:
                    return data

        if self.backend == "mongodb":
            doc = self._mongo_collection.find_one({"identity.name": target})
            if doc is not None:
                clean = dict(doc)
                clean.pop("_id", None)
                return clean

        if self.backend == "postgres":
            with self._postgres_conn.cursor() as cur:
                cur.execute(
                    f"SELECT definition FROM {self.table_name} WHERE definition->'identity'->>'name' = %s LIMIT 1",
                    (target,),
                )
                row = cur.fetchone()
                if row:
                    return row[0] if isinstance(row[0], dict) else json.loads(row[0])
            return None

        for tool in self.list_tools():
            if (tool.get("identity") or {}).get("name") == target:
                return tool
        return None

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
                    f"DELETE FROM {self.table_name} WHERE definition->'identity'->>'name' = %s",
                    (target,),
                )
                deleted = cur.rowcount
            self._postgres_conn.commit()
            return bool(deleted and deleted > 0)

        return False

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

    def _ensure_postgres_schema(self, cur: Any, sample_vector: Optional[Sequence[float]]) -> None:
        vec_dim = self.vector_dimensions or (len(sample_vector) if sample_vector is not None else None)
        if vec_dim:
            cur.execute("CREATE EXTENSION IF NOT EXISTS vector")
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self.table_name} (
                    id SERIAL PRIMARY KEY,
                    name TEXT GENERATED ALWAYS AS (definition->'identity'->>'name') STORED UNIQUE,
                    definition JSONB NOT NULL,
                    {self.vector_column} vector({int(vec_dim)}),
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )
        else:
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self.table_name} (
                    id SERIAL PRIMARY KEY,
                    name TEXT GENERATED ALWAYS AS (definition->'identity'->>'name') STORED UNIQUE,
                    definition JSONB NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )

    def _upload_postgres(self, tools: List[Dict[str, Any]], *, replace: bool) -> None:
        embeddings: Dict[str, str] = {}
        first_vec: Optional[Sequence[float]] = None
        if self.embed_fn is not None:
            for tool in tools:
                vec = list(self.embed_fn(_tool_embedding_text(tool)))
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
                if self.embed_fn is not None and name in embeddings:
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
                else:
                    cur.execute(
                        f"""
                        INSERT INTO {self.table_name} (definition)
                        VALUES (%s::jsonb)
                        ON CONFLICT (name) DO UPDATE
                          SET definition = EXCLUDED.definition,
                              updated_at = NOW()
                        """,
                        (payload_json,),
                    )
        self._postgres_conn.commit()

    def _list_postgres(self) -> List[Dict[str, Any]]:
        with self._postgres_conn.cursor() as cur:
            cur.execute(
                f"SELECT definition FROM {self.table_name} ORDER BY definition->'identity'->>'name'"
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

    p_del = subparsers.add_parser("delete", help="Delete a single tool definition by name.")
    p_del.add_argument("name", help="Tool identity.name to delete.")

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
            tool = client.get_tool(args.name)
            return {"tool": tool, "found": tool is not None}
        if args.command == "delete":
            deleted = client.delete_tool(args.name)
            return {"name": args.name, "deleted": deleted}

    raise ValueError(f"Unsupported command: {args.command}")


def main(argv: Optional[Sequence[str]] = None) -> None:
    res = run_cli(argv)
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
