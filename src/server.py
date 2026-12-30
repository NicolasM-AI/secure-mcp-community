# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "mcp>=1.0.0",
#     "httpx>=0.27.0",
# ]
# ///
"""
Generic MCP Server.
Exposes tools for retrieving and triggering actions,
with automatic OAuth2 token acquisition and renewal.
"""

import argparse
import asyncio
import copy
import inspect
import json
import logging
import os
import re
import ssl
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union
import urllib.parse
import uuid

try:
    import yaml
except ImportError:
    yaml = None

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:
    try:
        from fastmcp import FastMCP
    except ImportError:
        try:
            from mcp.server.mcpserver import MCPServer as FastMCP
        except ImportError:
            raise ImportError(
                "Could not import FastMCP or MCPServer. Please ensure 'mcp' is installed."
            )

# Ensure the package directory is importable
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

try:
    from agent_onboarding import (
        AgentIdentity, 
        AgentOnboarding,
        AgentOnboardingPolicy,
    )
    from agent_permissioning import (
        AgentPermissioning,
        PermissionCheckResult,
        PermissionController,
        PermissionRequestHandler,
    )
    from backend_auth import BackendAuthManager, OAuth2TokenManager
    from frontend_auth import AuthSession, FrontendAuthError, FrontendAuthFacade, _extract_incoming_mcp_auth_headers
    from frontend_auth_config import FrontendAuthConfigManager
    from gateway import InMemoryGatewayDatabase, MCPGateway
    from gateway_config_manager import GatewayConfigManager
    from generic_proxy import (
        INTERNAL_CONTEXT_KEYS,
        ProxyService,
        aggregate_tool_inputs,
        extract_tool_def,
        extract_url_placeholders,
        get_tool_auth_info,
        interpolate_url_placeholders,
        is_url_ssrf_safe,
        parse_config,
    )
    from observability import EventSeverity, ObservabilityDatabase, ObservabilityManager, SystemEventCategory
    from schema_controller import InputSchemaController, SchemaControl, SchemaController
    from secret_manager import SecretManager, _normalize_provider, resolve_secret_env_var
    from tls_utils import enrich_mongo_tls_uri, enrich_postgres_tls_dsn, enrich_redis_tls_url
    from tool_registry import (
        ToolRegistry,
        normalize_tags,
        normalize_tool_errors,
        resolve_tool_execution_error,
    )
    from policy import (
        DEFAULT_SENSITIVE_KEYS,
        GlobalPolicy,
        Policy,
        PolicyBehavior,
        PolicyDecision,
        PolicyEvaluationResult,
        PolicyManager,
        PolicyStore,
        PolicyTrigger,
        ToolPolicy,
        mask_sensitive_data,
    )
except ImportError:
    from .agent_onboarding import (
        AgentIdentity,
        AgentOnboarding,
        AgentOnboardingPolicy,
    )
    from .agent_permissioning import (
        AgentPermissioning,
        PermissionCheckResult,
        PermissionController,
        PermissionRequestHandler,
    )
    from .backend_auth import BackendAuthManager, OAuth2TokenManager
    from .frontend_auth import AuthSession, FrontendAuthError, FrontendAuthFacade, _extract_incoming_mcp_auth_headers
    from .frontend_auth_config import FrontendAuthConfigManager
    from .gateway import InMemoryGatewayDatabase, MCPGateway
    from .gateway_config_manager import GatewayConfigManager
    from .generic_proxy import (
        INTERNAL_CONTEXT_KEYS,
        ProxyService,
        aggregate_tool_inputs,
        extract_tool_def,
        extract_url_placeholders,
        get_tool_auth_info,
        interpolate_url_placeholders,
        is_url_ssrf_safe,
        parse_config,
    )
    from .observability import EventSeverity, ObservabilityDatabase, ObservabilityManager, SystemEventCategory
    from .schema_controller import InputSchemaController, SchemaControl, SchemaController
    from .secret_manager import SecretManager, _normalize_provider, resolve_secret_env_var
    from .tls_utils import enrich_mongo_tls_uri, enrich_postgres_tls_dsn, enrich_redis_tls_url
    from .tool_registry import (
        ToolRegistry,
        normalize_tags,
        normalize_tool_errors,
        resolve_tool_execution_error,
    )
    from .policy import (
        DEFAULT_SENSITIVE_KEYS,
        GlobalPolicy,
        Policy,
        PolicyBehavior,
        PolicyDecision,
        PolicyEvaluationResult,
        PolicyManager,
        PolicyStore,
        PolicyTrigger,
        ToolPolicy,
        mask_sensitive_data,
    )

try:
    from observability_client import ObservabilityClient, format_observability_payload
except ImportError:
    try:
        from .observability_client import ObservabilityClient, format_observability_payload
    except ImportError:
        ObservabilityClient = None  # type: ignore[assignment,misc]

        def format_observability_payload(
            platform: str,
            *,
            tool_calls: List[Dict[str, Any]],
            system_events: List[Dict[str, Any]],
            server_status: Optional[Dict[str, Any]] = None,
        ) -> Union[str, Dict[str, Any]]:
            """Fallback formatter for JSON and Prometheus observability exports."""
            norm = (platform or "json").strip().lower()
            if norm == "json":
                return {
                    "tool_calls": tool_calls,
                    "system_events": system_events,
                    "server_status": server_status or {},
                }
            if norm == "prometheus":
                total_calls = len(tool_calls)
                failed_calls = sum(1 for c in tool_calls if not c.get("success", True))
                lines = [
                    "# HELP mcp_tool_calls_total Total recorded MCP tool calls.",
                    "# TYPE mcp_tool_calls_total counter",
                    f"mcp_tool_calls_total {total_calls}",
                    "# HELP mcp_tool_calls_failed_total Total failed MCP tool calls.",
                    "# TYPE mcp_tool_calls_failed_total counter",
                    f"mcp_tool_calls_failed_total {failed_calls}",
                    "# HELP mcp_system_events_total Total recorded MCP system events.",
                    "# TYPE mcp_system_events_total counter",
                    f"mcp_system_events_total {len(system_events)}",
                ]
                return "\n".join(lines) + "\n"
            raise ValueError(
                f"Unsupported observability export platform '{platform}' without observability_client installed."
            )

# Configure logging to stderr to preserve stdout for JSON-RPC MCP messages
logging.basicConfig(
    stream=sys.stderr,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("secure-mcp.server")


def _normalize_fields_list(val: Any) -> Optional[List[str]]:
    """Normalizes string or iterable fields into a clean list of strings."""
    if val is None:
        return None
    if isinstance(val, str):
        parts = [s.strip() for s in val.split(",") if s.strip()]
        return parts if parts else None
    if isinstance(val, (list, tuple, set)):
        parts = [str(s).strip() for s in val if str(s).strip()]
        return parts if parts else None
    return None


FORBIDDEN_DISPLAY_FIELDS: Set[str] = {
    "api_key",
    "api_secret",
    "client_secret",
    "password",
    "token",
    "access_token",
    "secret",
}


def _format_tool_entry(
    tool: Dict[str, Any],
    fields: Optional[Union[List[str], Set[str], str]] = None,
    allowed_display_fields: Optional[Union[List[str], Set[str], str]] = None,
) -> Dict[str, Any]:
    """
    Formats a normalized registry tool into a secret-safe summary dictionary.
    Optionally filters the returned fields according to request-level `fields`,
    tool-level `display_fields`, or server-level `allowed_display_fields`.
    """
    ident = tool.get("identity", {})
    conn = tool.get("connection", {})
    data = tool.get("data", {})
    auth_info = get_tool_auth_info(tool)

    has_secret_auth = bool(conn.get("api_key") or conn.get("api_secret"))
    auth_method = (
        conn.get("auth_mechanism")
        or conn.get("auth_type")
        or ("token" if auth_info["mechanism"] == "token" else ("api_secret" if has_secret_auth else "none"))
    )

    t_id = (
        tool.get("tool_id")
        or tool.get("id")
        or ident.get("tool_id")
        or ident.get("id")
        or ident.get("name")
        or ""
    )

    entry: Dict[str, Any] = {
        "name": ident.get("name", ""),
        "tool_id": str(t_id),
        "id": str(t_id),
        "description": ident.get("description", ""),
        "tags": normalize_tags(ident.get("tags", "")),
        "method": conn.get("method", "GET").upper(),
        "url": conn.get("url", ""),
        "auth_method": auth_method,
        "input": data.get("input", {}),
        "output": data.get("output", {}),
        "errors": normalize_tool_errors(
            tool.get("errors")
            if tool.get("errors") is not None
            else data.get("errors")
        ),
    }
    if conn.get("headers"):
        entry["headers"] = conn["headers"]
    if auth_info.get("auth_id"):
        entry["auth_id"] = auth_info["auth_id"]
    if "annotations" in tool:
        entry["annotations"] = tool["annotations"]
    if "throttling" in tool:
        entry["throttling"] = tool["throttling"]
    if "rate_limiting" in tool:
        entry["rate_limiting"] = tool["rate_limiting"]
    if "idempotency" in tool:
        entry["idempotency"] = tool["idempotency"]
    if "schema_control" in tool:
        entry["schema_control"] = tool["schema_control"]

    # Determine effective display fields: request fields > tool display_fields > server allowed_display_fields
    req_fields = _normalize_fields_list(fields)
    tool_fields = _normalize_fields_list(
        tool.get("display_fields")
        or tool.get("tool_display_fields")
        or ident.get("display_fields")
        or ident.get("tool_display_fields")
    )
    srv_fields = _normalize_fields_list(allowed_display_fields)

    active_fields: Optional[List[str]] = None
    if req_fields is not None:
        active_fields = req_fields
    elif tool_fields is not None:
        active_fields = tool_fields
    elif srv_fields is not None:
        active_fields = srv_fields

    if not active_fields:
        return entry

    active_lower = {f.lower() for f in active_fields if f.lower() not in FORBIDDEN_DISPLAY_FIELDS}
    filtered: Dict[str, Any] = {}

    # Check for block-level projections (e.g. 'identity', 'connection', 'data')
    if "identity" in active_lower:
        filtered["identity"] = {
            "name": ident.get("name", ""),
            "tool_id": str(t_id),
            "id": str(t_id),
            "description": ident.get("description", ""),
            "tags": normalize_tags(ident.get("tags", "")),
        }
    if "connection" in active_lower:
        filtered["connection"] = {
            "method": conn.get("method", "GET").upper(),
            "url": conn.get("url", ""),
            "auth_method": auth_method,
        }
        if conn.get("headers"):
            filtered["connection"]["headers"] = conn["headers"]
    if "data" in active_lower:
        filtered["data"] = {
            "input": data.get("input", {}),
            "output": data.get("output", {}),
            "errors": entry.get("errors", {}),
        }

    # Flat key projections
    for k, v in entry.items():
        if k.lower() in active_lower:
            filtered[k] = v

    if "params" in active_lower and "input" not in filtered:
        filtered["params"] = data.get("input", {})
    if "mapping" in active_lower and "mapping" in data:
        filtered["mapping"] = data["mapping"]

    return filtered


def _build_tool_registry(
    registry_source: Optional[str] = None,
    tools_path: Optional[str] = None,
    registry_options: Optional[Dict[str, Any]] = None,
    policy_store: Optional[PolicyStore] = None,
) -> ToolRegistry:
    """Initializes ToolRegistry from JSON, Redis, MongoDB, Firestore, PostgreSQL, or in-memory."""
    opts: Dict[str, Any] = dict(registry_options or {})
    source = registry_source or os.getenv("REGISTRY_SOURCE")
    resolved_path = opts.get("path") or tools_path or os.getenv("TOOLS_PATH")

    if source:
        norm_src = source.strip().lower()
        if norm_src in ("postgre", "postgresql"):
            source = "postgres"
        elif norm_src == "mongo":
            source = "mongodb"
        elif norm_src in ("yaml", "yml", "file"):
            source = "json"
        else:
            source = norm_src

    if not source:
        if resolved_path:
            source = "json"
            opts["path"] = resolved_path
        else:
            default_candidates = [
                os.path.join(os.getcwd(), "tools.json"),
                os.path.join(os.getcwd(), "tools.yaml"),
                os.path.join(os.getcwd(), "tools.yml"),
                os.path.join(current_dir, "tools.json"),
                os.path.join(current_dir, "tools.yaml"),
                os.path.join(current_dir, "tools.yml"),
            ]
            existing_default = next((p for p in default_candidates if os.path.isfile(p)), None)
            if existing_default:
                source = "json"
                opts["path"] = existing_default
            else:
                return ToolRegistry("memory", tools=opts.get("tools", []), policy_store=policy_store)

    if source == "json":
        if "path" not in opts:
            if not resolved_path:
                raise ValueError("JSON registry source requires 'tools_path' or 'path' option.")
            opts["path"] = resolved_path
    elif source == "redis" and "client" not in opts:
        import redis

        redis_url = opts.pop("redis_url", None) or os.getenv("REDIS_URL", "redis://localhost:6379/0")
        redis_url = enrich_redis_tls_url(redis_url)
        if os.getenv("REDIS_COLLECTION"):
            opts.setdefault("collection", os.getenv("REDIS_COLLECTION"))
        opts["client"] = redis.from_url(redis_url)
    elif source == "mongodb" and "collection" not in opts:
        import pymongo

        mongo_uri = opts.pop("mongo_uri", None) or os.getenv("MONGO_URI", "mongodb://localhost:27017")
        mongo_uri = enrich_mongo_tls_uri(mongo_uri)
        db_name = opts.pop("db_name", None) or os.getenv("MONGO_DB", "mcp")
        col_name = opts.pop("collection_name", None) or os.getenv("MONGO_COLLECTION", "tools")
        opts["collection"] = pymongo.MongoClient(mongo_uri)[db_name][col_name]
    elif source == "firestore" and "collection" not in opts:
        from google.cloud import firestore

        project = opts.pop("project", None) or os.getenv("GOOGLE_CLOUD_PROJECT")
        col_name = opts.pop("collection_name", None) or os.getenv("FIRESTORE_COLLECTION", "tools")
        client = firestore.Client(project=project) if project else firestore.Client()
        opts["collection"] = client.collection(col_name)
    elif source == "postgres" and "conn" not in opts:
        dsn = opts.pop("dsn", None) or os.getenv("POSTGRES_DSN") or os.getenv("DATABASE_URL")
        if not dsn:
            raise ValueError("Postgres registry source requires 'conn' option or POSTGRES_DSN/DATABASE_URL.")
        dsn = enrich_postgres_tls_dsn(dsn)
        if os.getenv("POSTGRES_TABLE"):
            opts.setdefault("table", os.getenv("POSTGRES_TABLE"))
        if os.getenv("POSTGRES_VECTOR_COLUMN"):
            opts.setdefault("vector_column", os.getenv("POSTGRES_VECTOR_COLUMN"))
        try:
            import psycopg

            opts["conn"] = psycopg.connect(dsn)
        except ImportError:
            import psycopg2

            opts["conn"] = psycopg2.connect(dsn)

    return ToolRegistry(source, policy_store=policy_store, **opts)


REGISTRY_SOURCE_ALIASES = {
    "postgre": "postgres",
    "postgresql": "postgres",
    "mongo": "mongodb",
}
VALID_REGISTRY_SOURCES = ("json", "redis", "mongodb", "firestore", "postgres", "memory")
VALID_TRANSPORTS = ("stdio", "sse", "streamable-http")


def _parse_bool(value: Any) -> bool:
    """Coerces booleans or string representations ('true', '1', 'yes') to bool."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes")
    return bool(value)


def load_server_config(
    server_config: Union[str, os.PathLike, Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Loads and normalizes server configuration from a JSON file path or dictionary.

    Supports flat top-level keys matching CLI arguments (snake_case or kebab-case)
    as well as optional nested 'oauth'/'auth', 'registry', and 'server' sections.
    """
    base_dir: Optional[str] = None
    if isinstance(server_config, (str, os.PathLike)):
        config_path = os.path.abspath(os.fspath(server_config))
        base_dir = os.path.dirname(config_path)
        with open(config_path, "r", encoding="utf-8") as f:
            content = f.read()
        try:
            if config_path.endswith((".yaml", ".yml")) and yaml is not None:
                raw_data = yaml.safe_load(content)
            else:
                try:
                    raw_data = json.loads(content)
                except Exception:
                    if yaml is not None:
                        raw_data = yaml.safe_load(content)
                    else:
                        raise
        except Exception as exc:
            raise ValueError(f"Could not parse server configuration file '{config_path}': {exc}") from exc
    elif isinstance(server_config, dict):
        raw_data = dict(server_config)
    else:
        raise ValueError(f"Unsupported server_config type: {type(server_config)}")

    if not isinstance(raw_data, dict):
        raise ValueError("Server configuration JSON must be an object (dict).")

    merged: Dict[str, Any] = {}
    sm_section_norm: Dict[str, Any] = {}
    raw_sm = raw_data.get("secret_manager") or raw_data.get("secret-manager")
    if isinstance(raw_sm, dict):
        for k, v in raw_sm.items():
            sm_section_norm[str(k).replace("-", "_")] = v
        secrets_sub = sm_section_norm.get("secrets")
        if isinstance(secrets_sub, dict):
            norm_secrets = {str(k).replace("-", "_"): v for k, v in secrets_sub.items()}
            if "client_id" in norm_secrets and "client_id_secret" not in sm_section_norm:
                sm_section_norm["client_id_secret"] = norm_secrets["client_id"]
            if "client_secret" in norm_secrets and "client_secret_secret" not in sm_section_norm:
                sm_section_norm["client_secret_secret"] = norm_secrets["client_secret"]
    elif isinstance(raw_sm, str):
        merged["secret_manager_provider"] = raw_sm

    for section_key in ("oauth", "auth", "backend_auth", "registry", "server", "agent"):
        section = raw_data.get(section_key)
        if isinstance(section, dict):
            for k, v in section.items():
                merged[str(k).replace("-", "_")] = v

    for k, v in raw_data.items():
        norm_key = str(k).replace("-", "_")
        if (
            norm_key in ("oauth", "auth", "backend_auth", "registry", "server", "secret_manager", "agent")
            and isinstance(v, dict)
        ):
            continue
        if norm_key in ("gateway", "gateway_config"):
            merged["gateway_config"] = v
            continue
        if norm_key in ("frontend_auth", "frontend_auth_config"):
            merged["frontend_auth_config"] = v
            continue
        if norm_key in ("agent_onboarding", "agent_onboarding_config", "onboarding_config"):
            merged["agent_onboarding_config"] = v
            continue
        if norm_key == "observability" and isinstance(v, dict):
            if "enabled" in v and "observability_enabled" not in merged:
                merged["observability_enabled"] = _parse_bool(v["enabled"])
            for ok in ("redis_url", "observability_redis_url", "store_url", "cache_url"):
                if v.get(ok) and "observability_redis_url" not in merged:
                    merged["observability_redis_url"] = v[ok]
                    break
            continue
        if norm_key in ("observability_store_url", "observability_cache_url"):
            merged["observability_redis_url"] = v
            continue
        if norm_key == "tls" and isinstance(v, dict):
            for tk, dest in (
                ("certfile", "tls_certfile"),
                ("tls_certfile", "tls_certfile"),
                ("cert", "tls_certfile"),
                ("keyfile", "tls_keyfile"),
                ("tls_keyfile", "tls_keyfile"),
                ("key", "tls_keyfile"),
                ("ca_certs", "tls_ca_certs"),
                ("tls_ca_certs", "tls_ca_certs"),
                ("ca_cert", "tls_ca_certs"),
                ("client_auth", "tls_client_auth"),
                ("tls_client_auth", "tls_client_auth"),
            ):
                if v.get(tk) is not None and dest not in merged:
                    merged[dest] = v[tk]
            continue
        if norm_key == "secret_manager" and isinstance(v, str):
            merged["secret_manager_provider"] = v
            continue
        merged[norm_key] = v

    if sm_section_norm:
        merged["secret_manager_options"] = dict(sm_section_norm)
        provider_val = sm_section_norm.get("provider") or sm_section_norm.get("type")
        if provider_val and "secret_manager_provider" not in merged:
            merged["secret_manager_provider"] = provider_val
        key_val = (
            sm_section_norm.get("key")
            or sm_section_norm.get("vault_key")
            or sm_section_norm.get("vault_key_env")
            or sm_section_norm.get("vault_token_env")
            or sm_section_norm.get("key_env")
            or sm_section_norm.get("token_env")
            or sm_section_norm.get("access_key")
            or sm_section_norm.get("vault_token")
        )
        if key_val and "secret_manager_key" not in merged:
            merged["secret_manager_key"] = key_val
        if "project_id" in sm_section_norm and "secret_project_id" not in merged:
            merged["secret_project_id"] = sm_section_norm["project_id"]
        for field_alias, dest_key in (
            ("vault_addr", "vault_addr"),
            ("mount_point", "vault_mount"),
            ("vault_mount", "vault_mount"),
            ("namespace", "vault_namespace"),
            ("vault_namespace", "vault_namespace"),
            ("kv_version", "vault_kv_version"),
            ("client_id_secret", "client_id_secret"),
            ("client_id_secret_name", "client_id_secret"),
            ("client_secret_secret", "client_secret_secret"),
            ("client_secret_name", "client_secret_secret"),
            ("client_secret_secret_name", "client_secret_secret"),
            ("secret_name", "client_secret_secret"),
        ):
            if field_alias in sm_section_norm and dest_key not in merged:
                merged[dest_key] = sm_section_norm[field_alias]

    # Support top-level aliases for key and secret names
    for key_alias in ("vault_key", "vault_key_env", "vault_token_env", "key_env", "vault_token"):
        if key_alias in merged and "secret_manager_key" not in merged:
            merged["secret_manager_key"] = merged[key_alias]
    for cid_alias in ("client_id_secret_name",):
        if cid_alias in merged and "client_id_secret" not in merged:
            merged["client_id_secret"] = merged[cid_alias]
    for csec_alias in ("client_secret_name", "client_secret_secret_name"):
        if csec_alias in merged and "client_secret_secret" not in merged:
            merged["client_secret_secret"] = merged[csec_alias]
    for cache_alias in ("gateway_cache_url", "gateway_store_url", "cache_url", "store_url"):
        if cache_alias in merged and "rate_limit_cache_url" not in merged:
            merged["rate_limit_cache_url"] = merged[cache_alias]
    if isinstance(merged.get("gateway_config"), dict) and "rate_limit_cache_url" not in merged:
        gw_dict = merged["gateway_config"]
        for gk in ("rate_limit_cache_url", "cache_url", "store_url"):
            if gw_dict.get(gk):
                merged["rate_limit_cache_url"] = gw_dict[gk]
                break

    if merged.get("scope") is not None and isinstance(merged["scope"], list):
        merged["scope"] = " ".join(str(item) for item in merged["scope"])

    if "mock_mode" in merged and merged["mock_mode"] is not None:
        merged["mock_mode"] = _parse_bool(merged["mock_mode"])

    if "port" in merged and merged["port"] is not None:
        merged["port"] = int(merged["port"])

    if merged.get("registry_source") is not None:
        raw_rs = str(merged["registry_source"]).strip().lower()
        merged["registry_source"] = REGISTRY_SOURCE_ALIASES.get(raw_rs, raw_rs)
        if merged["registry_source"] not in VALID_REGISTRY_SOURCES:
            raise ValueError(
                f"Invalid registry_source '{merged['registry_source']}'. "
                f"Expected one of {VALID_REGISTRY_SOURCES}."
            )

    if merged.get("transport") is not None:
        if merged["transport"] not in VALID_TRANSPORTS:
            raise ValueError(
                f"Invalid transport '{merged['transport']}'. "
                f"Expected one of {VALID_TRANSPORTS}."
            )

    if "registry_options" in merged and merged["registry_options"] is not None:
        if not isinstance(merged["registry_options"], dict):
            raise ValueError("'registry_options' in server_config must be a JSON object.")

    tools_path = merged.get("tools_path")
    if isinstance(tools_path, str) and tools_path and base_dir and not os.path.isabs(tools_path):
        if not os.path.exists(tools_path):
            rel_candidate = os.path.normpath(os.path.join(base_dir, tools_path))
            if os.path.exists(rel_candidate):
                merged["tools_path"] = rel_candidate

    gw_cfg = merged.get("gateway_config")
    if isinstance(gw_cfg, str) and gw_cfg and "\n" not in gw_cfg and not gw_cfg.strip().startswith("{"):
        if base_dir and not os.path.isabs(gw_cfg) and not os.path.exists(gw_cfg):
            rel_gw = os.path.normpath(os.path.join(base_dir, gw_cfg))
            if os.path.exists(rel_gw):
                merged["gateway_config"] = rel_gw

    fe_cfg = merged.get("frontend_auth_config")
    if isinstance(fe_cfg, str) and fe_cfg and "\n" not in fe_cfg and not fe_cfg.strip().startswith("{"):
        if base_dir and not os.path.isabs(fe_cfg) and not os.path.exists(fe_cfg):
            rel_fe = os.path.normpath(os.path.join(base_dir, fe_cfg))
            if os.path.exists(rel_fe):
                merged["frontend_auth_config"] = rel_fe

    ao_cfg = merged.get("agent_onboarding_config")
    if isinstance(ao_cfg, str) and ao_cfg and "\n" not in ao_cfg and not ao_cfg.strip().startswith("{"):
        if base_dir and not os.path.isabs(ao_cfg) and not os.path.exists(ao_cfg):
            rel_ao = os.path.normpath(os.path.join(base_dir, ao_cfg))
            if os.path.exists(rel_ao):
                merged["agent_onboarding_config"] = rel_ao

    return merged


def resolve_oauth_credentials(
    client_id: Optional[str] = None,
    client_secret: Optional[str] = None,
    *,
    secret_manager_provider: Optional[str] = None,
    secret_manager_key: Optional[str] = None,
    secret_project_id: Optional[str] = None,
    client_id_secret: Optional[str] = None,
    client_secret_secret: Optional[str] = None,
    vault_addr: Optional[str] = None,
    vault_mount: Optional[str] = None,
    vault_namespace: Optional[str] = None,
    secret_manager_options: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str]:
    """
    Resolves OAuth2 `client_id` and `client_secret`, fetching missing values from
    HashiCorp Vault ('vault') or Google Secret Manager ('gcp' / 'google_secret_manager')
    when `client_id_secret` and/or `client_secret_secret` are provided.

    For HashiCorp Vault, the configured access key MUST be an environment variable name
    (e.g. 'VAULT_TOKEN' or 'MY_VAULT_KEY') rather than a clear-text token value.
    """
    opts: Dict[str, Any] = dict(secret_manager_options or {})
    eff_cid_secret = (
        client_id_secret
        or opts.get("client_id_secret")
        or opts.get("client_id_secret_name")
    )
    eff_csec_secret = (
        client_secret_secret
        or opts.get("client_secret_secret")
        or opts.get("client_secret_name")
        or opts.get("client_secret_secret_name")
        or opts.get("secret_name")
    )

    need_cid = not client_id and bool(eff_cid_secret)
    need_csec = not client_secret and bool(eff_csec_secret)
    if not need_cid and not need_csec:
        return client_id or "", client_secret or ""

    provider = _normalize_provider(
        secret_manager_provider or opts.get("provider") or opts.get("type")
    )
    eff_project = secret_project_id or opts.get("project_id")
    eff_key = (
        secret_manager_key
        or opts.get("key")
        or opts.get("vault_key")
        or opts.get("vault_key_env")
        or opts.get("vault_token_env")
        or opts.get("key_env")
        or opts.get("token_env")
        or opts.get("access_key")
        or opts.get("vault_token")
    )

    if provider == "vault":
        # Enforce that Vault keys come from an environment variable, never clear-text config
        vault_kwargs: Dict[str, Any] = {
            "vault_addr": vault_addr or opts.get("vault_addr"),
            "mount_point": vault_mount or opts.get("mount_point") or opts.get("vault_mount"),
            "namespace": vault_namespace if vault_namespace is not None else opts.get("namespace"),
            "kv_version": opts.get("kv_version") or opts.get("vault_kv_version"),
            "verify": opts.get("verify"),
        }
        if eff_key:
            # Validates and resolves the environment variable immediately
            resolve_secret_env_var(str(eff_key), label="Vault key")
            vault_kwargs["vault_token_env"] = str(eff_key)
        elif opts.get("role_id_env") and opts.get("secret_id_env"):
            vault_kwargs["role_id"] = resolve_secret_env_var(
                str(opts["role_id_env"]), label="Vault AppRole role_id"
            )
            vault_kwargs["secret_id"] = resolve_secret_env_var(
                str(opts["secret_id_env"]), label="Vault AppRole secret_id"
            )
        else:
            # Default to VAULT_TOKEN env var (or VAULT_ROLE_ID + VAULT_SECRET_ID env vars)
            if not (os.environ.get("VAULT_ROLE_ID") and os.environ.get("VAULT_SECRET_ID")):
                resolve_secret_env_var("VAULT_TOKEN", label="Vault key")
                vault_kwargs["vault_token_env"] = "VAULT_TOKEN"

        sm = SecretManager(
            provider="vault",
            **{k: v for k, v in vault_kwargs.items() if v is not None},
        )
    else:
        sm = SecretManager(
            provider="gcp",
            project_id=eff_project,
            key=str(eff_key) if eff_key else None,
            credentials=opts.get("credentials"),
        )

    raw_cache: Dict[Tuple[str, str], str] = {}

    def _fetch_value(
        secret_ref: str,
        default_field: str,
        explicit_field_key: Optional[str],
        version_id: str,
    ) -> str:
        if "#" in secret_ref and not explicit_field_key:
            secret_name, field_key = secret_ref.split("#", 1)
        else:
            secret_name, field_key = secret_ref, explicit_field_key

        if field_key:
            return sm.get_secret(
                secret_id=secret_name,
                project_id=eff_project,
                version_id=version_id,
                secret_key=field_key,
            )

        cache_key = (secret_name, version_id)
        if cache_key not in raw_cache:
            raw_cache[cache_key] = sm.get_secret(
                secret_id=secret_name,
                project_id=eff_project,
                version_id=version_id,
            )
        raw_val = raw_cache[cache_key]

        # If the secret is a JSON object containing 'client_id' / 'client_secret', extract it
        try:
            parsed = json.loads(raw_val)
            if isinstance(parsed, dict) and default_field in parsed:
                extracted = parsed[default_field]
                return extracted if isinstance(extracted, str) else json.dumps(extracted)
        except (ValueError, TypeError):
            pass
        return raw_val

    final_cid = client_id or ""
    final_csec = client_secret or ""

    if need_cid and eff_cid_secret:
        cid_ver = str(opts.get("client_id_version") or "latest")
        final_cid = _fetch_value(
            str(eff_cid_secret),
            "client_id",
            opts.get("client_id_secret_key"),
            cid_ver,
        )
        logger.info("Resolved OAuth2 client_id from %s secret '%s'.", provider, eff_cid_secret)

    if need_csec and eff_csec_secret:
        csec_ver = str(opts.get("client_secret_version") or "latest")
        final_csec = _fetch_value(
            str(eff_csec_secret),
            "client_secret",
            opts.get("client_secret_secret_key"),
            csec_ver,
        )
        logger.info("Resolved OAuth2 client_secret from %s secret '%s'.", provider, eff_csec_secret)

    return final_cid, final_csec


def _is_trusted_token_host(
    target_url: str,
    api_base_url: Optional[str] = None,
    tool_registry: Optional[Any] = None,
    allowed_hosts: Optional[Sequence[str]] = None,
) -> bool:
    """
    Checks whether target_url belongs to a trusted destination where managed
    OAuth2 bearer tokens may be attached. Prevents token leakage to arbitrary
    external hosts (Problem 6).
    """
    try:
        parsed_target = urllib.parse.urlparse(target_url)
        target_hostname = (parsed_target.hostname or "").lower()
        if not target_hostname:
            return False

        if allowed_hosts:
            for ah in allowed_hosts:
                if ah and str(ah).strip().lower() == target_hostname:
                    return True

        if api_base_url:
            parsed_base = urllib.parse.urlparse(api_base_url)
            if (parsed_base.hostname or "").lower() == target_hostname:
                return True

        if tool_registry and getattr(tool_registry, "tools", None):
            for t in tool_registry.tools:
                u = t.get("connection", {}).get("url")
                if u:
                    pb = urllib.parse.urlparse(u)
                    if (pb.hostname or "").lower() == target_hostname:
                        return True
    except Exception:
        return False
    return False


def create_universal_mcp_server(
    client_id: Optional[str] = None,
    client_secret: Optional[str] = None,
    token_url: Optional[str] = None,
    api_base_url: Optional[str] = None,
    scope: Optional[str] = None,
    mock_mode: Optional[bool] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
    registry_source: Optional[str] = None,
    tools_path: Optional[str] = None,
    registry_options: Optional[Dict[str, Any]] = None,
    registry: Optional[ToolRegistry] = None,
    server_config: Optional[Union[str, os.PathLike, Dict[str, Any]]] = None,
    secret_manager_provider: Optional[str] = None,
    secret_manager_key: Optional[str] = None,
    secret_project_id: Optional[str] = None,
    client_id_secret: Optional[str] = None,
    client_secret_secret: Optional[str] = None,
    vault_addr: Optional[str] = None,
    vault_mount: Optional[str] = None,
    vault_namespace: Optional[str] = None,
    secret_manager_options: Optional[Dict[str, Any]] = None,
    gateway_config: Optional[Union[str, os.PathLike, Dict[str, Any], GatewayConfigManager]] = None,
    rate_limit_cache_url: Optional[str] = None,
    gateway: Optional[MCPGateway] = None,
    frontend_auth_config: Optional[
        Union[str, os.PathLike, Dict[str, Any], FrontendAuthConfigManager]
    ] = None,
    frontend_auth_facade: Optional[FrontendAuthFacade] = None,
    agent_onboarding_config: Optional[
        Union[str, os.PathLike, Dict[str, Any], AgentOnboardingPolicy]
    ] = None,
    agent_onboarding: Optional[AgentOnboarding] = None,
    schema_control_enabled: Optional[bool] = None,
    schema_controller: Optional[SchemaController] = None,
    observability_enabled: Optional[bool] = None,
    observability_redis_url: Optional[str] = None,
    observability: Optional[ObservabilityManager] = None,
    policy_manager: Optional[PolicyManager] = None,
    policy_store: Optional[PolicyStore] = None,
    policy_behavior: Optional[PolicyBehavior] = None,
    global_policy: Optional[Union[GlobalPolicy, Dict[str, Any], str]] = None,
    registry_only: Optional[bool] = None,
    disable_call_api: Optional[bool] = None,
    policy_enabled: Optional[bool] = None,
    observability_api_key: Optional[str] = None,
    require_observability_auth: Optional[bool] = None,
    allow_schema_call_override: Optional[bool] = None,
    trust_tool_args_context: Optional[bool] = None,
    ssrf_protection: Optional[bool] = None,
    allow_internal_ips: Optional[bool] = None,
    ssrf_allowed_hosts: Optional[Union[List[str], Set[str], str]] = None,
    tls_certfile: Optional[str] = None,
    tls_keyfile: Optional[str] = None,
    tls_ca_certs: Optional[str] = None,
    tls_client_auth: Optional[bool] = None,
    agent_registration: Optional[bool] = None,
    tool_display_fields: Optional[Union[List[str], Set[str], str]] = None,
    allow_partial_config: Optional[bool] = None,
) -> Any:
    """
    Creates and configures a FastMCP / MCPServer instance to wrap any API.
    All parameters can also be supplied via `server_config` (JSON file path or dict),
    and `client_id` / `client_secret` can be dynamically fetched from HashiCorp Vault
    or Google Secret Manager.
    """
    cfg = load_server_config(server_config) if server_config is not None else {}

    raw_client_id = client_id if client_id is not None else cfg.get("client_id", "")
    raw_client_secret = (
        client_secret if client_secret is not None else cfg.get("client_secret", "")
    )
    resolved_client_id, resolved_client_secret = resolve_oauth_credentials(
        client_id=raw_client_id or None,
        client_secret=raw_client_secret or None,
        secret_manager_provider=(
            secret_manager_provider
            if secret_manager_provider is not None
            else cfg.get("secret_manager_provider")
        ),
        secret_manager_key=(
            secret_manager_key
            if secret_manager_key is not None
            else cfg.get("secret_manager_key")
        ),
        secret_project_id=(
            secret_project_id
            if secret_project_id is not None
            else cfg.get("secret_project_id")
        ),
        client_id_secret=(
            client_id_secret
            if client_id_secret is not None
            else cfg.get("client_id_secret")
        ),
        client_secret_secret=(
            client_secret_secret
            if client_secret_secret is not None
            else cfg.get("client_secret_secret")
        ),
        vault_addr=vault_addr if vault_addr is not None else cfg.get("vault_addr"),
        vault_mount=vault_mount if vault_mount is not None else cfg.get("vault_mount"),
        vault_namespace=(
            vault_namespace
            if vault_namespace is not None
            else cfg.get("vault_namespace")
        ),
        secret_manager_options=(
            secret_manager_options
            if secret_manager_options is not None
            else cfg.get("secret_manager_options")
        ),
    )
    resolved_token_url = (
        token_url if token_url is not None else (cfg.get("token_url") or "http://localhost")
    )
    resolved_api_base_url = (
        api_base_url if api_base_url is not None else (cfg.get("api_base_url") or "http://localhost")
    )
    resolved_scope = (
        scope if scope is not None else (cfg.get("scope") or "default_scope")
    )
    resolved_mock_mode = (
        mock_mode if mock_mode is not None else bool(cfg.get("mock_mode", False))
    )
    resolved_host = host if host is not None else (cfg.get("host") or "127.0.0.1")
    resolved_port = port if port is not None else int(cfg.get("port", 8000))
    resolved_registry_source = (
        registry_source if registry_source is not None else cfg.get("registry_source")
    )
    resolved_tools_path = (
        tools_path if tools_path is not None else cfg.get("tools_path")
    )
    resolved_registry_options = (
        registry_options if registry_options is not None else cfg.get("registry_options")
    )

    api_base_url = resolved_api_base_url

    token_manager = OAuth2TokenManager(
        client_id=resolved_client_id or "",
        client_secret=resolved_client_secret or "",
        token_url=resolved_token_url,
        scope=resolved_scope,
        mock_mode=resolved_mock_mode,
    )
    oauth_configured = bool((resolved_client_id and resolved_client_secret) or resolved_mock_mode)

    # Proxy service and tool registry instances
    tool_registry = registry if registry is not None else _build_tool_registry(
        registry_source=resolved_registry_source,
        tools_path=resolved_tools_path,
        registry_options=resolved_registry_options,
    )

    # Policy Framework (Global & Tool Policies, PolicyStore, PolicyBehavior, PolicyManager)
    resolved_policy_enabled = (
        policy_enabled
        if policy_enabled is not None
        else (
            True
            if (
                global_policy is not None
                or policy_manager is not None
                or policy_store is not None
                or registry_only is not None
                or disable_call_api is not None
            )
            else (
                _parse_bool(cfg["policy_enabled"])
                if cfg.get("policy_enabled") is not None
                else (
                    _parse_bool(os.getenv("POLICY_ENABLED"))
                    if os.getenv("POLICY_ENABLED") is not None
                    else False
                )
            )
        )
    )
    resolved_registry_only = (
        registry_only
        if registry_only is not None
        else (
            _parse_bool(cfg["registry_only"])
            if cfg.get("registry_only") is not None
            else (
                _parse_bool(os.getenv("REGISTRY_ONLY"))
                if os.getenv("REGISTRY_ONLY") is not None
                else True
            )
        )
    )
    resolved_disable_call_api = (
        disable_call_api
        if disable_call_api is not None
        else (
            _parse_bool(cfg["disable_call_api"])
            if cfg.get("disable_call_api") is not None
            else (
                _parse_bool(os.getenv("DISABLE_CALL_API"))
                if os.getenv("DISABLE_CALL_API") is not None
                else False
            )
        )
    )
    resolved_observability_api_key = (
        observability_api_key
        if observability_api_key is not None
        else (
            cfg.get("observability_api_key")
            or os.getenv("OBSERVABILITY_API_KEY")
            or None
        )
    )
    resolved_require_obs_auth = (
        require_observability_auth
        if require_observability_auth is not None
        else (
            _parse_bool(cfg["require_observability_auth"])
            if cfg.get("require_observability_auth") is not None
            else (
                _parse_bool(os.getenv("REQUIRE_OBSERVABILITY_AUTH"))
                if os.getenv("REQUIRE_OBSERVABILITY_AUTH") is not None
                else False
            )
        )
    )

    if policy_manager is not None:
        pol_mgr = policy_manager
        pol_store = pol_mgr.store
    elif policy_store is not None:
        pol_store = policy_store
        pol_mgr = PolicyManager(store=pol_store, behavior=policy_behavior or PolicyBehavior())
    else:
        ps_backend = "memory"
        ps_kwargs: Dict[str, Any] = {}
        if tool_registry.source == "redis" and "client" in tool_registry.options:
            ps_backend = "redis"
            ps_kwargs["redis_client"] = tool_registry.options["client"]
        elif tool_registry.source == "postgres" and "conn" in tool_registry.options:
            ps_backend = "postgres"
            ps_kwargs["postgres_conn"] = tool_registry.options["conn"]
        elif tool_registry.source == "mongodb" and "collection" in tool_registry.options:
            ps_backend = "mongodb"
            ps_kwargs["mongo_collection"] = tool_registry.options["collection"]
        elif tool_registry.source == "firestore" and "collection" in tool_registry.options:
            ps_backend = "firestore"
            ps_kwargs["firestore_collection"] = tool_registry.options["collection"]

        pol_store = PolicyStore(backend=ps_backend, **ps_kwargs)
        pol_mgr = PolicyManager(store=pol_store, behavior=policy_behavior or PolicyBehavior())

    if global_policy is not None:
        if isinstance(global_policy, GlobalPolicy):
            pol_store.set_global_policy(global_policy)
        elif isinstance(global_policy, dict):
            pol_store.set_global_policy(GlobalPolicy.from_dict(global_policy))
        elif isinstance(global_policy, (str, os.PathLike)):
            gp_str = str(global_policy)
            if os.path.exists(gp_str):
                with open(gp_str, "r", encoding="utf-8") as f:
                    content = f.read()
                try:
                    if gp_str.endswith((".yaml", ".yml")) and yaml is not None:
                        parsed = yaml.safe_load(content)
                    else:
                        parsed = json.loads(content)
                except Exception:
                    parsed = yaml.safe_load(content) if yaml else json.loads(content)
                pol_store.set_global_policy(GlobalPolicy.from_dict(parsed))
            else:
                try:
                    parsed = json.loads(gp_str)
                except Exception:
                    parsed = yaml.safe_load(gp_str) if yaml else json.loads(gp_str)
                pol_store.set_global_policy(GlobalPolicy.from_dict(parsed))
    else:
        curr_gp = pol_store.get_global_policy()
        curr_gp.enabled = resolved_policy_enabled
        curr_gp.registry_only = resolved_registry_only
        curr_gp.disable_call_api = resolved_disable_call_api
        pol_store.set_global_policy(curr_gp)

    tool_registry.policy_store = pol_store
    for t_item in tool_registry.tools:
        t_nm = (t_item.get("identity") or {}).get("name") or t_item.get("name")
        if t_nm:
            t_ann = t_item.get("annotations") or {}
            is_write_tool = (t_item.get("connection", {}).get("method", "GET").upper() != "GET")
            hitl_hint = bool(t_ann.get("requireHITLHint", False) and is_write_tool)
            pol_store.ensure_tool_policy(
                t_nm,
                default_if_missing=ToolPolicy(
                    tool_name=t_nm,
                    is_empty=not hitl_hint,
                    require_hitl=hitl_hint or None,
                ),
            )

    resolved_allow_schema_call_override = (
        allow_schema_call_override
        if allow_schema_call_override is not None
        else (
            _parse_bool(cfg["allow_schema_call_override"])
            if cfg.get("allow_schema_call_override") is not None
            else (
                _parse_bool(os.getenv("ALLOW_SCHEMA_CALL_OVERRIDE"))
                if os.getenv("ALLOW_SCHEMA_CALL_OVERRIDE") is not None
                else False
            )
        )
    )
    resolved_trust_tool_args_context = (
        trust_tool_args_context
        if trust_tool_args_context is not None
        else (
            _parse_bool(cfg["trust_tool_args_context"])
            if cfg.get("trust_tool_args_context") is not None
            else (
                _parse_bool(os.getenv("TRUST_TOOL_ARGS_CONTEXT"))
                if os.getenv("TRUST_TOOL_ARGS_CONTEXT") is not None
                else False
            )
        )
    )

    resolved_schema_control_enabled = (
        schema_control_enabled
        if schema_control_enabled is not None
        else (
            _parse_bool(cfg["schema_control_enabled"])
            if cfg.get("schema_control_enabled") is not None
            else (
                _parse_bool(os.getenv("SCHEMA_CONTROL_ENABLED"))
                if os.getenv("SCHEMA_CONTROL_ENABLED") is not None
                else True
            )
        )
    )
    if schema_controller is not None:
        sc_controller = schema_controller
        sc_controller.allow_call_override = resolved_allow_schema_call_override
        sc_controller.register_tools(tool_registry.tools)
    else:
        sc_controller = SchemaController(
            enabled=resolved_schema_control_enabled,
            tools=tool_registry.tools,
            allow_call_override=resolved_allow_schema_call_override,
        )
    resolved_ssrf_protection = (
        _parse_bool(ssrf_protection)
        if ssrf_protection is not None
        else (
            _parse_bool(cfg["ssrf_protection"])
            if cfg.get("ssrf_protection") is not None
            else (
                _parse_bool(os.getenv("SSRF_PROTECTION"))
                if os.getenv("SSRF_PROTECTION") is not None
                else True
            )
        )
    )
    resolved_allow_internal_ips = (
        _parse_bool(allow_internal_ips)
        if allow_internal_ips is not None
        else (
            _parse_bool(cfg["allow_internal_ips"])
            if cfg.get("allow_internal_ips") is not None
            else (
                _parse_bool(os.getenv("ALLOW_INTERNAL_IPS"))
                if os.getenv("ALLOW_INTERNAL_IPS") is not None
                else False
            )
        )
    )
    raw_ssrf_allowed_hosts = (
        ssrf_allowed_hosts
        if ssrf_allowed_hosts is not None
        else (
            cfg.get("ssrf_allowed_hosts")
            or os.getenv("SSRF_ALLOWED_HOSTS")
        )
    )
    effective_ssrf_allowed_hosts: Set[str] = set()
    if raw_ssrf_allowed_hosts:
        if isinstance(raw_ssrf_allowed_hosts, str):
            for h in raw_ssrf_allowed_hosts.split(","):
                if h.strip():
                    effective_ssrf_allowed_hosts.add(h.strip().lower())
        elif isinstance(raw_ssrf_allowed_hosts, (list, set, tuple)):
            for h in raw_ssrf_allowed_hosts:
                if str(h).strip():
                    effective_ssrf_allowed_hosts.add(str(h).strip().lower())

    if resolved_api_base_url:
        p_base = urllib.parse.urlsplit(resolved_api_base_url)
        if p_base.netloc:
            effective_ssrf_allowed_hosts.add(p_base.netloc.lower())
        if p_base.hostname and not p_base.port:
            effective_ssrf_allowed_hosts.add(p_base.hostname.lower())

    for tool_item in getattr(tool_registry, "tools", []):
        if isinstance(tool_item, dict):
            c_url = tool_item.get("connection", {}).get("url")
            if c_url:
                p_tool = urllib.parse.urlsplit(c_url)
                if p_tool.netloc:
                    effective_ssrf_allowed_hosts.add(p_tool.netloc.lower())
                if p_tool.hostname and not p_tool.port:
                    effective_ssrf_allowed_hosts.add(p_tool.hostname.lower())

    proxy = ProxyService(
        schema_controller=sc_controller,
        ssrf_protection=resolved_ssrf_protection,
        allow_internal_ips=resolved_allow_internal_ips,
        ssrf_allowed_hosts=effective_ssrf_allowed_hosts,
    )

    # Gateway configuration manager & request gateway (in-memory or Redis/Valkey cache)
    resolved_gateway_config = (
        gateway_config if gateway_config is not None else cfg.get("gateway_config")
    )
    resolved_cache_url = (
        rate_limit_cache_url
        if rate_limit_cache_url is not None
        else (
            cfg.get("rate_limit_cache_url")
            or os.getenv("RATE_LIMIT_CACHE_URL")
            or os.getenv("GATEWAY_CACHE_URL")
        )
    )
    if gateway is not None:
        mcp_gateway = gateway
        mcp_gateway.trust_tool_args_context = resolved_trust_tool_args_context
        gateway_config_manager = mcp_gateway.config_manager
        gateway_config_manager.register_tools(tool_registry.tools)
        if resolved_gateway_config is not None and not isinstance(
            resolved_gateway_config, GatewayConfigManager
        ):
            gateway_config_manager.load_config(resolved_gateway_config)
    elif isinstance(resolved_gateway_config, GatewayConfigManager):
        gateway_config_manager = resolved_gateway_config
        gateway_config_manager.register_tools(tool_registry.tools)
        mcp_gateway = MCPGateway(
            config_manager=gateway_config_manager,
            store_url=resolved_cache_url,
            trust_tool_args_context=resolved_trust_tool_args_context,
        )
    else:
        gateway_config_manager = GatewayConfigManager(
            config=resolved_gateway_config,
            tools=tool_registry.tools,
        )
        mcp_gateway = MCPGateway(
            config_manager=gateway_config_manager,
            store_url=resolved_cache_url,
            trust_tool_args_context=resolved_trust_tool_args_context,
        )

    # Frontend third-party authentication facade (optional)
    resolved_frontend_auth_config = (
        frontend_auth_config
        if frontend_auth_config is not None
        else (cfg.get("frontend_auth_config") or os.getenv("FRONTEND_AUTH_CONFIG") or None)
    )
    fe_auth_facade: Optional[FrontendAuthFacade] = None
    fe_auth_config_manager: Optional[FrontendAuthConfigManager] = None
    if frontend_auth_facade is not None:
        fe_auth_facade = frontend_auth_facade
        fe_auth_config_manager = frontend_auth_facade.config_manager
    elif resolved_frontend_auth_config is not None:
        fe_auth_config_manager = (
            resolved_frontend_auth_config
            if isinstance(resolved_frontend_auth_config, FrontendAuthConfigManager)
            else FrontendAuthConfigManager(resolved_frontend_auth_config)
        )
        fe_auth_facade = FrontendAuthFacade(fe_auth_config_manager)

    def _format_frontend_auth_error(exc: FrontendAuthError) -> Dict[str, Any]:
        err_dict = exc.to_dict()
        err_dict.setdefault("data", None)
        err_dict.setdefault("result", None)
        err_dict.setdefault("headers", {})
        return err_dict

    def _enrich_gateway_context_from_session(
        gw_ctx: Optional[Dict[str, Any]],
        session: Optional[AuthSession],
    ) -> Optional[Dict[str, Any]]:
        merged_ctx = dict(gw_ctx) if isinstance(gw_ctx, dict) else {}
        if session is not None and fe_auth_config_manager is not None:
            provider = fe_auth_config_manager.providers.get(session.provider_id)
            if provider is not None and provider.workflow.propagate_user_to_gateway:
                if session.user_id:
                    merged_ctx["user_id"] = session.user_id
                if session.session_id:
                    merged_ctx["session_id"] = session.session_id
        if not resolved_trust_tool_args_context:
            if session is None or not getattr(session, "user_id", None):
                merged_ctx.pop("user_id", None)
            if session is None or not getattr(session, "session_id", None):
                merged_ctx.pop("session_id", None)
            merged_ctx.pop("ip", None)
            merged_ctx.pop("client_ip", None)
        return merged_ctx

    # Agent Onboarding, Permissioning, PermissionController, and PermissionRequestHandler
    resolved_agent_onboarding_config = (
        agent_onboarding_config
        if agent_onboarding_config is not None
        else (cfg.get("agent_onboarding_config") or os.getenv("AGENT_ONBOARDING_CONFIG") or None)
    )
    if agent_onboarding is not None:
        onboarding_mgr = agent_onboarding
        if onboarding_mgr.permissioning._known_endpoints_provider is None:
            onboarding_mgr.permissioning._known_endpoints_provider = tool_registry
    else:
        onboarding_mgr = AgentOnboarding(
            policy=resolved_agent_onboarding_config,
            known_endpoints_provider=tool_registry,
        )
    permissioning_mgr = onboarding_mgr.permissioning
    permission_controller = onboarding_mgr.permission_controller
    permission_request_handler = onboarding_mgr.permission_request_handler

    raw_reg = (
        agent_registration
        if agent_registration is not None
        else (
            cfg.get("agent_registration")
            if "agent_registration" in cfg
            else (
                cfg.get("require_agent_registration")
                if "require_agent_registration" in cfg
                else (
                    cfg.get("enforce_agent_registration")
                    if "enforce_agent_registration" in cfg
                    else (
                        cfg.get("enforce_agent_permissions")
                        if "enforce_agent_permissions" in cfg
                        else (
                            os.getenv("AGENT_REGISTRATION")
                            or os.getenv("REQUIRE_AGENT_REGISTRATION")
                            or os.getenv("ENFORCE_AGENT_PERMISSIONS")
                        )
                    )
                )
            )
        )
    )
    resolved_agent_registration: Optional[bool] = (
        _parse_bool(raw_reg) if raw_reg is not None else None
    )
    if resolved_agent_registration is not None:
        onboarding_mgr.policy.enforce_agent_permissions = resolved_agent_registration
        permission_controller.enforce_for_all_requests = resolved_agent_registration

    raw_display_fields = (
        tool_display_fields
        if tool_display_fields is not None
        else (
            cfg.get("tool_display_fields")
            if "tool_display_fields" in cfg
            else (
                cfg.get("display_fields")
                if "display_fields" in cfg
                else (
                    cfg.get("tool_fields")
                    if "tool_fields" in cfg
                    else (
                        os.getenv("TOOL_DISPLAY_FIELDS")
                        or os.getenv("DISPLAY_FIELDS")
                    )
                )
            )
        )
    )
    resolved_tool_display_fields = (
        _normalize_fields_list(raw_display_fields) if raw_display_fields else None
    )

    raw_partial = (
        allow_partial_config
        if allow_partial_config is not None
        else (
            cfg.get("allow_partial_config")
            if "allow_partial_config" in cfg
            else (
                cfg.get("partial_config")
                if "partial_config" in cfg
                else (
                    cfg.get("partial_config_enabled")
                    if "partial_config_enabled" in cfg
                    else (
                        os.getenv("ALLOW_PARTIAL_CONFIG")
                        or os.getenv("PARTIAL_CONFIG")
                    )
                )
            )
        )
    )
    resolved_allow_partial_config: bool = (
        _parse_bool(raw_partial) if raw_partial is not None else True
    )

    def _extract_agent_credentials(
        agent_context: Optional[Dict[str, Any]] = None,
        gateway_context: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        runtime_hdrs = _extract_incoming_mcp_auth_headers()
        call_hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        merged_hdrs = {**call_hdrs, **runtime_hdrs}
        ag_ctx = agent_context if isinstance(agent_context, dict) else {}
        gw_ctx = gateway_context if isinstance(gateway_context, dict) else {}

        eff_agent_id = (
            ag_ctx.get("agent_id")
            or gw_ctx.get("agent_id")
            or merged_hdrs.get("x-agent-id")
            or merged_hdrs.get("x-mcp-agent-id")
        )
        eff_agent_token = (
            ag_ctx.get("agent_token")
            or gw_ctx.get("agent_token")
            or merged_hdrs.get("x-agent-token")
            or merged_hdrs.get("x-mcp-agent-token")
        )
        eff_ip = (
            (
                merged_hdrs["x-forwarded-for"].split(",")[0].strip()
                if "x-forwarded-for" in merged_hdrs
                else None
            )
            or merged_hdrs.get("x-real-ip")
        )
        if not eff_ip and resolved_trust_tool_args_context:
            eff_ip = (
                ag_ctx.get("agent_ip_address")
                or ag_ctx.get("client_ip")
                or gw_ctx.get("ip")
                or gw_ctx.get("client_ip")
            )
        return (
            str(eff_agent_id) if eff_agent_id else None,
            str(eff_agent_token) if eff_agent_token else None,
            str(eff_ip) if eff_ip else None,
        )

    def _format_permission_error(check_res: PermissionCheckResult) -> Dict[str, Any]:
        err_dict = check_res.to_dict()
        err_dict.setdefault("data", None)
        err_dict.setdefault("result", None)
        err_dict.setdefault("headers", {})
        if "error_code" not in err_dict and err_dict.get("reason"):
            err_dict["error_code"] = err_dict["reason"]
        return err_dict

    # Separate Observability Manager & Database (in-memory or dedicated Redis/Valkey)
    resolved_obs_enabled = (
        observability_enabled
        if observability_enabled is not None
        else (
            _parse_bool(cfg["observability_enabled"])
            if cfg.get("observability_enabled") is not None
            else (
                _parse_bool(os.getenv("OBSERVABILITY_ENABLED"))
                if os.getenv("OBSERVABILITY_ENABLED") is not None
                else True
            )
        )
    )
    resolved_obs_redis_url = (
        observability_redis_url
        if observability_redis_url is not None
        else (cfg.get("observability_redis_url") or os.getenv("OBSERVABILITY_REDIS_URL") or None)
    )
    if observability is not None:
        obs_mgr = observability
        obs_mgr.gateway_db = mcp_gateway.db
        obs_mgr.tool_registry = tool_registry
        obs_mgr.agent_onboarding = onboarding_mgr
    else:
        obs_mgr = ObservabilityManager(
            enabled=resolved_obs_enabled,
            redis_url=resolved_obs_redis_url,
            gateway_db=mcp_gateway.db,
            tool_registry=tool_registry,
            agent_onboarding=onboarding_mgr,
        )

    resolved_tls_certfile = (
        tls_certfile
        if tls_certfile is not None
        else (cfg.get("tls_certfile") or os.getenv("TLS_CERTFILE") or None)
    )
    resolved_tls_keyfile = (
        tls_keyfile
        if tls_keyfile is not None
        else (cfg.get("tls_keyfile") or os.getenv("TLS_KEYFILE") or None)
    )
    resolved_tls_ca_certs = (
        tls_ca_certs
        if tls_ca_certs is not None
        else (cfg.get("tls_ca_certs") or os.getenv("TLS_CA_CERTS") or None)
    )
    resolved_tls_client_auth = (
        tls_client_auth
        if tls_client_auth is not None
        else (
            _parse_bool(cfg["tls_client_auth"])
            if cfg.get("tls_client_auth") is not None
            else _parse_bool(os.getenv("TLS_CLIENT_AUTH", "false"))
        )
    )

    init_kwargs: Dict[str, Any] = {}
    init_sig = inspect.signature(FastMCP.__init__)
    if "host" in init_sig.parameters and init_sig.parameters["host"].kind != inspect.Parameter.VAR_KEYWORD:
        init_kwargs["host"] = resolved_host
    if "port" in init_sig.parameters and init_sig.parameters["port"].kind != inspect.Parameter.VAR_KEYWORD:
        init_kwargs["port"] = resolved_port

    server = FastMCP(
        name="Universal API Proxy",
        instructions=(
            "MCP Server for any API. "
            "A scalable microservice to execute arbitrary API calls on behalf of agents. "
            "Allows to list tools, filter tools, search tools and execute a given tool. "
            "OAuth2 Bearer authentication, token renewal, throttling, rate limiting, "
            "and idempotency are handled automatically."
        ),
        **init_kwargs,
    )

    # Expose components on the server instance for programmatic inspection / lifecycle management
    server.tls_config = {
        "enabled": bool(resolved_tls_certfile and resolved_tls_keyfile),
        "certfile": resolved_tls_certfile,
        "keyfile": resolved_tls_keyfile,
        "ca_certs": resolved_tls_ca_certs,
        "client_auth": resolved_tls_client_auth,
        "host": resolved_host,
        "port": resolved_port,
    }
    server.token_manager = token_manager
    server.backend_auth = token_manager
    server.frontend_auth = fe_auth_facade
    server.frontend_auth_config_manager = fe_auth_config_manager
    server.agent_onboarding = onboarding_mgr
    server.agent_permissioning = permissioning_mgr
    server.permission_controller = permission_controller
    server.permission_request_handler = permission_request_handler
    server.schema_controller = sc_controller
    server.observability = obs_mgr
    server.observability_db = obs_mgr.db
    def _get_obs_client() -> Any:
        if ObservabilityClient is None:
            raise RuntimeError("observability_client is not installed in this environment.")
        return ObservabilityClient(manager=obs_mgr)

    server.get_observability_client = _get_obs_client
    server.proxy = proxy
    server.registry = tool_registry
    server.gateway_config_manager = gateway_config_manager
    server.gateway = mcp_gateway
    server.gateway_db = mcp_gateway.db
    server.policy_manager = pol_mgr
    server.policy_store = pol_store
    server.policy_behavior = pol_mgr.behavior
    server.observability_api_key = resolved_observability_api_key
    server.require_observability_auth = resolved_require_obs_auth

    if hasattr(server, "custom_route"):
        import hmac as _hmac
        from starlette.responses import JSONResponse, PlainTextResponse

        def _extract_http_client_ip(req: Any) -> Optional[str]:
            xff = req.headers.get("x-forwarded-for")
            if xff:
                return str(xff).split(",")[0].strip()
            xri = req.headers.get("x-real-ip")
            if xri:
                return str(xri).strip()
            client_obj = getattr(req, "client", None)
            host_val = getattr(client_obj, "host", None)
            return str(host_val) if host_val else None

        def _verify_admin_key(req: Any) -> Optional[Any]:
            expected_key = onboarding_mgr.policy.resolved_admin_api_key
            if not expected_key:
                return None
            provided = (
                req.headers.get("x-admin-api-key")
                or (
                    req.headers.get("authorization", "")[7:].strip()
                    if req.headers.get("authorization", "").lower().startswith("bearer ")
                    else ""
                )
            )
            if not provided or not _hmac.compare_digest(str(provided), str(expected_key)):
                return JSONResponse(
                    {"error": "Unauthorized admin request.", "success": False},
                    status_code=401,
                )
            return None

        def _verify_obs_auth(req: Any) -> Optional[Any]:
            obs_key = resolved_observability_api_key
            admin_key = onboarding_mgr.policy.resolved_admin_api_key
            require_auth = resolved_require_obs_auth or bool(obs_key)
            if not require_auth:
                return None
            provided = (
                req.headers.get("x-observability-api-key")
                or req.headers.get("x-admin-api-key")
                or (
                    req.headers.get("authorization", "")[7:].strip()
                    if req.headers.get("authorization", "").lower().startswith("bearer ")
                    else ""
                )
            )
            valid = False
            if obs_key and _hmac.compare_digest(str(provided), str(obs_key)):
                valid = True
            elif admin_key and _hmac.compare_digest(str(provided), str(admin_key)):
                valid = True
            if not valid:
                return JSONResponse(
                    {"error": "Unauthorized observability request.", "success": False},
                    status_code=401,
                )
            return None

        @server.custom_route("/healthz", methods=["GET"], include_in_schema=False)
        async def _healthz(_request: Any) -> Any:
            return JSONResponse({"status": "ok"})

        @server.custom_route("/readyz", methods=["GET"], include_in_schema=False)
        async def _readyz(_request: Any) -> Any:
            return JSONResponse(
                {
                    "status": "ready",
                    "tls_enabled": bool(server.tls_config.get("enabled")),
                    "registry_source": tool_registry.source,
                    "loaded_tools": len(tool_registry.tools),
                    "rate_limit_store": mcp_gateway.db.store_backend,
                    "observability_store": obs_mgr.db.backend,
                    "observability_tls": getattr(obs_mgr.db, "tls_enabled", False),
                    "frontend_auth_enabled": fe_auth_facade is not None,
                    "onboarded_agents": len(onboarding_mgr.list_agents()),
                    "policy_enabled": pol_store.get_global_policy().enabled,
                    "registry_only": pol_store.get_global_policy().registry_only,
                }
            )

        def _parse_obs_query_params(qp: Any) -> Dict[str, Any]:
            return {
                "session_id": qp.get("session_id"),
                "user_id": qp.get("user_id"),
                "org_id": qp.get("org_id") or qp.get("organization_id"),
                "tool_call_id": qp.get("tool_call_id") or qp.get("unique_tool_call_id"),
                "agent_id": qp.get("agent_id") or qp.get("an_agent_id"),
                "date": qp.get("date"),
                "start_date": qp.get("start_date"),
                "end_date": qp.get("end_date"),
                "query": qp.get("query") or qp.get("q"),
                "limit": int(qp["limit"]) if qp.get("limit") else None,
                "offset": int(qp["offset"]) if qp.get("offset") else 0,
            }

        @server.custom_route(
            "/observability/tool-calls", methods=["GET"], include_in_schema=False
        )
        async def _obs_tool_calls(request: Any) -> Any:
            denied_auth = _verify_obs_auth(request)
            if denied_auth is not None:
                return denied_auth
            qp = request.query_params
            fk = _parse_obs_query_params(qp)
            items = obs_mgr.db.query_tool_calls(**fk)
            fmt = qp.get("format")
            if fmt and fmt.lower() != "json":
                rendered = format_observability_payload(
                    fmt,
                    tool_calls=items,
                    system_events=[],
                    server_status=obs_mgr.collect_server_status(),
                )
                if isinstance(rendered, str):
                    return PlainTextResponse(rendered)
                return JSONResponse(rendered)
            return JSONResponse({"tool_calls": items, "total": len(items)})

        @server.custom_route("/observability/system", methods=["GET"], include_in_schema=False)
        async def _obs_system(request: Any) -> Any:
            denied_auth = _verify_obs_auth(request)
            if denied_auth is not None:
                return denied_auth
            qp = request.query_params
            fk = _parse_obs_query_params(qp)
            fk["category"] = qp.get("category")
            fk["severity"] = qp.get("severity")
            status_snap = obs_mgr.collect_server_status()
            events = obs_mgr.db.query_system_events(**fk)
            return JSONResponse(
                {
                    "server_status": status_snap,
                    "system_events": events,
                    "total_events": len(events),
                }
            )

        @server.custom_route("/observability/export", methods=["GET"], include_in_schema=False)
        async def _obs_export(request: Any) -> Any:
            denied_auth = _verify_obs_auth(request)
            if denied_auth is not None:
                return denied_auth
            qp = request.query_params
            fk = _parse_obs_query_params(qp)
            tool_calls = obs_mgr.db.query_tool_calls(**fk)
            ev_fk = dict(fk)
            ev_fk["category"] = qp.get("category")
            ev_fk["severity"] = qp.get("severity")
            events = obs_mgr.db.query_system_events(**ev_fk)
            platform = qp.get("format") or qp.get("platform") or "json"
            try:
                rendered = format_observability_payload(
                    platform,
                    tool_calls=tool_calls,
                    system_events=events,
                    server_status=obs_mgr.collect_server_status(),
                )
            except ValueError as exc:
                return JSONResponse({"error": str(exc), "success": False}, status_code=400)
            if isinstance(rendered, str):
                return PlainTextResponse(rendered)
            return JSONResponse(rendered)

        @server.custom_route("/observability/metrics", methods=["GET"], include_in_schema=False)
        async def _obs_metrics(request: Any) -> Any:
            denied_auth = _verify_obs_auth(request)
            if denied_auth is not None:
                return denied_auth
            rendered = format_observability_payload(
                "prometheus",
                tool_calls=obs_mgr.db.query_tool_calls(),
                system_events=obs_mgr.db.query_system_events(),
                server_status=obs_mgr.collect_server_status(),
            )
            return PlainTextResponse(str(rendered))

        @server.custom_route("/observability/ping", methods=["POST"], include_in_schema=False)
        async def _obs_ping(request: Any) -> Any:
            denied_auth = _verify_obs_auth(request)
            if denied_auth is not None:
                return denied_auth
            body_json: Dict[str, Any] = {}
            try:
                body_json = await request.json()
            except Exception:
                pass
            subsystems = obs_mgr.check_subsystems_health()
            endpoint_probe: Optional[Dict[str, Any]] = None
            if body_json.get("url"):
                endpoint_probe = await obs_mgr.probe_endpoint_ping(str(body_json["url"]))
            resp_payload: Dict[str, Any] = {
                "subsystems": subsystems,
                "endpoint_probe": endpoint_probe,
            }
            if endpoint_probe is not None and "reachable" in endpoint_probe:
                resp_payload["reachable"] = endpoint_probe["reachable"]
            return JSONResponse(resp_payload)

        @server.custom_route("/agents/onboard", methods=["POST"], include_in_schema=False)
        async def _agents_onboard(request: Any) -> Any:
            try:
                body_json = await request.json()
            except Exception:
                return JSONResponse(
                    {"error": "Invalid JSON request body.", "success": False},
                    status_code=400,
                )
            res = onboarding_mgr.onboard_agent(
                body_json,
                client_ip=_extract_http_client_ip(request),
            )
            return JSONResponse(res.to_dict(include_token=True), status_code=res.status_code)

        @server.custom_route("/agents", methods=["GET"], include_in_schema=False)
        async def _agents_list(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            status_filter = request.query_params.get("status")
            agents = [
                rec.to_dict(include_token=False)
                for rec in onboarding_mgr.list_agents(status=status_filter)
            ]
            return JSONResponse({"agents": agents, "total": len(agents)})

        @server.custom_route(
            "/agents/permissions/request", methods=["POST"], include_in_schema=False
        )
        async def _agents_request_permissions(request: Any) -> Any:
            try:
                body_json = await request.json()
            except Exception:
                return JSONResponse(
                    {"error": "Invalid JSON request body.", "success": False},
                    status_code=400,
                )
            aid = body_json.get("agent_id") or request.headers.get("x-agent-id")
            atok = body_json.get("agent_token") or request.headers.get("x-agent-token")
            perms = (
                body_json.get("permissions")
                or body_json.get("requested_permissions")
                or body_json.get("endpoints")
                or []
            )
            try:
                perm_req = permission_request_handler.submit_request(
                    str(aid or ""),
                    perms,
                    reason=body_json.get("reason"),
                    agent_token=atok,
                )
                return JSONResponse({"success": True, **perm_req.to_dict()})
            except PermissionError as exc:
                return JSONResponse({"error": str(exc), "success": False}, status_code=403)
            except ValueError as exc:
                return JSONResponse({"error": str(exc), "success": False}, status_code=400)

        @server.custom_route(
            "/agents/permissions/requests", methods=["GET"], include_in_schema=False
        )
        async def _agents_list_permission_requests(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            qp = request.query_params
            items = [
                r.to_dict()
                for r in permission_request_handler.list_requests(
                    agent_id=qp.get("agent_id"),
                    status=qp.get("status"),
                )
            ]
            return JSONResponse({"requests": items, "total": len(items)})

        @server.custom_route(
            "/agents/permissions/requests/{request_id}/approve",
            methods=["POST"],
            include_in_schema=False,
        )
        async def _agents_approve_permission_request(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            req_id = request.path_params["request_id"]
            body_json: Dict[str, Any] = {}
            try:
                body_json = await request.json()
            except Exception:
                pass
            try:
                resolved = permission_request_handler.approve_request(
                    req_id,
                    permissions=body_json.get("permissions"),
                    approved_by=str(body_json.get("approved_by") or "server"),
                    note=body_json.get("note"),
                )
                return JSONResponse({"success": True, **resolved.to_dict()})
            except KeyError as exc:
                return JSONResponse({"error": str(exc), "success": False}, status_code=404)
            except ValueError as exc:
                return JSONResponse({"error": str(exc), "success": False}, status_code=400)

        @server.custom_route(
            "/agents/permissions/requests/{request_id}/reject",
            methods=["POST"],
            include_in_schema=False,
        )
        async def _agents_reject_permission_request(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            req_id = request.path_params["request_id"]
            body_json: Dict[str, Any] = {}
            try:
                body_json = await request.json()
            except Exception:
                pass
            try:
                resolved = permission_request_handler.reject_request(
                    req_id,
                    rejected_by=str(body_json.get("rejected_by") or "server"),
                    reason=body_json.get("reason"),
                )
                return JSONResponse({"success": True, **resolved.to_dict()})
            except KeyError as exc:
                return JSONResponse({"error": str(exc), "success": False}, status_code=404)

        @server.custom_route(
            "/agents/{agent_id}/permissions", methods=["GET"], include_in_schema=False
        )
        async def _agent_get_permissions(request: Any) -> Any:
            aid = request.path_params["agent_id"]
            rec = onboarding_mgr.get_agent(aid)
            if rec is None:
                return JSONResponse(
                    {"error": f"Agent '{aid}' not found.", "success": False},
                    status_code=404,
                )
            return JSONResponse(
                {
                    "agent": rec.to_dict(include_token=False),
                    "permissions": permissioning_mgr.get_permissions(aid),
                }
            )

        @server.custom_route(
            "/agents/{agent_id}/permissions/approve",
            methods=["POST"],
            include_in_schema=False,
        )
        async def _agent_approve_permissions(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            aid = request.path_params["agent_id"]
            if onboarding_mgr.get_agent(aid) is None:
                return JSONResponse(
                    {"error": f"Agent '{aid}' not found.", "success": False},
                    status_code=404,
                )
            body_json: Dict[str, Any] = {}
            try:
                body_json = await request.json()
            except Exception:
                pass
            state = permissioning_mgr.approve_permissions(
                aid,
                permissions=body_json.get("permissions"),
                approved_by=str(body_json.get("approved_by") or "server"),
                note=body_json.get("note"),
            )
            return JSONResponse({"success": True, **state})

        @server.custom_route(
            "/agents/{agent_id}/permissions/add",
            methods=["POST"],
            include_in_schema=False,
        )
        async def _agent_add_permissions(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            aid = request.path_params["agent_id"]
            if onboarding_mgr.get_agent(aid) is None:
                return JSONResponse(
                    {"error": f"Agent '{aid}' not found.", "success": False},
                    status_code=404,
                )
            body_json = await request.json()
            if body_json.get("all"):
                state = permissioning_mgr.add_all_permissions(
                    aid,
                    added_by=str(body_json.get("added_by") or "server"),
                    note=body_json.get("note"),
                )
            else:
                state = permissioning_mgr.add_permissions(
                    aid,
                    body_json.get("permissions") or [],
                    added_by=str(body_json.get("added_by") or "server"),
                    note=body_json.get("note"),
                )
            return JSONResponse({"success": True, **state})

        @server.custom_route(
            "/agents/{agent_id}/permissions/add-all",
            methods=["POST"],
            include_in_schema=False,
        )
        async def _agent_add_all_permissions(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            aid = request.path_params["agent_id"]
            if onboarding_mgr.get_agent(aid) is None:
                return JSONResponse(
                    {"error": f"Agent '{aid}' not found.", "success": False},
                    status_code=404,
                )
            state = permissioning_mgr.add_all_permissions(aid)
            return JSONResponse({"success": True, **state})

        @server.custom_route(
            "/agents/{agent_id}/permissions/remove",
            methods=["POST"],
            include_in_schema=False,
        )
        async def _agent_remove_permissions(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            aid = request.path_params["agent_id"]
            if onboarding_mgr.get_agent(aid) is None:
                return JSONResponse(
                    {"error": f"Agent '{aid}' not found.", "success": False},
                    status_code=404,
                )
            body_json = await request.json()
            if body_json.get("all"):
                state = permissioning_mgr.remove_all_permissions(
                    aid,
                    removed_by=str(body_json.get("removed_by") or "server"),
                    note=body_json.get("note"),
                )
            else:
                state = permissioning_mgr.remove_permissions(
                    aid,
                    body_json.get("permissions") or [],
                    removed_by=str(body_json.get("removed_by") or "server"),
                    note=body_json.get("note"),
                )
            return JSONResponse({"success": True, **state})

        @server.custom_route(
            "/agents/{agent_id}/permissions/remove-all",
            methods=["POST"],
            include_in_schema=False,
        )
        async def _agent_remove_all_permissions(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            aid = request.path_params["agent_id"]
            if onboarding_mgr.get_agent(aid) is None:
                return JSONResponse(
                    {"error": f"Agent '{aid}' not found.", "success": False},
                    status_code=404,
                )
            state = permissioning_mgr.remove_all_permissions(aid)
            return JSONResponse({"success": True, **state})

        @server.custom_route(
            "/agents/{agent_id}/revoke",
            methods=["POST"],
            include_in_schema=False,
        )
        async def _agent_revoke(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            aid = request.path_params["agent_id"]
            body_json: Dict[str, Any] = {}
            try:
                body_json = await request.json()
            except Exception:
                pass
            try:
                rec = onboarding_mgr.revoke_agent(aid, reason=body_json.get("reason"))
                return JSONResponse({"success": True, **rec.to_dict(include_token=False)})
            except KeyError as exc:
                return JSONResponse({"error": str(exc), "success": False}, status_code=404)

        @server.custom_route("/policies/global", methods=["GET"], include_in_schema=False)
        async def _get_global_policy(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            return JSONResponse(pol_store.get_global_policy().to_dict())

        @server.custom_route("/policies/global", methods=["PUT"], include_in_schema=False)
        async def _set_global_policy(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            try:
                body_json = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON request body.", "success": False}, status_code=400)
            gp = GlobalPolicy.from_dict(body_json)
            pol_store.set_global_policy(gp)
            return JSONResponse({"success": True, "policy": gp.to_dict()})

        @server.custom_route("/policies/tools", methods=["GET"], include_in_schema=False)
        async def _list_tool_policies(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            policies = [tp.to_dict() for tp in pol_store.list_tool_policies()]
            return JSONResponse({"tool_policies": policies, "total": len(policies)})

        @server.custom_route("/policies/tools/{tool_name}", methods=["GET"], include_in_schema=False)
        async def _get_tool_policy(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            tool_name = request.path_params.get("tool_name", "")
            tp = pol_store.get_tool_policy(tool_name)
            if tp is None:
                return JSONResponse({"error": f"Tool policy for '{tool_name}' not found.", "success": False}, status_code=404)
            return JSONResponse(tp.to_dict())

        @server.custom_route("/policies/tools/{tool_name}", methods=["PUT"], include_in_schema=False)
        async def _set_tool_policy(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            tool_name = request.path_params.get("tool_name", "")
            try:
                body_json = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON request body.", "success": False}, status_code=400)
            tp = ToolPolicy.from_dict(body_json, tool_name=tool_name)
            pol_store.set_tool_policy(tp)
            return JSONResponse({"success": True, "policy": tp.to_dict()})

        @server.custom_route("/policies/precedence", methods=["GET"], include_in_schema=False)
        async def _get_policy_precedence(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            return JSONResponse(pol_mgr.get_precedence_config())

        @server.custom_route("/policies/precedence", methods=["PUT"], include_in_schema=False)
        async def _set_policy_precedence(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            try:
                body_json = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON request body.", "success": False}, status_code=400)
            res = pol_mgr.configure_precedence(
                tool_supersedes_global=body_json.get("tool_supersedes_global"),
                override_strategy=body_json.get("override_strategy"),
                allowed_override_fields=body_json.get("allowed_override_fields"),
                locked_fields=body_json.get("locked_fields"),
            )
            return JSONResponse({"success": True, "precedence": res})

        @server.custom_route("/policies/bundle", methods=["GET"], include_in_schema=False)
        async def _get_policy_bundle(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            return JSONResponse(pol_store.export_to_dict())

        @server.custom_route("/policies/apply", methods=["POST"], include_in_schema=False)
        async def _apply_policy_bundle(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            try:
                content_type = request.headers.get("content-type", "")
                if "yaml" in content_type:
                    raw_body = (await request.body()).decode("utf-8")
                    if yaml is None:
                        return JSONResponse({"error": "PyYAML is not installed.", "success": False}, status_code=500)
                    body_data = yaml.safe_load(raw_body)
                else:
                    body_data = await request.json()
            except Exception as exc:
                return JSONResponse({"error": f"Failed to parse policy bundle: {exc}", "success": False}, status_code=400)

            overwrite = True
            if request.query_params.get("overwrite", "").lower() in ("0", "false", "no"):
                overwrite = False

            imported = pol_store.import_from_dict(body_data, overwrite=overwrite)
            return JSONResponse({"success": True, "imported": imported})

        @server.custom_route("/policies/tools/{tool_name}", methods=["DELETE"], include_in_schema=False)
        async def _delete_tool_policy(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            tool_name = request.path_params.get("tool_name", "")
            deleted = pol_store.delete_tool_policy(tool_name)
            return JSONResponse({"success": deleted, "deleted": deleted})

        @server.custom_route("/approvals", methods=["GET"], include_in_schema=False)
        async def _list_approvals(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            status = request.query_params.get("status")
            approvals = pol_mgr.list_pending_approvals(status=status)
            return JSONResponse({"approvals": approvals, "total": len(approvals)})

        @server.custom_route("/approvals/{approval_id}/approve", methods=["POST"], include_in_schema=False)
        async def _approve_request_route(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            approval_id = request.path_params.get("approval_id", "")
            approver = None
            try:
                body_json = await request.json()
                approver = body_json.get("approver")
            except Exception:
                pass
            res = pol_mgr.approve_request(approval_id, approver=approver)
            if not res:
                return JSONResponse({"error": f"Approval '{approval_id}' not found.", "success": False}, status_code=404)
            return JSONResponse({"success": True, "approval": res})

        @server.custom_route("/approvals/{approval_id}/reject", methods=["POST"], include_in_schema=False)
        async def _reject_request_route(request: Any) -> Any:
            denied_resp = _verify_admin_key(request)
            if denied_resp is not None:
                return denied_resp
            approval_id = request.path_params.get("approval_id", "")
            reason = None
            try:
                body_json = await request.json()
                reason = body_json.get("reason")
            except Exception:
                pass
            res = pol_mgr.reject_request(approval_id, reason=reason)
            if not res:
                return JSONResponse({"error": f"Approval '{approval_id}' not found.", "success": False}, status_code=404)
            return JSONResponse({"success": True, "approval": res})

        if fe_auth_facade is not None:

            @server.custom_route("/auth/providers", methods=["GET"], include_in_schema=False)
            async def _auth_providers(_request: Any) -> Any:
                assert fe_auth_config_manager is not None
                return JSONResponse(fe_auth_config_manager.to_dict(redact_secrets=True))

            @server.custom_route("/auth/oauth/authorize", methods=["GET"], include_in_schema=False)
            async def _auth_oauth_authorize(request: Any) -> Any:
                assert fe_auth_facade is not None
                qp = dict(request.query_params)
                try:
                    info = fe_auth_facade.create_oauth_authorization_url(
                        provider_id=qp.get("provider"),
                        redirect_uri=qp.get("redirect_uri"),
                        scope=qp.get("scope"),
                        state=qp.get("state"),
                    )
                    return JSONResponse(info)
                except FrontendAuthError as exc:
                    return JSONResponse(exc.to_dict(), status_code=exc.status_code)

            @server.custom_route(
                "/auth/oauth/callback", methods=["GET", "POST"], include_in_schema=False
            )
            async def _auth_oauth_callback(request: Any) -> Any:
                assert fe_auth_facade is not None
                payload: Dict[str, Any] = dict(request.query_params)
                if request.method == "POST":
                    try:
                        payload.update(await request.json())
                    except Exception:
                        pass
                try:
                    sess = await fe_auth_facade.exchange_oauth_code(
                        str(payload.get("code") or ""),
                        state=payload.get("state"),
                        redirect_uri=payload.get("redirect_uri"),
                        code_verifier=payload.get("code_verifier"),
                        provider_id=payload.get("provider"),
                    )
                    return JSONResponse(sess.to_dict(include_tokens=True))
                except FrontendAuthError as exc:
                    return JSONResponse(exc.to_dict(), status_code=exc.status_code)

            @server.custom_route("/auth/login", methods=["POST"], include_in_schema=False)
            async def _auth_login(request: Any) -> Any:
                assert fe_auth_facade is not None
                try:
                    body_json = await request.json()
                except Exception:
                    return JSONResponse(
                        {"error": "Invalid JSON request body.", "success": False},
                        status_code=400,
                    )
                try:
                    sess = await fe_auth_facade.authenticate(body_json)
                    return JSONResponse(sess.to_dict(include_tokens=True))
                except FrontendAuthError as exc:
                    return JSONResponse(exc.to_dict(), status_code=exc.status_code)

            @server.custom_route("/auth/refresh", methods=["POST"], include_in_schema=False)
            async def _auth_refresh(request: Any) -> Any:
                assert fe_auth_facade is not None
                try:
                    body_json = await request.json()
                except Exception:
                    return JSONResponse(
                        {"error": "Invalid JSON request body.", "success": False},
                        status_code=400,
                    )
                try:
                    target = (
                        fe_auth_facade.get_session(str(body_json["session_id"]))
                        if body_json.get("session_id")
                        else None
                    ) or str(body_json.get("refresh_token") or "")
                    sess = await fe_auth_facade.refresh_session(
                        target,
                        provider_id=body_json.get("provider"),
                    )
                    return JSONResponse(sess.to_dict(include_tokens=True))
                except FrontendAuthError as exc:
                    return JSONResponse(exc.to_dict(), status_code=exc.status_code)

            @server.custom_route("/auth/verify", methods=["POST"], include_in_schema=False)
            async def _auth_verify(request: Any) -> Any:
                assert fe_auth_facade is not None
                auth_hdr = request.headers.get("authorization", "")
                token_val = (
                    auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
                )
                provider_id: Optional[str] = None
                if not token_val:
                    try:
                        body_json = await request.json()
                        token_val = str(
                            body_json.get("access_token") or body_json.get("token") or ""
                        )
                        provider_id = body_json.get("provider")
                    except Exception:
                        pass
                try:
                    sess = await fe_auth_facade.verify_token(token_val, provider_id=provider_id)
                    return JSONResponse({"valid": True, "session": sess.to_dict()})
                except FrontendAuthError as exc:
                    return JSONResponse(exc.to_dict(), status_code=exc.status_code)

            @server.custom_route("/auth/logout", methods=["POST"], include_in_schema=False)
            async def _auth_logout(request: Any) -> Any:
                assert fe_auth_facade is not None
                body_json: Dict[str, Any] = {}
                try:
                    body_json = await request.json()
                except Exception:
                    pass
                revoked = await fe_auth_facade.revoke(
                    session_id=body_json.get("session_id"),
                    access_token=body_json.get("access_token") or body_json.get("token"),
                    provider_id=body_json.get("provider"),
                )
                return JSONResponse({"revoked": revoked, "success": True})

    if hasattr(server, "resource"):
        @server.resource("gateway://status")
        def get_gateway_status() -> str:
            """Live in-memory gateway metrics, active queue depths, and recent decisions."""
            return json.dumps(mcp_gateway.db.stats(), indent=2)

        @server.resource("gateway://config")
        def get_gateway_config() -> str:
            """Current gateway throttling, rate_limiting, and idempotency configuration."""
            return json.dumps(gateway_config_manager.to_dict(), indent=2)

        @server.resource("agents://registry")
        def get_agents_registry() -> str:
            """Onboarded agents, onboarding policy, and granted/pending permissions."""
            return json.dumps(onboarding_mgr.summary(), indent=2)

        @server.resource("agents://permission-requests")
        def get_agent_permission_requests() -> str:
            """All runtime permission requests handled by PermissionRequestHandler."""
            return json.dumps(
                [r.to_dict() for r in permission_request_handler.list_requests()],
                indent=2,
            )

        @server.resource("observability://tool-calls")
        def get_observability_tool_calls() -> str:
            """Recent recorded MCP tool calls with inputs, outputs, errors, and server behaviour."""
            return json.dumps(obs_mgr.db.query_tool_calls(limit=100), indent=2, default=str)

        @server.resource("observability://system")
        def get_observability_system() -> str:
            """Live server memory, CPU, lead time, gateway, cache, DB, and failure events."""
            return json.dumps(
                {
                    "server_status": obs_mgr.collect_server_status(),
                    "recent_system_events": obs_mgr.db.query_system_events(limit=100),
                },
                indent=2,
                default=str,
            )

        @server.resource("policies://global")
        def get_policies_global() -> str:
            """Current server global policy configuration."""
            return json.dumps(pol_store.get_global_policy().to_dict(), indent=2)

        @server.resource("policies://tools")
        def get_policies_tools() -> str:
            """List of configured tool policies in the policy table."""
            return json.dumps([tp.to_dict() for tp in pol_store.list_tool_policies()], indent=2)

        @server.resource("policies://approvals")
        def get_policies_approvals() -> str:
            """List of pending and historical HITL approvals."""
            return json.dumps(pol_mgr.list_pending_approvals(), indent=2)

        if fe_auth_facade is not None and fe_auth_config_manager is not None:

            @server.resource("auth://frontend/config")
            def get_frontend_auth_config() -> str:
                """Secret-redacted frontend third-party authentication configuration."""
                assert fe_auth_config_manager is not None
                return fe_auth_config_manager.to_json(redact_secrets=True)

            @server.resource("auth://frontend/status")
            def get_frontend_auth_status() -> str:
                """Active frontend authentication sessions and provider statistics."""
                assert fe_auth_facade is not None
                return json.dumps(fe_auth_facade.stats(), indent=2)

    if (
        fe_auth_facade is not None
        and fe_auth_config_manager is not None
        and fe_auth_config_manager.expose_mcp_tools
    ):

        @server.tool(
            name="frontend_auth_login",
            description=(
                "Authenticate against a configured third-party authentication provider "
                "(via id_password, oauth2, or bearer_token) to obtain an MCP session_id "
                "and access_token for subsequent tool calls."
            ),
        )
        async def frontend_auth_login(
            auth_input: Dict[str, Any],
            provider: Optional[str] = None,
        ) -> Dict[str, Any]:
            assert fe_auth_facade is not None
            try:
                sess = await fe_auth_facade.authenticate(auth_input, provider_id=provider)
                return {"success": True, **sess.to_dict(include_tokens=True)}
            except FrontendAuthError as exc:
                return _format_frontend_auth_error(exc)

        @server.tool(
            name="frontend_auth_oauth_url",
            description="Generate an OAuth2 authorization URL (+ optional PKCE) for a configured provider.",
        )
        async def frontend_auth_oauth_url(
            provider: Optional[str] = None,
            redirect_uri: Optional[str] = None,
            scope: Optional[str] = None,
        ) -> Dict[str, Any]:
            assert fe_auth_facade is not None
            try:
                return {
                    "success": True,
                    **fe_auth_facade.create_oauth_authorization_url(
                        provider_id=provider,
                        redirect_uri=redirect_uri,
                        scope=scope,
                    ),
                }
            except FrontendAuthError as exc:
                return _format_frontend_auth_error(exc)

        @server.tool(
            name="frontend_auth_logout",
            description="Revoke an active frontend third-party authentication session.",
        )
        async def frontend_auth_logout(
            session_id: Optional[str] = None,
            access_token: Optional[str] = None,
            provider: Optional[str] = None,
        ) -> Dict[str, Any]:
            assert fe_auth_facade is not None
            revoked = await fe_auth_facade.revoke(
                session_id=session_id,
                access_token=access_token,
                provider_id=provider,
            )
            return {"success": True, "revoked": revoked}

    if onboarding_mgr.policy.expose_mcp_tools:

        @server.tool(
            name="onboard_agent",
            description=(
                "Validate and onboard an AI agent onto the MCP server using its agent_identity "
                "(agent_provider, agent_author_organization, agent_role, agent_client, endpoints, "
                "agent_ip_address, agent_primary_language, agent_llm, agent_name)."
            ),
        )
        async def onboard_agent_tool(
            agent_identity: Dict[str, Any],
        ) -> Dict[str, Any]:
            _, _, req_ip = _extract_agent_credentials()
            res = onboarding_mgr.onboard_agent(agent_identity, client_ip=req_ip)
            return res.to_dict(include_token=True)

        @server.tool(
            name="request_agent_permissions",
            description=(
                "Request additional endpoint or tool permissions for an onboarded agent "
                "via PermissionRequestHandler."
            ),
        )
        async def request_agent_permissions_tool(
            agent_id: str,
            permissions: List[str],
            reason: Optional[str] = None,
            agent_token: Optional[str] = None,
        ) -> Dict[str, Any]:
            try:
                req = permission_request_handler.submit_request(
                    agent_id,
                    permissions,
                    reason=reason,
                    agent_token=agent_token,
                )
                return {"success": True, **req.to_dict()}
            except (PermissionError, ValueError) as exc:
                return {"success": False, "error": str(exc)}

    @server.tool(
        name="list_tools",
        description=(
            "Retrieve the full list of tools from a database or local JSON file. "
            "Returns a dict containing 'tools' (list of dicts with name, description, method, url, "
            "auth_method, input, output, annotations), 'total', and 'offset'."
        ),
    )
    async def list_tools(
        limit: Optional[int] = None,
        offset: int = 0,
        fields: Optional[Union[List[str], str]] = None,
        display_fields: Optional[Union[List[str], str]] = None,
        frontend_auth: Optional[Dict[str, Any]] = None,
        agent_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Args:
            limit: Maximum number of tools to return (None returns all).
            offset: Starting index for pagination (default: 0).
            fields: Optional list or comma-separated string of fields to project/display.
            display_fields: Alias for fields to project/display.
            frontend_auth: Optional third-party frontend authentication credentials/session.
            agent_context: Optional dict with 'agent_id' and 'agent_token' for onboarded agent checks.
        """
        t0 = time.perf_counter()
        aid, atok, aip = _extract_agent_credentials(agent_context=agent_context)
        if fe_auth_facade is not None:
            try:
                fe_sess = await fe_auth_facade.authenticate_tool_call(
                    "list_tools", frontend_auth=frontend_auth
                )
            except FrontendAuthError as exc:
                err_out = _format_frontend_auth_error(exc)
                obs_mgr.record_tool_call(
                    tool_name="list_tools",
                    http_method="MCP",
                    ip=aip,
                    agent_id=aid,
                    input_params={"limit": limit, "offset": offset},
                    output_params=err_out,
                    status_code=err_out.get("status_code", 401),
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code=err_out.get("error_code"),
                    error_message=err_out.get("error"),
                    own_behaviour={"decision": "refused_frontend_auth"},
                )
                return err_out
        else:
            fe_sess = None
        perm_check = permission_controller.check_request(
            agent_id=aid,
            agent_token=atok,
            client_ip=aip,
            tool_name="list_tools",
        )
        if not perm_check.allowed:
            err_out = _format_permission_error(perm_check)
            obs_mgr.record_tool_call(
                tool_name="list_tools",
                http_method="MCP",
                ip=aip,
                agent_id=aid,
                user_id=fe_sess.user_id if fe_sess else None,
                session_id=fe_sess.session_id if fe_sess else None,
                input_params={"limit": limit, "offset": offset},
                output_params=err_out,
                status_code=err_out.get("status_code", 403),
                success=False,
                lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                error_code=perm_check.reason,
                error_message=err_out.get("error"),
                own_behaviour={"decision": "refused_agent_permission", "reason": perm_check.reason},
            )
            return err_out
        try:
            raw = tool_registry.list(limit=limit, offset=offset)
        except Exception as exc:
            obs_mgr.record_system_event(
                SystemEventCategory.DATABASE_FAILURE,
                f"ToolRegistry.list failure: {exc}",
                severity=EventSeverity.CRITICAL,
                component="tool_registry",
                agent_id=aid,
            )
            raise
        effective_fields = fields if fields is not None else display_fields
        out = {
            "tools": [
                _format_tool_entry(
                    t,
                    fields=effective_fields,
                    allowed_display_fields=resolved_tool_display_fields,
                )
                for t in raw.get("tools", [])
            ],
            "total": raw.get("total", 0),
            "offset": raw.get("offset", offset),
        }
        obs_mgr.record_tool_call(
            tool_name="list_tools",
            http_method="MCP",
            ip=aip,
            agent_id=aid,
            user_id=fe_sess.user_id if fe_sess else None,
            session_id=fe_sess.session_id if fe_sess else None,
            input_params={"limit": limit, "offset": offset},
            output_params={"total": out["total"], "offset": out["offset"], "returned": len(out["tools"])},
            status_code=200,
            success=True,
            lead_time_ms=(time.perf_counter() - t0) * 1000.0,
            own_behaviour={"decision": "local_registry_query", "registry_source": tool_registry.source},
        )
        return out

    @server.tool(
        name="filter_tools",
        description=(
            "Filter tools from a database or local JSON file by name, auth requirement, "
            "input parameter names, or annotations. "
            "Returns a dict containing 'tools' (list of dicts with name, description, method, url, "
            "auth_method, input, output, annotations), 'total', and 'offset'."
        ),
    )
    async def filter_tools(
        name: Optional[str] = None,
        auth: Optional[bool] = None,
        params: Optional[List[str]] = None,
        annotations: Optional[Dict[str, Any]] = None,
        tags: Optional[Union[str, List[str]]] = None,
        limit: Optional[int] = None,
        offset: int = 0,
        fields: Optional[Union[List[str], str]] = None,
        display_fields: Optional[Union[List[str], str]] = None,
        frontend_auth: Optional[Dict[str, Any]] = None,
        agent_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Args:
            name: Case-insensitive substring matched against tool name.
            auth: Filter by whether the tool has API key/secret credentials configured.
            params: List of parameter names that must all exist in the tool's input schema.
            annotations: Dict of annotation key/value pairs that must match tool annotations (e.g. {"readOnlyHint": True}).
            tags: Optional comma-separated string or list of tags that must appear in identity.tags.
            limit: Maximum number of matching tools to return.
            offset: Starting index for pagination (default: 0).
            fields: Optional list or comma-separated string of fields to project/display.
            display_fields: Alias for fields to project/display.
            frontend_auth: Optional third-party frontend authentication credentials/session.
            agent_context: Optional dict with 'agent_id' and 'agent_token' for onboarded agent checks.
        """
        t0 = time.perf_counter()
        aid, atok, aip = _extract_agent_credentials(agent_context=agent_context)
        flt_inputs = {
            "name": name,
            "auth": auth,
            "params": params,
            "annotations": annotations,
            "tags": tags,
            "limit": limit,
            "offset": offset,
        }
        if fe_auth_facade is not None:
            try:
                fe_sess = await fe_auth_facade.authenticate_tool_call(
                    "filter_tools", frontend_auth=frontend_auth
                )
            except FrontendAuthError as exc:
                err_out = _format_frontend_auth_error(exc)
                obs_mgr.record_tool_call(
                    tool_name="filter_tools",
                    http_method="MCP",
                    ip=aip,
                    agent_id=aid,
                    input_params=flt_inputs,
                    output_params=err_out,
                    status_code=err_out.get("status_code", 401),
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code=err_out.get("error_code"),
                    error_message=err_out.get("error"),
                    own_behaviour={"decision": "refused_frontend_auth"},
                )
                return err_out
        else:
            fe_sess = None
        perm_check = permission_controller.check_request(
            agent_id=aid,
            agent_token=atok,
            client_ip=aip,
            tool_name="filter_tools",
        )
        if not perm_check.allowed:
            err_out = _format_permission_error(perm_check)
            obs_mgr.record_tool_call(
                tool_name="filter_tools",
                http_method="MCP",
                ip=aip,
                agent_id=aid,
                user_id=fe_sess.user_id if fe_sess else None,
                session_id=fe_sess.session_id if fe_sess else None,
                input_params=flt_inputs,
                output_params=err_out,
                status_code=err_out.get("status_code", 403),
                success=False,
                lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                error_code=perm_check.reason,
                error_message=err_out.get("error"),
                own_behaviour={"decision": "refused_agent_permission", "reason": perm_check.reason},
            )
            return err_out
        try:
            raw = tool_registry.filter(
                name=name,
                auth=auth,
                params=params,
                annotations=annotations,
                tags=tags,
                limit=limit,
                offset=offset,
            )
        except Exception as exc:
            obs_mgr.record_system_event(
                SystemEventCategory.DATABASE_FAILURE,
                f"ToolRegistry.filter failure: {exc}",
                severity=EventSeverity.CRITICAL,
                component="tool_registry",
                agent_id=aid,
            )
            raise
        effective_fields = fields if fields is not None else display_fields
        out = {
            "tools": [
                _format_tool_entry(
                    t,
                    fields=effective_fields,
                    allowed_display_fields=resolved_tool_display_fields,
                )
                for t in raw.get("tools", [])
            ],
            "total": raw.get("total", 0),
            "offset": raw.get("offset", offset),
        }
        obs_mgr.record_tool_call(
            tool_name="filter_tools",
            http_method="MCP",
            ip=aip,
            agent_id=aid,
            user_id=fe_sess.user_id if fe_sess else None,
            session_id=fe_sess.session_id if fe_sess else None,
            input_params=flt_inputs,
            output_params={"total": out["total"], "offset": out["offset"], "returned": len(out["tools"])},
            status_code=200,
            success=True,
            lead_time_ms=(time.perf_counter() - t0) * 1000.0,
            own_behaviour={"decision": "local_registry_query", "registry_source": tool_registry.source},
        )
        return out

    @server.tool(
        name="search_tools",
        description=(
            "Search tools matching a text or semantic query, or filter by keys (name, tags, method, etc.). "
            "Supports block projection (block='connection') to retrieve specific blocks. "
            "Returns a dict containing 'tools' and 'total'."
        ),
    )
    async def search_tools(
        query: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
        name: Optional[str] = None,
        tags: Optional[Union[str, List[str]]] = None,
        method: Optional[str] = None,
        category: Optional[str] = None,
        group: Optional[str] = None,
        author: Optional[str] = None,
        editor: Optional[str] = None,
        version: Optional[str] = None,
        block: Optional[str] = None,
        blocks: Optional[List[str]] = None,
        fields: Optional[Union[List[str], str]] = None,
        display_fields: Optional[Union[List[str], str]] = None,
        frontend_auth: Optional[Dict[str, Any]] = None,
        agent_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Args:
            query: Search query matched against tool names/descriptions (or pgvector embeddings).
            limit: Maximum number of matching tools to return (default: 10).
            offset: Starting index for pagination (default: 0).
            name: Case-insensitive tool name filter.
            tags: Tag string or list of tags that matching tools must include.
            method: HTTP method filter (e.g. GET, POST).
            category: Tool category filter.
            group: Tool group filter.
            author: Tool author filter.
            editor: Tool editor filter.
            version: Tool version filter.
            block: Single block to project (e.g. 'connection' or 'identity').
            blocks: List of blocks to project (e.g. ['identity', 'connection']).
            frontend_auth: Optional third-party frontend authentication credentials/session.
            agent_context: Optional dict with 'agent_id' and 'agent_token' for onboarded agent checks.
        """
        t0 = time.perf_counter()
        aid, atok, aip = _extract_agent_credentials(agent_context=agent_context)
        req_params = {
            "query": query,
            "limit": limit,
            "offset": offset,
            "name": name,
            "tags": tags,
            "method": method,
            "category": category,
            "group": group,
            "author": author,
            "editor": editor,
            "version": version,
            "block": block,
            "blocks": blocks,
        }
        if fe_auth_facade is not None:
            try:
                fe_sess = await fe_auth_facade.authenticate_tool_call(
                    "search_tools", frontend_auth=frontend_auth
                )
            except FrontendAuthError as exc:
                err_out = _format_frontend_auth_error(exc)
                obs_mgr.record_tool_call(
                    tool_name="search_tools",
                    http_method="MCP",
                    ip=aip,
                    agent_id=aid,
                    input_params=req_params,
                    output_params=err_out,
                    status_code=err_out.get("status_code", 401),
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code=err_out.get("error_code"),
                    error_message=err_out.get("error"),
                    own_behaviour={"decision": "refused_frontend_auth"},
                )
                return err_out
        else:
            fe_sess = None
        perm_check = permission_controller.check_request(
            agent_id=aid,
            agent_token=atok,
            client_ip=aip,
            tool_name="search_tools",
        )
        if not perm_check.allowed:
            err_out = _format_permission_error(perm_check)
            obs_mgr.record_tool_call(
                tool_name="search_tools",
                http_method="MCP",
                ip=aip,
                agent_id=aid,
                user_id=fe_sess.user_id if fe_sess else None,
                session_id=fe_sess.session_id if fe_sess else None,
                input_params=req_params,
                output_params=err_out,
                status_code=err_out.get("status_code", 403),
                success=False,
                lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                error_code=perm_check.reason,
                error_message=err_out.get("error"),
                own_behaviour={"decision": "refused_agent_permission", "reason": perm_check.reason},
            )
            return err_out
        try:
            raw = tool_registry.search(
                query=query,
                limit=limit,
                offset=offset,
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
            )
        except Exception as exc:
            obs_mgr.record_system_event(
                SystemEventCategory.DATABASE_FAILURE,
                f"ToolRegistry.search failure: {exc}",
                severity=EventSeverity.CRITICAL,
                component="tool_registry",
                agent_id=aid,
            )
            raise
        effective_fields = fields if fields is not None else display_fields
        if effective_fields or resolved_tool_display_fields or not (block or blocks):
            formatted = [
                _format_tool_entry(
                    t,
                    fields=effective_fields or (block or blocks),
                    allowed_display_fields=resolved_tool_display_fields,
                )
                for t in raw.get("tools", [])
            ]
        else:
            formatted = raw.get("tools", [])
        out = {
            "tools": formatted,
            "total": raw.get("total", len(formatted)),
            "offset": raw.get("offset", offset),
        }
        obs_mgr.record_tool_call(
            tool_name="search_tools",
            http_method="MCP",
            ip=aip,
            agent_id=aid,
            user_id=fe_sess.user_id if fe_sess else None,
            session_id=fe_sess.session_id if fe_sess else None,
            input_params=req_params,
            output_params={"total": out["total"]},
            status_code=200,
            success=True,
            lead_time_ms=(time.perf_counter() - t0) * 1000.0,
            own_behaviour={"decision": "local_registry_query", "registry_source": tool_registry.source},
        )
        return out

    @server.tool(
        name="call_api",
        description=(
            "Scalable tool to call any external API endpoint. "
            "Supports various HTTP methods, headers, query parameters, JSON bodies, "
            "gateway throttling/rate-limiting/idempotency, and automatic OAuth2 Bearer "
            "token management or explicit auth_config."
        ),
    )
    async def call_api(
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        body: Optional[Union[Dict[str, Any], List[Any]]] = None,
        auth_config: Optional[Dict[str, str]] = None,
        gateway_context: Optional[Dict[str, Any]] = None,
        frontend_auth: Optional[Dict[str, Any]] = None,
        agent_context: Optional[Dict[str, Any]] = None,
        schema_control: Optional[Union[bool, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Args:
            method: HTTP method (GET, POST, PUT, DELETE, PATCH, etc.).
            url: Full destination URL or path relative to api_base_url.
            headers: Optional dictionary of HTTP headers.
            params: Optional query parameters.
            body: Optional JSON body for POST/PUT/PATCH.
            auth_config: Optional dict with 'type' (bearer, basic, custom, oauth2, none),
                'key', and optionally 'secret'. When omitted and OAuth2 credentials are
                configured on the server, OAuth2 Bearer token management is applied automatically.
            gateway_context: Optional dict with 'user_id', 'ip'/'client_ip', 'session_id',
                and/or 'idempotency_key' for gateway policy evaluation.
            frontend_auth: Optional dict supplying third-party authentication credentials,
                OAuth2 parameters, Bearer token, or `session_id` when frontend authentication
                is configured on the server.
            agent_context: Optional dict with 'agent_id' and 'agent_token' for checking
                agent onboarding and endpoint permissions via PermissionController.
            schema_control: Optional bool (enable/disable) or schema dict overriding tool
                input validation rules.
        """
        t0 = time.perf_counter()
        target_url = url
        if not target_url.startswith(("http://", "https://")) and api_base_url:
            target_url = f"{api_base_url.rstrip('/')}/{target_url.lstrip('/')}"
        raw_obs_inputs: Dict[str, Any] = {}
        if params is not None:
            raw_obs_inputs["params"] = params
        if body is not None:
            raw_obs_inputs["body"] = body

        aid_pre, _, aip_pre = _extract_agent_credentials(
            agent_context=agent_context,
            gateway_context=gateway_context,
            headers=headers,
        )
        obs_org = obs_mgr.resolve_organization_id(
            agent_id=aid_pre,
            gateway_context=gateway_context,
        )
        obs_msg_id = (
            str(gateway_context["message_id"])
            if isinstance(gateway_context, dict) and gateway_context.get("message_id")
            else None
        )
        obs_tc_id = (
            str(gateway_context["unique_tool_call_id"])
            if isinstance(gateway_context, dict) and gateway_context.get("unique_tool_call_id")
            else None
        )

        fe_session: Optional[AuthSession] = None
        if fe_auth_facade is not None:
            try:
                fe_session = await fe_auth_facade.authenticate_tool_call(
                    "call_api",
                    frontend_auth=frontend_auth,
                    headers=headers,
                    gateway_context=gateway_context,
                )
            except FrontendAuthError as exc:
                err_out = _format_frontend_auth_error(exc)
                obs_mgr.record_tool_call(
                    tool_name="call_api",
                    http_method=method,
                    http_url=target_url,
                    http_headers=headers,
                    ip=aip_pre,
                    agent_id=aid_pre,
                    organization_id=obs_org,
                    message_id=obs_msg_id,
                    unique_tool_call_id=obs_tc_id,
                    input_params=raw_obs_inputs,
                    output_params=err_out,
                    status_code=err_out.get("status_code", 401),
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code=err_out.get("error_code"),
                    error_message=err_out.get("error"),
                    own_behaviour={"decision": "refused_frontend_auth"},
                )
                return err_out

        eff_gateway_context = _enrich_gateway_context_from_session(gateway_context, fe_session)

        gw_request = mcp_gateway.capture_request(
            method=method,
            url=target_url,
            headers=headers,
            params=params,
            body=body,
            user_id=fe_session.user_id if fe_session and fe_session.user_id else None,
            session_id=fe_session.session_id if fe_session and fe_session.session_id else None,
            client_ip=aip_pre,
            gateway_context=eff_gateway_context,
            trust_tool_args_context=resolved_trust_tool_args_context,
        )

        aid, atok, aip = _extract_agent_credentials(
            agent_context=agent_context,
            gateway_context=eff_gateway_context,
            headers=headers,
        )
        obs_org = obs_mgr.resolve_organization_id(
            agent_id=aid,
            gateway_context=eff_gateway_context,
        )
        if resolved_policy_enabled and pol_mgr is not None:
            matching_tool = (
                tool_registry.find_matching_tool(target_url, method)
                if hasattr(tool_registry, "find_matching_tool")
                else None
            )
            matching_tool_name = matching_tool.get("identity", {}).get("name") if matching_tool else None
            eff_approval_id = (
                (headers or {}).get("x-approval-id")
                or (headers or {}).get("X-Approval-Id")
                or (gateway_context or {}).get("approval_id")
            )
            pol_res = pol_mgr.evaluate_request(
                tool_name=matching_tool_name,
                method=method,
                url=target_url,
                headers=headers,
                inputs={"params": params, "body": body} if (params or body) else {},
                is_inline_config=False,
                is_file_path=False,
                is_registered_tool=(matching_tool is not None),
                authenticated=bool(aid or (fe_session is not None)),
                agent_id=aid,
                agent_token=atok,
                approval_id=eff_approval_id,
                is_call_api=True,
            )
            if not pol_res.allowed:
                err_out = pol_res.to_error_response()
                obs_mgr.record_tool_call(
                    tool_name=matching_tool_name or "call_api",
                    http_method=method,
                    http_url=target_url,
                    http_headers=headers,
                    ip=gw_request.ip,
                    agent_id=aid,
                    organization_id=obs_org,
                    user_id=gw_request.user_id,
                    session_id=gw_request.session_id,
                    message_id=obs_msg_id,
                    unique_tool_call_id=obs_tc_id,
                    input_params=raw_obs_inputs,
                    output_params=err_out,
                    status_code=pol_res.status_code,
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code=pol_res.reason,
                    error_message=err_out.get("error") or err_out.get("message"),
                    own_behaviour={
                        "decision": f"refused_policy_{pol_res.decision.value}",
                        "reason": pol_res.reason,
                    },
                )
                return err_out

        perm_check = permission_controller.check_request(
            gw_request,
            agent_id=aid,
            agent_token=atok,
            client_ip=aip or gw_request.ip,
        )
        if not perm_check.allowed:
            err_out = _format_permission_error(perm_check)
            obs_mgr.record_tool_call(
                tool_name="call_api",
                http_method=method,
                http_url=target_url,
                http_headers=headers,
                ip=gw_request.ip,
                agent_id=aid,
                organization_id=obs_org,
                user_id=gw_request.user_id,
                session_id=gw_request.session_id,
                message_id=obs_msg_id,
                unique_tool_call_id=obs_tc_id,
                input_params=raw_obs_inputs,
                output_params=err_out,
                status_code=err_out.get("status_code", 403),
                success=False,
                lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                error_code=perm_check.reason,
                error_message=err_out.get("error"),
                own_behaviour={"decision": "refused_agent_permission", "reason": perm_check.reason},
            )
            return err_out

        # SSRF Protection Gate
        if resolved_ssrf_protection and not resolved_allow_internal_ips:
            safe, ssrf_reason = is_url_ssrf_safe(
                target_url,
                allow_internal_ips=resolved_allow_internal_ips,
                allowed_hosts=effective_ssrf_allowed_hosts,
            )
            if not safe:
                err_out = {
                    "status_code": 403,
                    "error": f"SSRF protection blocked request to '{target_url}': {ssrf_reason}",
                    "error_code": "ssrf_blocked",
                    "success": False,
                }
                obs_mgr.record_tool_call(
                    tool_name="call_api",
                    http_method=method,
                    http_url=target_url,
                    http_headers=headers,
                    ip=gw_request.ip,
                    agent_id=aid,
                    organization_id=obs_org,
                    user_id=gw_request.user_id,
                    session_id=gw_request.session_id,
                    message_id=obs_msg_id,
                    unique_tool_call_id=obs_tc_id,
                    input_params=raw_obs_inputs,
                    output_params=err_out,
                    status_code=403,
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code="ssrf_blocked",
                    error_message=err_out["error"],
                    own_behaviour={
                        "decision": "refused_ssrf_blocked",
                        "reason": ssrf_reason,
                    },
                )
                return err_out

        eff_schema_control = schema_control
        if not resolved_allow_schema_call_override and schema_control is False:
            eff_schema_control = None

        sc_res = sc_controller.validate_call_api(
            method=method,
            url=target_url,
            params=params,
            body=body,
            schema_control=eff_schema_control,
        )
        if not sc_res.valid:
            err_out = sc_res.to_error_response()
            obs_mgr.record_tool_call(
                tool_name=sc_res.tool_name or "call_api",
                http_method=method,
                http_url=target_url,
                http_headers=headers,
                ip=gw_request.ip,
                agent_id=aid,
                organization_id=obs_org,
                user_id=gw_request.user_id,
                session_id=gw_request.session_id,
                message_id=obs_msg_id,
                unique_tool_call_id=obs_tc_id,
                input_params=raw_obs_inputs,
                output_params=err_out,
                status_code=400,
                success=False,
                lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                error_code="schema_validation_failed",
                error_message=err_out.get("error"),
                own_behaviour={
                    "decision": "refused_schema_validation",
                    "violations": err_out.get("violations", []),
                },
            )
            return err_out

        retried_401 = False

        async def _do_call_api() -> Dict[str, Any]:
            nonlocal retried_401
            auth_type = (
                auth_config.get("type", "").lower()
                if auth_config and auth_config.get("type")
                else None
            )
            api_key = auth_config.get("key") if auth_config else None
            api_secret = auth_config.get("secret") if auth_config else None
            used_managed_token = False

            if auth_type == "none":
                auth_type = None
                api_key = None
                api_secret = None
            elif api_key:
                auth_type = auth_type or "bearer"
            elif auth_type in ("oauth2", "token", "bearer") or (
                auth_config is None
                and oauth_configured
                and _is_trusted_token_host(target_url, api_base_url, tool_registry)
            ):
                api_key = await token_manager.get_access_token()
                auth_type = "bearer"
                used_managed_token = True
            elif (
                auth_config is None
                and fe_session is not None
                and fe_auth_config_manager is not None
                and fe_auth_config_manager.providers[fe_session.provider_id].workflow.propagate_token_to_backend
            ):
                api_key = fe_session.access_token
                auth_type = "bearer"

            resp = await proxy.execute_request(
                method=method,
                url=target_url,
                headers=headers,
                params=params,
                json_data=body,
                auth_type=auth_type,
                api_key=api_key,
                api_secret=api_secret,
            )

            # Automatic 401 token invalidation and renewal retry
            if used_managed_token and resp.get("status_code") == 401:
                retried_401 = True
                logger.warning(
                    "Received HTTP 401 on %s; invalidating OAuth2 token and retrying.",
                    target_url,
                )
                token_manager.invalidate()
                refreshed_token = await token_manager.get_access_token(force_refresh=True)
                resp = await proxy.execute_request(
                    method=method,
                    url=target_url,
                    headers=headers,
                    params=params,
                    json_data=body,
                    auth_type="bearer",
                    api_key=refreshed_token,
                    api_secret=None,
                )

            return resp

        final_resp = await mcp_gateway.execute(gw_request, _do_call_api)
        gw_meta = final_resp.get("gateway") if isinstance(final_resp.get("gateway"), dict) else {}
        status_code_val = int(final_resp.get("status_code", 200))
        ok_flag = bool(final_resp.get("success", status_code_val < 400))
        if status_code_val == 429:
            decision_label = (
                "denied_throttling_429"
                if gw_meta.get("policy") == "throttling"
                else "denied_rate_limit_429"
            )
        elif gw_meta.get("idempotent_replayed") or gw_meta.get("idempotent_cached"):
            decision_label = "replayed_idempotent_cache"
        elif retried_401:
            decision_label = "retried_after_401_token_refresh"
        else:
            decision_label = "executed_upstream"

        obs_mgr.record_tool_call(
            tool_name="call_api",
            http_method=method,
            http_url=target_url,
            http_headers=headers,
            ip=gw_request.ip,
            agent_id=aid,
            organization_id=obs_org,
            user_id=gw_request.user_id,
            session_id=gw_request.session_id,
            message_id=obs_msg_id,
            unique_tool_call_id=obs_tc_id,
            input_params=raw_obs_inputs,
            output_params=final_resp.get("data"),
            status_code=status_code_val,
            success=ok_flag,
            lead_time_ms=(time.perf_counter() - t0) * 1000.0,
            error_code=(
                f"gateway_{gw_meta.get('policy')}"
                if status_code_val == 429 and gw_meta.get("policy")
                else ("upstream_error" if not ok_flag else None)
            ),
            error_message=final_resp.get("error"),
            own_behaviour={
                "decision": decision_label,
                "retried_backend_401": retried_401,
                "schema_validated": not sc_res.skipped,
                "gateway": gw_meta,
            },
        )
        return final_resp

    async def call_from_config(
        config: Optional[Union[Dict[str, Any], str, List[Any]]] = None,
        inputs: Optional[Dict[str, Any]] = None,
        tool_name: Optional[str] = None,
        gateway_context: Optional[Dict[str, Any]] = None,
        frontend_auth: Optional[Dict[str, Any]] = None,
        agent_context: Optional[Dict[str, Any]] = None,
        schema_control: Optional[Union[bool, Dict[str, Any]]] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """
        Executes the API call described in a JSON configuration or in the server's ToolRegistry.

        Args:
            config: Dict, list, JSON string, or file path to JSON configuration. If omitted,
                looks up `tool_name` in the server's loaded ToolRegistry.
            inputs: Optional dictionary of input parameters for the tool.
            tool_name: Optional tool name if config or registry contains multiple tools.
            gateway_context: Optional dict with 'user_id', 'ip'/'client_ip', 'session_id',
                and/or 'idempotency_key' for gateway policy evaluation.
            frontend_auth: Optional dict supplying third-party authentication credentials,
                OAuth2 parameters, Bearer token, or `session_id`.
            agent_context: Optional dict with 'agent_id' and 'agent_token' for checking
                agent onboarding and permissions via PermissionController.
            schema_control: Optional bool (enable/disable) or schema dict overriding tool
                input validation rules.
            **kwargs: Additional input values.
        """
        t0 = time.perf_counter()
        call_kwargs = dict(kwargs)
        if resolved_trust_tool_args_context:
            explicit_user_id = call_kwargs.pop("user_id", None)
            explicit_ip = call_kwargs.pop("client_ip", None)
            explicit_session_id = call_kwargs.pop("session_id", None)
        else:
            call_kwargs.pop("user_id", None)
            call_kwargs.pop("client_ip", None)
            call_kwargs.pop("session_id", None)
            explicit_user_id = None
            explicit_ip = None
            explicit_session_id = None
        explicit_idem_key = call_kwargs.pop("idempotency_key", None)
        explicit_agent_id = call_kwargs.pop("agent_id", None)
        explicit_agent_token = call_kwargs.pop("agent_token", None)
        obs_ctx = call_kwargs.pop("observability_context", None)
        explicit_org_id = call_kwargs.pop("organization_id", None) or call_kwargs.pop("org_id", None)
        explicit_msg_id = call_kwargs.pop("message_id", None)
        explicit_tc_id = call_kwargs.pop("unique_tool_call_id", None) or call_kwargs.pop("tool_call_id", None)
        if isinstance(obs_ctx, dict):
            explicit_org_id = explicit_org_id or obs_ctx.get("organization_id") or obs_ctx.get("org_id")
            explicit_msg_id = explicit_msg_id or obs_ctx.get("message_id")
            explicit_tc_id = explicit_tc_id or obs_ctx.get("unique_tool_call_id") or obs_ctx.get("tool_call_id")
        if isinstance(gateway_context, dict):
            explicit_msg_id = explicit_msg_id or gateway_context.get("message_id")
            explicit_tc_id = (
                explicit_tc_id
                or gateway_context.get("unique_tool_call_id")
                or gateway_context.get("tool_call_id")
            )
        obs_msg_id = str(explicit_msg_id) if explicit_msg_id else None
        obs_tc_id = str(explicit_tc_id) if explicit_tc_id else None

        aid_pre, _, aip_pre = _extract_agent_credentials(
            agent_context=agent_context,
            gateway_context=gateway_context,
            headers=None,
        )
        obs_org = obs_mgr.resolve_organization_id(
            explicit_org_id=str(explicit_org_id) if explicit_org_id else None,
            agent_id=explicit_agent_id or aid_pre,
            gateway_context=gateway_context,
        )

        is_inline_cfg = False
        is_file_cfg = False
        if isinstance(config, (dict, list)):
            is_inline_cfg = True
        elif isinstance(config, str):
            sc = config.strip()
            if sc.startswith(("{", "[")):
                is_inline_cfg = True
            elif (
                sc.endswith((".json", ".yaml", ".yml"))
                or "/" in sc
                or "\\" in sc
                or os.path.exists(sc)
            ):
                is_file_cfg = True

        # Check if config is a partial tool configuration (e.g. referencing a tool by ID/name without connection URL)
        is_partial_config = False
        candidate_partial_tool: Optional[Dict[str, Any]] = None
        if is_inline_cfg or is_file_cfg:
            try:
                parsed_check = parse_config(config)
                if isinstance(parsed_check, dict):
                    if "tools" in parsed_check and isinstance(parsed_check["tools"], list) and parsed_check["tools"]:
                        cand = parsed_check["tools"][0]
                    else:
                        cand = parsed_check
                    if isinstance(cand, dict):
                        cand_url = (cand.get("connection") or {}).get("url")
                        if not cand_url:
                            is_partial_config = True
                            candidate_partial_tool = cand
            except Exception:
                pass

        if is_partial_config:
            if not resolved_allow_partial_config:
                err_out = {
                    "status_code": 400,
                    "http_code": 400,
                    "error": (
                        "Execution from partial tool configuration is disabled. "
                        "A complete tool configuration including connection URL is required."
                    ),
                    "error_code": "partial_config_disabled",
                    "data": None,
                    "result": None,
                    "headers": {},
                    "success": False,
                }
                obs_mgr.record_tool_call(
                    tool_name=tool_name or "call_from_config",
                    http_method="MCP",
                    http_url="mcp://tools/call_from_config",
                    ip=explicit_ip or aip_pre,
                    agent_id=explicit_agent_id or aid_pre,
                    organization_id=obs_org,
                    user_id=explicit_user_id,
                    session_id=explicit_session_id,
                    message_id=obs_msg_id,
                    unique_tool_call_id=obs_tc_id,
                    input_params=dict(inputs or {}),
                    output_params=err_out,
                    status_code=400,
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code="partial_config_disabled",
                    error_message=err_out["error"],
                    own_behaviour={"decision": "refused_partial_config_disabled"},
                )
                return err_out

            candidate_key = (
                (candidate_partial_tool.get("tool_id") if candidate_partial_tool else None)
                or (candidate_partial_tool.get("id") if candidate_partial_tool else None)
                or (candidate_partial_tool.get("tool_name") if candidate_partial_tool else None)
                or (candidate_partial_tool.get("name") if candidate_partial_tool else None)
                or ((candidate_partial_tool.get("identity") or {}).get("tool_id") if candidate_partial_tool else None)
                or ((candidate_partial_tool.get("identity") or {}).get("id") if candidate_partial_tool else None)
                or ((candidate_partial_tool.get("identity") or {}).get("name") if candidate_partial_tool else None)
                or tool_name
            )
            base_tool = None
            if candidate_key:
                if hasattr(tool_registry, "get_tool_by_id"):
                    base_tool = tool_registry.get_tool_by_id(candidate_key)
                if not base_tool and hasattr(tool_registry, "get_tool"):
                    base_tool = tool_registry.get_tool(candidate_key)

            if not base_tool:
                err_out = {
                    "status_code": 404,
                    "http_code": 404,
                    "error": f"Tool '{candidate_key or 'unknown'}' not found in registry to complete partial configuration.",
                    "error_code": "tool_not_found",
                    "data": None,
                    "result": None,
                    "headers": {},
                    "success": False,
                }
                obs_mgr.record_tool_call(
                    tool_name=tool_name or str(candidate_key or "call_from_config"),
                    http_method="MCP",
                    http_url="mcp://tools/call_from_config",
                    ip=explicit_ip or aip_pre,
                    agent_id=explicit_agent_id or aid_pre,
                    organization_id=obs_org,
                    user_id=explicit_user_id,
                    session_id=explicit_session_id,
                    message_id=obs_msg_id,
                    unique_tool_call_id=obs_tc_id,
                    input_params=dict(inputs or {}),
                    output_params=err_out,
                    status_code=404,
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code="tool_not_found",
                    error_message=err_out["error"],
                    own_behaviour={"decision": "refused_tool_not_found"},
                )
                return err_out

            import copy
            hydrated = copy.deepcopy(base_tool)
            if candidate_partial_tool and "connection" in candidate_partial_tool and isinstance(candidate_partial_tool["connection"], dict):
                if "headers" in candidate_partial_tool["connection"] and isinstance(candidate_partial_tool["connection"]["headers"], dict):
                    hydrated.setdefault("connection", {}).setdefault("headers", {}).update(
                        candidate_partial_tool["connection"]["headers"]
                    )
            if candidate_partial_tool and "inputs" in candidate_partial_tool and isinstance(candidate_partial_tool["inputs"], dict):
                inputs = {**candidate_partial_tool["inputs"], **(inputs or {})}

            config = hydrated
            is_inline_cfg = False
            is_file_cfg = False

        if resolved_policy_enabled and pol_mgr is not None:
            global_pol = pol_mgr.store.get_global_policy()
            if global_pol.registry_only and (is_inline_cfg or is_file_cfg):
                err_out = {
                    "status_code": 400,
                    "http_code": 400,
                    "error": (
                        "Registry-only execution is enforced by server policy. "
                        "Inline configurations and local file paths are forbidden; "
                        "supply an authorized tool_name from the database registry."
                    ),
                    "error_code": "registry_only_violation",
                    "data": None,
                    "result": None,
                    "headers": {},
                    "success": False,
                }
                obs_mgr.record_tool_call(
                    tool_name=tool_name or "call_from_config",
                    http_method="MCP",
                    http_url="mcp://tools/call_from_config",
                    ip=explicit_ip or aip_pre,
                    agent_id=explicit_agent_id or aid_pre,
                    organization_id=obs_org,
                    user_id=explicit_user_id,
                    session_id=explicit_session_id,
                    message_id=obs_msg_id,
                    unique_tool_call_id=obs_tc_id,
                    input_params=dict(inputs or {}),
                    output_params=err_out,
                    status_code=400,
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code="registry_only_violation",
                    error_message=err_out["error"],
                    own_behaviour={"decision": "refused_policy_registry_only"},
                )
                return err_out

        effective_config: Union[Dict[str, Any], str, List[Any]]
        if config is None:
            if not tool_registry.tools:
                err_out = {
                    "status_code": 400,
                    "http_code": 400,
                    "error": "No config provided and ToolRegistry is empty.",
                    "data": None,
                    "result": None,
                    "headers": {},
                    "success": False,
                }
                obs_mgr.record_tool_call(
                    tool_name=tool_name or "call_from_config",
                    http_method="MCP",
                    http_url="mcp://tools/call_from_config",
                    ip=explicit_ip or aip_pre,
                    agent_id=explicit_agent_id or aid_pre,
                    organization_id=obs_org,
                    user_id=explicit_user_id,
                    session_id=explicit_session_id,
                    message_id=obs_msg_id,
                    unique_tool_call_id=obs_tc_id,
                    input_params=dict(inputs or {}),
                    output_params=err_out,
                    status_code=400,
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code="empty_tool_registry",
                    error_message=err_out["error"],
                    own_behaviour={"decision": "refused_empty_registry"},
                )
                return err_out
            effective_config = {"tools": tool_registry.tools}
        else:
            effective_config = config

        try:
            parsed_cfg = parse_config(effective_config)
            resolved_tool_def = extract_tool_def(parsed_cfg, tool_name=tool_name)
        except Exception as exc:
            err_out = {
                "status_code": 400,
                "http_code": 400,
                "error": str(exc),
                "data": None,
                "result": None,
                "headers": {},
                "success": False,
            }
            obs_mgr.record_tool_call(
                tool_name=tool_name or "call_from_config",
                http_method="MCP",
                http_url="mcp://tools/call_from_config",
                ip=explicit_ip or aip_pre,
                agent_id=explicit_agent_id or aid_pre,
                organization_id=obs_org,
                user_id=explicit_user_id,
                session_id=explicit_session_id,
                message_id=obs_msg_id,
                unique_tool_call_id=obs_tc_id,
                input_params=dict(inputs or {}),
                output_params=err_out,
                status_code=400,
                success=False,
                lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                error_code="invalid_tool_config",
                error_message=str(exc),
                own_behaviour={"decision": "refused_invalid_config"},
            )
            return err_out

        ident = resolved_tool_def.get("identity", {})
        conn = resolved_tool_def.get("connection", {})
        data_block = resolved_tool_def.get("data", {})
        resolved_tool_name = ident.get("name") or tool_name
        method = str(conn.get("method", "GET")).upper()
        url_template = str(conn.get("url", ""))
        tool_headers = dict(conn.get("headers") or {})

        if not url_template:
            if not resolved_allow_partial_config:
                err_out = {
                    "status_code": 400,
                    "http_code": 400,
                    "error": (
                        "Execution from partial tool configuration is disabled. "
                        "A complete tool configuration including connection URL is required."
                    ),
                    "error_code": "partial_config_disabled",
                    "data": None,
                    "result": None,
                    "headers": {},
                    "success": False,
                }
                obs_mgr.record_tool_call(
                    tool_name=tool_name or resolved_tool_name or "call_from_config",
                    http_method="MCP",
                    http_url="mcp://tools/call_from_config",
                    ip=explicit_ip or aip_pre,
                    agent_id=explicit_agent_id or aid_pre,
                    organization_id=obs_org,
                    user_id=explicit_user_id,
                    session_id=explicit_session_id,
                    message_id=obs_msg_id,
                    unique_tool_call_id=obs_tc_id,
                    input_params=dict(inputs or {}),
                    output_params=err_out,
                    status_code=400,
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code="partial_config_disabled",
                    error_message=err_out["error"],
                    own_behaviour={"decision": "refused_partial_config_disabled"},
                )
                return err_out

            candidate_key = (
                resolved_tool_def.get("tool_id")
                or resolved_tool_def.get("id")
                or resolved_tool_def.get("tool_name")
                or resolved_tool_def.get("name")
                or ident.get("tool_id")
                or ident.get("id")
                or ident.get("name")
                or resolved_tool_name
                or tool_name
            )
            base_tool = None
            if candidate_key:
                if hasattr(tool_registry, "get_tool_by_id"):
                    base_tool = tool_registry.get_tool_by_id(candidate_key)
                if not base_tool and hasattr(tool_registry, "get_tool"):
                    base_tool = tool_registry.get_tool(candidate_key)

            if not base_tool:
                err_out = {
                    "status_code": 404,
                    "http_code": 404,
                    "error": f"Tool '{candidate_key or 'unknown'}' not found in registry to complete partial configuration.",
                    "error_code": "tool_not_found",
                    "data": None,
                    "result": None,
                    "headers": {},
                    "success": False,
                }
                obs_mgr.record_tool_call(
                    tool_name=tool_name or str(candidate_key or "call_from_config"),
                    http_method="MCP",
                    http_url="mcp://tools/call_from_config",
                    ip=explicit_ip or aip_pre,
                    agent_id=explicit_agent_id or aid_pre,
                    organization_id=obs_org,
                    user_id=explicit_user_id,
                    session_id=explicit_session_id,
                    message_id=obs_msg_id,
                    unique_tool_call_id=obs_tc_id,
                    input_params=dict(inputs or {}),
                    output_params=err_out,
                    status_code=404,
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code="tool_not_found",
                    error_message=err_out["error"],
                    own_behaviour={"decision": "refused_tool_not_found"},
                )
                return err_out

            import copy
            hydrated = copy.deepcopy(base_tool)
            if "connection" in resolved_tool_def and isinstance(resolved_tool_def["connection"], dict):
                if "headers" in resolved_tool_def["connection"] and isinstance(resolved_tool_def["connection"]["headers"], dict):
                    hydrated.setdefault("connection", {}).setdefault("headers", {}).update(
                        resolved_tool_def["connection"]["headers"]
                    )
            if "inputs" in resolved_tool_def and isinstance(resolved_tool_def["inputs"], dict):
                inputs = {**resolved_tool_def["inputs"], **(inputs or {})}

            resolved_tool_def = hydrated
            effective_config = hydrated
            ident = resolved_tool_def.get("identity", {})
            conn = resolved_tool_def.get("connection", {})
            data_block = resolved_tool_def.get("data", {})
            resolved_tool_name = ident.get("name") or str(candidate_key)
            method = str(conn.get("method", "GET")).upper()
            url_template = str(conn.get("url", ""))
            tool_headers = dict(conn.get("headers") or {})

        fe_session: Optional[AuthSession] = None
        if fe_auth_facade is not None:
            try:
                fe_session = await fe_auth_facade.authenticate_tool_call(
                    resolved_tool_name or "call_from_config",
                    frontend_auth=frontend_auth,
                    headers=tool_headers,
                    gateway_context=gateway_context,
                )
            except FrontendAuthError as exc:
                err_out = _format_frontend_auth_error(exc)
                obs_mgr.record_tool_call(
                    tool_name=resolved_tool_name or "call_from_config",
                    http_method=method,
                    http_url=url_template,
                    http_headers=tool_headers,
                    ip=explicit_ip or aip_pre,
                    agent_id=explicit_agent_id or aid_pre,
                    organization_id=obs_org,
                    user_id=explicit_user_id,
                    session_id=explicit_session_id,
                    message_id=obs_msg_id,
                    unique_tool_call_id=obs_tc_id,
                    input_params=dict(inputs or {}),
                    output_params=err_out,
                    status_code=err_out.get("status_code", 401),
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code=err_out.get("error_code"),
                    error_message=err_out.get("error"),
                    own_behaviour={"decision": "refused_frontend_auth"},
                )
                return err_out

        eff_gateway_context = _enrich_gateway_context_from_session(gateway_context, fe_session)

        tool_mapping = (
            {str(k): str(v) for k, v in data_block["mapping"].items()}
            if isinstance(data_block.get("mapping"), dict)
            else {}
        )
        input_schema_keys = (
            set(data_block["input"].keys())
            if isinstance(data_block.get("input"), dict)
            else set()
        )
        path_placeholder_set = set(extract_url_placeholders(url_template))
        internal_strip = {
            ik
            for ik in INTERNAL_CONTEXT_KEYS
            if ik not in input_schema_keys
            and ik not in path_placeholder_set
            and tool_mapping.get(ik) not in input_schema_keys
            and tool_mapping.get(ik) not in path_placeholder_set
        }
        user_call_kwargs = {
            k: v for k, v in call_kwargs.items() if k not in internal_strip
        }
        merged_inputs = aggregate_tool_inputs(
            parsed_cfg,
            resolved_tool_def,
            inputs=inputs,
            kwargs=user_call_kwargs,
        )

        resolved_http_url, _, _, _ = interpolate_url_placeholders(
            url_template,
            merged_inputs,
            mapping=tool_mapping,
            encode=True,
        )

        # SSRF Protection Gate
        if resolved_ssrf_protection and not resolved_allow_internal_ips:
            safe, ssrf_reason = is_url_ssrf_safe(
                resolved_http_url,
                allow_internal_ips=resolved_allow_internal_ips,
                allowed_hosts=effective_ssrf_allowed_hosts,
            )
            if not safe:
                err_out = {
                    "status_code": 403,
                    "http_code": 403,
                    "error": f"SSRF protection blocked request to '{resolved_http_url}': {ssrf_reason}",
                    "error_code": "ssrf_blocked",
                    "data": None,
                    "result": None,
                    "headers": {},
                    "success": False,
                }
                obs_mgr.record_tool_call(
                    tool_name=resolved_tool_name or "call_from_config",
                    http_method=method,
                    http_url=resolved_http_url,
                    http_headers=tool_headers,
                    ip=explicit_ip or aip_pre,
                    agent_id=explicit_agent_id or aid_pre,
                    organization_id=obs_org,
                    user_id=explicit_user_id,
                    session_id=explicit_session_id,
                    message_id=obs_msg_id,
                    unique_tool_call_id=obs_tc_id,
                    input_params=merged_inputs,
                    output_params=err_out,
                    status_code=403,
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code="ssrf_blocked",
                    error_message=err_out["error"],
                    own_behaviour={"decision": "refused_ssrf_blocked", "reason": ssrf_reason},
                )
                return err_out

        gw_request = mcp_gateway.capture_request(
            method=method,
            url=resolved_http_url,
            tool_name=resolved_tool_name,
            url_template=url_template,
            headers=tool_headers,
            inputs=merged_inputs,
            user_id=(fe_session.user_id if fe_session and fe_session.user_id else explicit_user_id),
            client_ip=(explicit_ip or aip_pre),
            session_id=(fe_session.session_id if fe_session and fe_session.session_id else explicit_session_id),
            idempotency_key=explicit_idem_key,
            gateway_context=eff_gateway_context,
            tool_def=resolved_tool_def,
            trust_tool_args_context=resolved_trust_tool_args_context,
        )

        aid, atok, aip = _extract_agent_credentials(
            agent_context=agent_context,
            gateway_context=eff_gateway_context,
            headers=tool_headers,
        )
        eff_agent_id = explicit_agent_id or aid
        obs_org = obs_mgr.resolve_organization_id(
            explicit_org_id=str(explicit_org_id) if explicit_org_id else None,
            agent_id=eff_agent_id,
            gateway_context=eff_gateway_context,
        )
        perm_check = permission_controller.check_request(
            gw_request,
            agent_id=eff_agent_id,
            agent_token=explicit_agent_token or atok,
            client_ip=explicit_ip or aip or gw_request.ip,
        )
        if not perm_check.allowed:
            err_out = _format_permission_error(perm_check)
            obs_mgr.record_tool_call(
                tool_name=resolved_tool_name or "call_from_config",
                http_method=method,
                http_url=gw_request.url or url_template,
                http_headers=tool_headers,
                ip=gw_request.ip,
                agent_id=eff_agent_id,
                organization_id=obs_org,
                user_id=gw_request.user_id,
                session_id=gw_request.session_id,
                message_id=obs_msg_id,
                unique_tool_call_id=obs_tc_id,
                input_params=merged_inputs,
                output_params=err_out,
                status_code=err_out.get("status_code", 403),
                success=False,
                lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                error_code=perm_check.reason,
                error_message=err_out.get("error"),
                own_behaviour={"decision": "refused_agent_permission", "reason": perm_check.reason},
            )
            return err_out

        if resolved_policy_enabled and pol_mgr is not None:
            eff_approval_id = (
                call_kwargs.pop("approval_id", None)
                or tool_headers.get("x-approval-id")
                or tool_headers.get("X-Approval-Id")
                or (gateway_context or {}).get("approval_id")
            )
            tool_annot = resolved_tool_def.get("annotations") or {}
            is_write_tool = (method != "GET")
            has_hitl_hint = bool(tool_annot.get("requireHITLHint", False) and is_write_tool)

            is_registered = (
                tool_registry.get_tool(resolved_tool_name) is not None
                if resolved_tool_name and hasattr(tool_registry, "get_tool")
                else False
            )

            pol_res = pol_mgr.evaluate_request(
                tool_name=resolved_tool_name,
                method=method,
                url=resolved_http_url,
                headers=tool_headers,
                inputs=merged_inputs,
                is_inline_config=is_inline_cfg,
                is_file_path=is_file_cfg,
                is_registered_tool=is_registered,
                authenticated=bool(eff_agent_id or (fe_session is not None)),
                agent_id=eff_agent_id,
                agent_token=explicit_agent_token or atok,
                approval_id=eff_approval_id,
                is_call_api=False,
            )

            # Server-side gate for requireHITLHint (Problem 8)
            if pol_res.allowed and has_hitl_hint:
                tool_p = pol_mgr.store.get_tool_policy(resolved_tool_name)
                if not (tool_p and tool_p.require_hitl is False):
                    if not (eff_approval_id and pol_mgr.is_approved(eff_approval_id)):
                        hitl_cfg_val = None
                        if tool_p and getattr(tool_p, "hitl_config", None):
                            hitl_cfg_val = (
                                tool_p.hitl_config.to_dict()
                                if hasattr(tool_p.hitl_config, "to_dict")
                                else tool_p.hitl_config
                            )
                        appr_record = pol_mgr.hitl_manager.create_approval_request(
                            tool_name=resolved_tool_name,
                            method=method,
                            url=resolved_http_url,
                            inputs=merged_inputs,
                            headers=tool_headers,
                            agent_id=eff_agent_id,
                            reason="requireHITLHint",
                            hitl_config=hitl_cfg_val,
                        )
                        new_appr_id = appr_record.approval_id
                        pol_res = PolicyEvaluationResult(
                            decision=PolicyDecision.REQUEST_VALIDATION,
                            allowed=False,
                            status_code=202,
                            reason="human_approval_required",
                            approval_id=new_appr_id,
                            details={
                                "status": "pending_human_approval",
                                "approval_id": new_appr_id,
                                "message": (
                                    f"Execution of write tool '{resolved_tool_name}' requires Human-in-the-Loop "
                                    f"(requireHITLHint) approval before outbound dispatch. Approval ID: '{new_appr_id}'."
                                ),
                            },
                        )

            if not pol_res.allowed:
                err_out = pol_res.to_error_response()
                obs_mgr.record_tool_call(
                    tool_name=resolved_tool_name or "call_from_config",
                    http_method=method,
                    http_url=gw_request.url or url_template,
                    http_headers=tool_headers,
                    ip=gw_request.ip,
                    agent_id=eff_agent_id,
                    organization_id=obs_org,
                    user_id=gw_request.user_id,
                    session_id=gw_request.session_id,
                    message_id=obs_msg_id,
                    unique_tool_call_id=obs_tc_id,
                    input_params=merged_inputs,
                    output_params=err_out,
                    status_code=pol_res.status_code,
                    success=False,
                    lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                    error_code=pol_res.reason,
                    error_message=err_out.get("error") or err_out.get("message"),
                    own_behaviour={
                        "decision": f"refused_policy_{pol_res.decision.value}",
                        "reason": pol_res.reason,
                    },
                )
                return err_out

        eff_schema_control = schema_control
        if not resolved_allow_schema_call_override and schema_control is False:
            eff_schema_control = None

        sc_res = sc_controller.validate_call_from_config(
            resolved_tool_def,
            merged_inputs,
            schema_control=eff_schema_control,
        )
        if not sc_res.valid:
            err_out = sc_res.to_error_response()
            obs_mgr.record_tool_call(
                tool_name=resolved_tool_name or "call_from_config",
                http_method=method,
                http_url=gw_request.url or url_template,
                http_headers=tool_headers,
                ip=gw_request.ip,
                agent_id=eff_agent_id,
                organization_id=obs_org,
                user_id=gw_request.user_id,
                session_id=gw_request.session_id,
                message_id=obs_msg_id,
                unique_tool_call_id=obs_tc_id,
                input_params=merged_inputs,
                output_params=err_out,
                status_code=400,
                success=False,
                lead_time_ms=(time.perf_counter() - t0) * 1000.0,
                error_code="schema_validation_failed",
                error_message=err_out.get("error"),
                own_behaviour={
                    "decision": "refused_schema_validation",
                    "violations": err_out.get("violations", []),
                },
            )
            return err_out
        if schema_control is not None:
            call_kwargs["schema_control"] = schema_control

        retried_401 = False

        async def _do_call_from_config() -> Dict[str, Any]:
            nonlocal retried_401
            local_kwargs = dict(call_kwargs)
            used_managed_token = False

            if oauth_configured and not any(
                k in local_kwargs for k in ("token", "auth_token", "bearer_token")
            ):
                try:
                    if get_tool_auth_info(resolved_tool_def)["mechanism"] == "token":
                        local_kwargs["token"] = await token_manager.get_access_token()
                        used_managed_token = True
                except Exception:
                    pass
            elif (
                fe_session is not None
                and fe_auth_config_manager is not None
                and fe_auth_config_manager.providers[fe_session.provider_id].workflow.propagate_token_to_backend
                and not any(k in local_kwargs for k in ("token", "auth_token", "bearer_token"))
            ):
                local_kwargs["token"] = fe_session.access_token

            resp = await proxy.execute_from_config(
                config=effective_config,
                inputs=inputs,
                tool_name=tool_name,
                **local_kwargs,
            )

            if used_managed_token and resp.get("status_code") == 401:
                retried_401 = True
                logger.warning(
                    "Received HTTP 401 on config execution; refreshing OAuth2 token and retrying."
                )
                token_manager.invalidate()
                local_kwargs["token"] = await token_manager.get_access_token(force_refresh=True)
                resp = await proxy.execute_from_config(
                    config=effective_config,
                    inputs=inputs,
                    tool_name=tool_name,
                    **local_kwargs,
                )

            return resp

        final_resp = await mcp_gateway.execute(gw_request, _do_call_from_config)
        gw_meta = final_resp.get("gateway") if isinstance(final_resp.get("gateway"), dict) else {}
        status_code_val = int(final_resp.get("status_code", 200))
        ok_flag = bool(final_resp.get("success", status_code_val < 400))
        if not ok_flag and "error_description" not in final_resp:
            err_info = resolve_tool_execution_error(
                resolved_tool_def,
                status_code=status_code_val,
                response_data=final_resp.get("data"),
                transport_error=final_resp.get("error"),
                inputs=merged_inputs,
            )
            final_resp.setdefault("error_description", err_info["error_description"])
            final_resp.setdefault("error_code", err_info["error_code"])
            tool_errors_cfg = resolved_tool_def.get("errors") or data_block.get("errors") or {}
            if not final_resp.get("error") or str(status_code_val) in normalize_tool_errors(tool_errors_cfg):
                final_resp["error"] = err_info["error"]
        if status_code_val == 429:
            decision_label = (
                "denied_throttling_429"
                if gw_meta.get("policy") == "throttling"
                else "denied_rate_limit_429"
            )
        elif gw_meta.get("idempotent_replayed") or gw_meta.get("idempotent_cached"):
            decision_label = "replayed_idempotent_cache"
        elif retried_401:
            decision_label = "retried_after_401_token_refresh"
        else:
            decision_label = "executed_upstream"

        obs_mgr.record_tool_call(
            tool_name=resolved_tool_name or "call_from_config",
            http_method=method,
            http_url=gw_request.url or url_template,
            http_headers=tool_headers,
            ip=gw_request.ip,
            agent_id=eff_agent_id,
            organization_id=obs_org,
            user_id=gw_request.user_id,
            session_id=gw_request.session_id,
            message_id=obs_msg_id,
            unique_tool_call_id=obs_tc_id,
            input_params=merged_inputs,
            output_params=final_resp.get("data"),
            status_code=status_code_val,
            success=ok_flag,
            lead_time_ms=(time.perf_counter() - t0) * 1000.0,
            error_code=(
                f"gateway_{gw_meta.get('policy')}"
                if status_code_val == 429 and gw_meta.get("policy")
                else (final_resp.get("error_code") or ("upstream_error" if not ok_flag else None))
            ),
            error_message=final_resp.get("error"),
            own_behaviour={
                "decision": decision_label,
                "retried_backend_401": retried_401,
                "schema_validated": not sc_res.skipped,
                "gateway": gw_meta,
            },
        )
        return final_resp

    @server.tool(
        name="call_from_config",
        description=(
            "Scalable tool to execute an API endpoint described in a JSON config "
            "(or by tool_name from the loaded ToolRegistry) with provided inputs."
        ),
    )
    async def _mcp_call_from_config(
        config: Optional[Union[Dict[str, Any], str, List[Any]]] = None,
        inputs: Optional[Dict[str, Any]] = None,
        tool_name: Optional[str] = None,
        gateway_context: Optional[Dict[str, Any]] = None,
        frontend_auth: Optional[Dict[str, Any]] = None,
        agent_context: Optional[Dict[str, Any]] = None,
        schema_control: Optional[Union[bool, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """MCP tool wrapper for call_from_config."""
        return await call_from_config(
            config=config,
            inputs=inputs,
            tool_name=tool_name,
            gateway_context=gateway_context,
            frontend_auth=frontend_auth,
            agent_context=agent_context,
            schema_control=schema_control,
        )

    # Aliases for flexibility
    execute_from_config = call_from_config
    call_api_from_config = call_from_config

    def execute_from_config_sync(
        config: Optional[Union[Dict[str, Any], str, List[Any]]] = None,
        inputs: Optional[Dict[str, Any]] = None,
        tool_name: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Synchronous helper for execute_from_config."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop and loop.is_running():
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(
                    asyncio.run,
                    execute_from_config(config=config, inputs=inputs, tool_name=tool_name, **kwargs),
                ).result()
        return asyncio.run(execute_from_config(config=config, inputs=inputs, tool_name=tool_name, **kwargs))

    call_from_config_sync = execute_from_config_sync
    call_api_from_config_sync = execute_from_config_sync

    async def call_from_tool_id(
        tool_id: str,
        inputs: Optional[Dict[str, Any]] = None,
        gateway_context: Optional[Dict[str, Any]] = None,
        frontend_auth: Optional[Dict[str, Any]] = None,
        agent_context: Optional[Dict[str, Any]] = None,
        schema_control: Optional[Union[bool, Dict[str, Any]]] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """
        Executes an API tool by looking up its tool_id or name in the server's ToolRegistry.

        Args:
            tool_id: Identifier or name of the tool in the ToolRegistry.
            inputs: Optional dictionary of input parameters for the tool.
            gateway_context: Optional dict with 'user_id', 'ip'/'client_ip', 'session_id',
                and/or 'idempotency_key' for gateway policy evaluation.
            frontend_auth: Optional dict supplying third-party authentication credentials,
                OAuth2 parameters, Bearer token, or `session_id`.
            agent_context: Optional dict with 'agent_id' and 'agent_token' for checking
                agent onboarding and permissions via PermissionController.
            schema_control: Optional bool (enable/disable) or schema dict overriding tool
                input validation rules.
            **kwargs: Additional input values.
        """
        matched_tool = (
            tool_registry.get_tool_by_id(tool_id)
            if hasattr(tool_registry, "get_tool_by_id")
            else None
        )
        if not matched_tool and hasattr(tool_registry, "get_tool"):
            matched_tool = tool_registry.get_tool(tool_id)

        if not matched_tool:
            err_out = {
                "status_code": 404,
                "http_code": 404,
                "error": f"Tool with ID '{tool_id}' not found in tool registry.",
                "error_code": "tool_not_found",
                "data": None,
                "result": None,
                "headers": {},
                "success": False,
            }
            obs_mgr.record_tool_call(
                tool_name=tool_id,
                http_method="MCP",
                http_url="mcp://tools/call_from_tool_id",
                input_params=dict(inputs or {}),
                output_params=err_out,
                status_code=404,
                success=False,
                error_code="tool_not_found",
                error_message=err_out["error"],
                own_behaviour={"decision": "refused_tool_not_found"},
            )
            return err_out

        resolved_tname = (
            (matched_tool.get("identity") or {}).get("name")
            or matched_tool.get("name")
            or tool_id
        )
        return await call_from_config(
            config=None,
            inputs=inputs,
            tool_name=resolved_tname,
            gateway_context=gateway_context,
            frontend_auth=frontend_auth,
            agent_context=agent_context,
            schema_control=schema_control,
            **kwargs,
        )

    @server.tool(
        name="call_from_tool_id",
        description=(
            "Execute an API tool by its tool_id or name using the server's ToolRegistry. "
            "Allows calling endpoints without providing full connection or authentication parameters."
        ),
    )
    async def _mcp_call_from_tool_id(
        tool_id: str,
        inputs: Optional[Dict[str, Any]] = None,
        gateway_context: Optional[Dict[str, Any]] = None,
        frontend_auth: Optional[Dict[str, Any]] = None,
        agent_context: Optional[Dict[str, Any]] = None,
        schema_control: Optional[Union[bool, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """MCP tool wrapper for call_from_tool_id."""
        return await call_from_tool_id(
            tool_id=tool_id,
            inputs=inputs,
            gateway_context=gateway_context,
            frontend_auth=frontend_auth,
            agent_context=agent_context,
            schema_control=schema_control,
        )

    def execute_from_tool_id_sync(
        tool_id: str,
        inputs: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Synchronous helper for execute_from_tool_id."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop and loop.is_running():
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(
                    asyncio.run,
                    call_from_tool_id(tool_id=tool_id, inputs=inputs, **kwargs),
                ).result()
        return asyncio.run(call_from_tool_id(tool_id=tool_id, inputs=inputs, **kwargs))

    call_from_tool_id_sync = execute_from_tool_id_sync
    execute_from_tool_id = call_from_tool_id
    server.call_from_tool_id = call_from_tool_id
    server.call_from_tool_id_sync = call_from_tool_id_sync
    server.execute_from_tool_id = execute_from_tool_id
    server.execute_from_tool_id_sync = execute_from_tool_id_sync

    server.call_api = call_api
    server.execute = call_from_config
    server.execute_sync = execute_from_config_sync
    server.call_from_config = call_from_config
    server.call_from_config_sync = call_from_config_sync
    server.call_api_from_config = call_api_from_config
    server.call_api_from_config_sync = call_api_from_config_sync
    server.list_registry_tools = list_tools
    server.filter_registry_tools = filter_tools
    server.search_registry_tools = search_tools
    server.agent_registration = (
        permission_controller.enforce_for_all_requests
    )
    server.tool_display_fields = resolved_tool_display_fields
    server.allow_partial_config = resolved_allow_partial_config

    if not hasattr(server, "streamable_http_app"):
        def _streamable_http_app(*args: Any, **kwargs: Any) -> Any:
            if hasattr(server, "http_app"):
                kwargs.setdefault("transport", "streamable-http")
                return server.http_app(**kwargs)
            raise AttributeError("streamable_http_app is not supported on this MCP server instance")
        server.streamable_http_app = _streamable_http_app

    if not hasattr(server, "sse_app"):
        def _sse_app(*args: Any, **kwargs: Any) -> Any:
            if hasattr(server, "http_app"):
                kwargs.setdefault("transport", "sse")
                return server.http_app(**kwargs)
            raise AttributeError("sse_app is not supported on this MCP server instance")
        server.sse_app = _sse_app

    return server


def parse_arguments(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """
    Parses CLI arguments with layered precedence:
    1. Explicit CLI flags
    2. JSON `server_config` file (`--server-config` / `-f` or `SERVER_CONFIG` env var)
    3. Environment variables
    4. Built-in defaults
    """
    parser = argparse.ArgumentParser(
        description="MCP Server - FastMCP integration for any API."
    )
    parser.add_argument(
        "--server-config",
        "-f",
        default=None,
        help="Path to a JSON configuration file supplying server arguments (can also be set via SERVER_CONFIG env var).",
    )
    parser.add_argument(
        "--client-id",
        "-c",
        default=None,
        help="OAuth2 Client ID (can also be set via server_config or CLIENT_ID env var).",
    )
    parser.add_argument(
        "--client-secret",
        "-s",
        default=None,
        help="OAuth2 Client Secret (can also be set via server_config or CLIENT_SECRET env var).",
    )
    parser.add_argument(
        "--secret-manager",
        default=None,
        help="Secret manager provider ('vault' or 'google_secret_manager' / 'gcp').",
    )
    parser.add_argument(
        "--secret-manager-key",
        default=None,
        help=(
            "Access key reference for the secret manager. For Vault, must be the name of an "
            "environment variable holding the Vault token (e.g. 'VAULT_TOKEN')."
        ),
    )
    parser.add_argument(
        "--secret-project-id",
        default=None,
        help="GCP project ID for Google Secret Manager or optional secret path prefix for Vault.",
    )
    parser.add_argument(
        "--client-id-secret",
        default=None,
        help="Secret name in the secret manager containing the OAuth2 client_id.",
    )
    parser.add_argument(
        "--client-secret-secret",
        default=None,
        help="Secret name in the secret manager containing the OAuth2 client_secret.",
    )
    parser.add_argument(
        "--vault-addr",
        default=None,
        help="HashiCorp Vault server URL (falls back to VAULT_ADDR).",
    )
    parser.add_argument(
        "--vault-mount",
        default=None,
        help="HashiCorp Vault KV mount point (falls back to VAULT_MOUNT_POINT; default: 'secret').",
    )
    parser.add_argument(
        "--vault-namespace",
        default=None,
        help="HashiCorp Vault namespace (falls back to VAULT_NAMESPACE).",
    )
    parser.add_argument(
        "--token-url",
        default=None,
        help="OAuth2 token endpoint URL.",
    )
    parser.add_argument(
        "--api-base-url",
        default=None,
        help="API base URL.",
    )
    parser.add_argument(
        "--scope",
        default=None,
        help="OAuth2 scopes separated by spaces.",
    )
    parser.add_argument(
        "--mock-mode",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable mock OAuth2 token generation for local testing.",
    )
    parser.add_argument(
        "--registry-source",
        choices=list(VALID_REGISTRY_SOURCES) + list(REGISTRY_SOURCE_ALIASES.keys()),
        default=None,
        help="Tool registry backend source (json, redis, mongodb, firestore, postgres, memory).",
    )
    parser.add_argument(
        "--tools-path",
        default=None,
        help="Path to local JSON file or directory containing tool definitions (can also be set via TOOLS_PATH env var).",
    )
    parser.add_argument(
        "--gateway-config",
        default=None,
        help=(
            "Path to a separated JSON/YAML gateway configuration file defining "
            "throttling, rate_limiting, and idempotency strategies (can also be set "
            "via GATEWAY_CONFIG env var or 'gateway' section in server_config)."
        ),
    )
    parser.add_argument(
        "--frontend-auth-config",
        default=None,
        help=(
            "Path to a JSON frontend authentication configuration file defining "
            "third-party authentication methods, endpoints, workflows, validated ID types, "
            "and password policies (can also be set via FRONTEND_AUTH_CONFIG env var or "
            "'frontend_auth_config' in server_config)."
        ),
    )
    parser.add_argument(
        "--agent-onboarding-config",
        default=None,
        help=(
            "Path to a JSON agent onboarding & permissioning policy file governing "
            "allowed agent providers/organizations/IP ranges and permission enforcement "
            "(can also be set via AGENT_ONBOARDING_CONFIG env var)."
        ),
    )
    parser.add_argument(
        "--schema-control",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Enable or disable input schema control on call_api and call_from_config "
            "(default: enabled; can also be set via SCHEMA_CONTROL_ENABLED env var)."
        ),
    )
    parser.add_argument(
        "--observability",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Enable or disable MCP observability recording for tool calls and server health "
            "(default: enabled; can also be set via OBSERVABILITY_ENABLED env var)."
        ),
    )
    parser.add_argument(
        "--observability-redis-url",
        default=None,
        help=(
            "Dedicated Redis or Valkey connection URL for the separate observability database "
            "(e.g. 'redis://host:6379/2'; falls back to OBSERVABILITY_REDIS_URL, or separate "
            "in-memory store when unset)."
        ),
    )
    parser.add_argument(
        "--registry-only",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enforce registry-only execution where call_from_config only accepts tool_name and refuses inline configs and local file paths (default: true).",
    )
    parser.add_argument(
        "--disable-call-api",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Disable the call_api tool entirely (default: false).",
    )
    parser.add_argument(
        "--policy-enabled",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable declarative pre-flight policy evaluation (default: true).",
    )
    parser.add_argument(
        "--observability-api-key",
        default=None,
        help="Optional API key required to access /observability/* endpoints (can also be set via OBSERVABILITY_API_KEY).",
    )
    parser.add_argument(
        "--require-observability-auth",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Require API key authentication on /observability/* endpoints (can also be set via REQUIRE_OBSERVABILITY_AUTH).",
    )
    parser.add_argument(
        "--allow-schema-call-override",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Allow per-call schema_control argument to override or disable server schema validation (default: false).",
    )
    parser.add_argument(
        "--trust-tool-args-context",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Trust user_id, ip, and session_id supplied in tool arguments/gateway_context (default: false; credentials extracted strictly from session/transport).",
    )
    parser.add_argument(
        "--ssrf-protection",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable strict SSRF protection against private, loopback, and metadata IPs (default: true).",
    )
    parser.add_argument(
        "--allow-internal-ips",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Allow outbound requests to private, loopback, and link-local IP addresses (default: false).",
    )
    parser.add_argument(
        "--ssrf-allowed-hosts",
        default=None,
        help="Comma-separated list of hostnames or host:port combinations allowed despite SSRF protection.",
    )
    parser.add_argument(
        "--rate-limit-cache-url",
        default=None,
        help=(
            "Redis or Valkey connection URL for distributed rate-limiting cache "
            "(e.g. 'redis://host:6379/0' or 'valkey://host:6379/0'; falls back to "
            "RATE_LIMIT_CACHE_URL / GATEWAY_CACHE_URL, or in-memory store when unset)."
        ),
    )
    parser.add_argument(
        "--transport",
        choices=list(VALID_TRANSPORTS),
        default=None,
        help="MCP transport protocol (stdio, sse, or streamable-http; default: stdio).",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Host to bind for HTTP/SSE transport (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Port to bind for HTTP/SSE transport (default: 8000).",
    )
    parser.add_argument(
        "--tls-certfile",
        default=None,
        help="Path to PEM server certificate file for HTTPS/TLS (can also be set via TLS_CERTFILE).",
    )
    parser.add_argument(
        "--tls-keyfile",
        default=None,
        help="Path to PEM private key file for HTTPS/TLS (can also be set via TLS_KEYFILE).",
    )
    parser.add_argument(
        "--tls-ca-certs",
        default=None,
        help="Path to PEM CA certificate bundle for TLS verification / mTLS (can also be set via TLS_CA_CERTS).",
    )
    parser.add_argument(
        "--tls-client-auth",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Require mutual TLS (mTLS) client certificates when TLS is enabled (TLS_CLIENT_AUTH).",
    )
    parser.add_argument(
        "--agent-registration",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Activate or deactivate agent registration enforcement prior to connecting to endpoints (AGENT_REGISTRATION).",
    )
    parser.add_argument(
        "--tool-display-fields",
        default=None,
        help="Comma-separated list or JSON array of tool configuration fields to display to agents (TOOL_DISPLAY_FIELDS).",
    )
    parser.add_argument(
        "--partial-config",
        "--allow-partial-config",
        action=argparse.BooleanOptionalAction,
        default=None,
        dest="allow_partial_config",
        help="Allow or disallow executing call_from_config from a partial tool configuration (ALLOW_PARTIAL_CONFIG).",
    )

    args = parser.parse_args(argv)

    server_config_path = args.server_config or os.getenv("SERVER_CONFIG")
    cfg = load_server_config(server_config_path) if server_config_path else {}

    def _resolve(cli_val: Any, key: str, env_var: Optional[str], default: Any) -> Any:
        if cli_val is not None:
            return cli_val
        if key in cfg and cfg[key] is not None:
            return cfg[key]
        if env_var:
            env_val = os.getenv(env_var)
            if env_val is not None and env_val != "":
                return env_val
        return default

    args.server_config = server_config_path
    args.client_id = str(_resolve(args.client_id, "client_id", "CLIENT_ID", ""))
    args.client_secret = str(_resolve(args.client_secret, "client_secret", "CLIENT_SECRET", ""))
    args.secret_manager = _resolve(
        args.secret_manager, "secret_manager_provider", "SECRET_MANAGER_PROVIDER", None
    )
    args.secret_manager_key = _resolve(
        args.secret_manager_key, "secret_manager_key", "SECRET_MANAGER_KEY", None
    )
    args.secret_project_id = _resolve(
        args.secret_project_id, "secret_project_id", "SECRET_PROJECT_ID", None
    )
    args.client_id_secret = _resolve(
        args.client_id_secret, "client_id_secret", "CLIENT_ID_SECRET", None
    )
    args.client_secret_secret = _resolve(
        args.client_secret_secret, "client_secret_secret", "CLIENT_SECRET_SECRET", None
    )
    args.vault_addr = _resolve(args.vault_addr, "vault_addr", "VAULT_ADDR", None)
    args.vault_mount = _resolve(args.vault_mount, "vault_mount", "VAULT_MOUNT_POINT", None)
    args.vault_namespace = _resolve(
        args.vault_namespace, "vault_namespace", "VAULT_NAMESPACE", None
    )
    args.secret_manager_options = cfg.get("secret_manager_options")
    args.token_url = str(_resolve(args.token_url, "token_url", "TOKEN_URL", "http://localhost"))
    args.api_base_url = str(
        _resolve(args.api_base_url, "api_base_url", "API_BASE_URL", "http://localhost")
    )
    args.scope = str(_resolve(args.scope, "scope", "SCOPE", "default"))
    args.mock_mode = _parse_bool(_resolve(args.mock_mode, "mock_mode", "MOCK_MODE", False))
    raw_reg_src = _resolve(args.registry_source, "registry_source", "REGISTRY_SOURCE", None)
    args.registry_source = (
        REGISTRY_SOURCE_ALIASES.get(str(raw_reg_src).strip().lower(), str(raw_reg_src).strip().lower())
        if raw_reg_src is not None
        else None
    )
    args.tools_path = _resolve(args.tools_path, "tools_path", "TOOLS_PATH", None)
    args.registry_options = cfg.get("registry_options")
    args.gateway_config = _resolve(
        args.gateway_config, "gateway_config", "GATEWAY_CONFIG", None
    )
    args.frontend_auth_config = _resolve(
        args.frontend_auth_config, "frontend_auth_config", "FRONTEND_AUTH_CONFIG", None
    )
    args.agent_onboarding_config = _resolve(
        args.agent_onboarding_config,
        "agent_onboarding_config",
        "AGENT_ONBOARDING_CONFIG",
        None,
    )
    args.schema_control = _parse_bool(
        _resolve(args.schema_control, "schema_control_enabled", "SCHEMA_CONTROL_ENABLED", True)
    )
    args.observability = _parse_bool(
        _resolve(args.observability, "observability_enabled", "OBSERVABILITY_ENABLED", True)
    )
    args.observability_redis_url = _resolve(
        args.observability_redis_url,
        "observability_redis_url",
        "OBSERVABILITY_REDIS_URL",
        None,
    )
    args.registry_only = _parse_bool(
        _resolve(args.registry_only, "registry_only", "REGISTRY_ONLY", True)
    )
    args.disable_call_api = _parse_bool(
        _resolve(args.disable_call_api, "disable_call_api", "DISABLE_CALL_API", False)
    )
    args.allow_schema_call_override = _parse_bool(
        _resolve(args.allow_schema_call_override, "allow_schema_call_override", "ALLOW_SCHEMA_CALL_OVERRIDE", False)
    )
    args.trust_tool_args_context = _parse_bool(
        _resolve(args.trust_tool_args_context, "trust_tool_args_context", "TRUST_TOOL_ARGS_CONTEXT", False)
    )
    args.ssrf_protection = _parse_bool(
        _resolve(args.ssrf_protection, "ssrf_protection", "SSRF_PROTECTION", True)
    )
    args.allow_internal_ips = _parse_bool(
        _resolve(args.allow_internal_ips, "allow_internal_ips", "ALLOW_INTERNAL_IPS", False)
    )
    args.ssrf_allowed_hosts = _resolve(
        args.ssrf_allowed_hosts, "ssrf_allowed_hosts", "SSRF_ALLOWED_HOSTS", None
    )
    args.policy_enabled = _parse_bool(
        _resolve(args.policy_enabled, "policy_enabled", "POLICY_ENABLED", False)
    )
    args.observability_api_key = _resolve(
        args.observability_api_key, "observability_api_key", "OBSERVABILITY_API_KEY", None
    )
    args.require_observability_auth = _parse_bool(
        _resolve(
            args.require_observability_auth,
            "require_observability_auth",
            "REQUIRE_OBSERVABILITY_AUTH",
            False,
        )
    )
    args.rate_limit_cache_url = _resolve(
        args.rate_limit_cache_url,
        "rate_limit_cache_url",
        "RATE_LIMIT_CACHE_URL",
        os.getenv("GATEWAY_CACHE_URL") or None,
    )
    args.transport = str(_resolve(args.transport, "transport", "MCP_TRANSPORT", "stdio"))
    args.host = str(_resolve(args.host, "host", "HOST", "127.0.0.1"))
    args.port = int(_resolve(args.port, "port", "PORT", 8000))
    args.tls_certfile = _resolve(args.tls_certfile, "tls_certfile", "TLS_CERTFILE", None)
    args.tls_keyfile = _resolve(args.tls_keyfile, "tls_keyfile", "TLS_KEYFILE", None)
    args.tls_ca_certs = _resolve(args.tls_ca_certs, "tls_ca_certs", "TLS_CA_CERTS", None)
    args.tls_client_auth = _parse_bool(
        _resolve(args.tls_client_auth, "tls_client_auth", "TLS_CLIENT_AUTH", False)
    )
    raw_ag_reg = _resolve(args.agent_registration, "agent_registration", "AGENT_REGISTRATION", None)
    args.agent_registration = _parse_bool(raw_ag_reg) if raw_ag_reg is not None else None
    args.tool_display_fields = _resolve(
        args.tool_display_fields, "tool_display_fields", "TOOL_DISPLAY_FIELDS", None
    )
    raw_partial = _resolve(args.allow_partial_config, "allow_partial_config", "ALLOW_PARTIAL_CONFIG", None)
    args.allow_partial_config = _parse_bool(raw_partial) if raw_partial is not None else True

    return args


def run_mcp_server(mcp_server: Any, *, transport: str, host: str, port: int) -> None:
    """
    Runs `mcp_server` over `stdio`, `sse`, or `streamable-http`, automatically serving
    HTTPS (TLS 1.2+) via `uvicorn` when `tls_certfile` and `tls_keyfile` are configured.
    """
    tls_cfg = getattr(mcp_server, "tls_config", {}) or {}
    if transport in ("streamable-http", "sse") and tls_cfg.get("enabled"):
        import uvicorn

        app = (
            mcp_server.streamable_http_app()
            if transport == "streamable-http"
            else mcp_server.sse_app()
        )
        uv_kwargs: Dict[str, Any] = {
            "host": host,
            "port": port,
            "ssl_certfile": tls_cfg["certfile"],
            "ssl_keyfile": tls_cfg["keyfile"],
            "ssl_version": ssl.PROTOCOL_TLS_SERVER,
        }
        if tls_cfg.get("ca_certs"):
            uv_kwargs["ssl_ca_certs"] = tls_cfg["ca_certs"]
        if tls_cfg.get("client_auth"):
            uv_kwargs["ssl_cert_reqs"] = ssl.CERT_REQUIRED
        uvicorn.run(app, **uv_kwargs)
        return

    run_sig = inspect.signature(mcp_server.run)
    run_has_var_kw = any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in run_sig.parameters.values()
    )
    run_kwargs: Dict[str, Any] = {"transport": transport}
    if transport in ("streamable-http", "sse"):
        if "host" in run_sig.parameters or run_has_var_kw:
            run_kwargs["host"] = host
        if "port" in run_sig.parameters or run_has_var_kw:
            run_kwargs["port"] = port
        settings_obj = getattr(mcp_server, "settings", None)
        if settings_obj is not None:
            if hasattr(settings_obj, "host"):
                settings_obj.host = host
            if hasattr(settings_obj, "port"):
                settings_obj.port = port
    mcp_server.run(**run_kwargs)


def main() -> None:
    """Entry point for running the Universal MCP Server."""
    args = parse_arguments()
    if args.tls_ca_certs and not os.getenv("TLS_CA_CERTS"):
        os.environ["TLS_CA_CERTS"] = str(args.tls_ca_certs)
    mcp_server = create_universal_mcp_server(
        client_id=args.client_id,
        client_secret=args.client_secret,
        token_url=args.token_url,
        api_base_url=args.api_base_url,
        scope=args.scope,
        mock_mode=args.mock_mode,
        host=args.host,
        port=args.port,
        registry_source=args.registry_source,
        tools_path=args.tools_path,
        registry_options=args.registry_options,
        secret_manager_provider=args.secret_manager,
        secret_manager_key=args.secret_manager_key,
        secret_project_id=args.secret_project_id,
        client_id_secret=args.client_id_secret,
        client_secret_secret=args.client_secret_secret,
        vault_addr=args.vault_addr,
        vault_mount=args.vault_mount,
        vault_namespace=args.vault_namespace,
        secret_manager_options=args.secret_manager_options,
        gateway_config=args.gateway_config,
        rate_limit_cache_url=args.rate_limit_cache_url,
        frontend_auth_config=args.frontend_auth_config,
        agent_onboarding_config=args.agent_onboarding_config,
        schema_control_enabled=args.schema_control,
        observability_enabled=args.observability,
        observability_redis_url=args.observability_redis_url,
        registry_only=args.registry_only,
        disable_call_api=args.disable_call_api,
        policy_enabled=args.policy_enabled,
        observability_api_key=args.observability_api_key,
        require_observability_auth=args.require_observability_auth,
        allow_schema_call_override=args.allow_schema_call_override,
        trust_tool_args_context=args.trust_tool_args_context,
        ssrf_protection=args.ssrf_protection,
        allow_internal_ips=args.allow_internal_ips,
        ssrf_allowed_hosts=args.ssrf_allowed_hosts,
        tls_certfile=args.tls_certfile,
        tls_keyfile=args.tls_keyfile,
        tls_ca_certs=args.tls_ca_certs,
        tls_client_auth=args.tls_client_auth,
        agent_registration=args.agent_registration,
        tool_display_fields=args.tool_display_fields,
        allow_partial_config=args.allow_partial_config,
    )
    logger.info(
        "Starting Universal MCP Server (transport=%s, host=%s, port=%d, tls=%s, loaded_tools=%d)",
        args.transport,
        args.host,
        args.port,
        bool(mcp_server.tls_config.get("enabled")),
        len(mcp_server.registry.tools),
    )
    run_mcp_server(mcp_server, transport=args.transport, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
