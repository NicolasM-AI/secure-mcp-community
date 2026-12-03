import os
import re
import json
import logging
import asyncio
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from urllib.parse import parse_qs, quote, urlsplit, urlunsplit
import httpx
from fastmcp import FastMCP

try:
    from . import tool_auth
except ImportError:
    try:
        import tool_auth
    except ImportError:
        tool_auth = None

try:
    from schema_controller import SchemaController
except ImportError:
    from .schema_controller import SchemaController

try:
    from tool_registry_client import resolve_tool_execution_error
except ImportError:
    try:
        from .tool_registry_client import resolve_tool_execution_error
    except ImportError:
        try:
            from tool_registry import resolve_tool_execution_error
        except ImportError:
            from .tool_registry import resolve_tool_execution_error

# Configure logging for production-grade observability
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("GenericProxy")

# Initialize FastMCP
mcp = FastMCP(
    name="Universal API Proxy",
    instructions=(
        "A scalable microservice to execute arbitrary API calls on behalf of agents."
    ),
)
server = mcp

# High-performance AsyncClient configuration
# We use a global client to benefit from connection pooling across calls.
# Limits are tuned for high concurrency.
TIMEOUT = httpx.Timeout(30.0, connect=10.0)
LIMITS = httpx.Limits(max_connections=1000, max_keepalive_connections=200)

# Canonical URL placeholder pattern (supports `{param}`, `{{param}}`, hyphens, underscores, and dots)
URL_PLACEHOLDER_RE = re.compile(r"\{+([a-zA-Z0-9_.\-]+)\}+")

INTERNAL_CONTEXT_KEYS: Tuple[str, ...] = (
    "token",
    "auth_token",
    "bearer_token",
    "session_state",
    "tool_context",
    "auth_id",
    "force_refresh",
    "user_id",
    "client_ip",
    "session_id",
    "idempotency_key",
    "gateway_context",
    "frontend_auth",
    "agent_context",
    "agent_id",
    "agent_token",
    "schema_control",
    "observability_context",
    "organization_id",
    "org_id",
    "message_id",
    "unique_tool_call_id",
    "tool_call_id",
)


def extract_url_placeholders(url_template: str) -> List[str]:
    """Extracts unique URL placeholder names in order of appearance (supports `{p}` and `{{p}}`)."""
    if not url_template:
        return []
    return list(dict.fromkeys(URL_PLACEHOLDER_RE.findall(url_template)))


def aggregate_tool_inputs(
    config_data: Any,
    tool_def: Dict[str, Any],
    inputs: Optional[Dict[str, Any]] = None,
    kwargs: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Aggregates tool inputs across configuration defaults and call-time arguments
    in strict precedence order (later layers re-insert keys at the end and override earlier ones):
    1. Top-level config_data ('inputs', 'input', 'arguments', 'params', 'values')
    2. tool_def['inputs']
    3. tool_def['data']['input_values']
    4. Call-time `inputs` dict
    5. Call-time `kwargs`
    """
    data = tool_def.get("data", {}) if isinstance(tool_def.get("data"), dict) else {}
    raw_input_schema = data.get("input", {}) if isinstance(data.get("input"), dict) else {}
    resolved: Dict[str, Any] = {}

    def _merge(source: Optional[Dict[str, Any]]) -> None:
        if not isinstance(source, dict):
            return
        for k, v in source.items():
            eff_k = (
                "from"
                if (k == "from_" and "from" not in source and "from_" not in raw_input_schema)
                else k
            )
            resolved.pop(eff_k, None)
            resolved[eff_k] = v

    if isinstance(config_data, dict):
        for k in ("inputs", "input", "arguments", "params", "values"):
            if isinstance(config_data.get(k), dict):
                _merge(config_data[k])

    if isinstance(tool_def.get("inputs"), dict):
        _merge(tool_def["inputs"])
    if isinstance(data.get("input_values"), dict):
        _merge(data["input_values"])
    if isinstance(inputs, dict):
        _merge(inputs)
    if isinstance(kwargs, dict):
        _merge(kwargs)

    return resolved


def interpolate_url_placeholders(
    base_url: str,
    resolved_inputs: Dict[str, Any],
    mapping: Optional[Dict[str, str]] = None,
    *,
    encode: bool = True,
) -> Tuple[str, Set[str], Dict[str, Any], List[Tuple[str, str]]]:
    """
    Resolves and RFC 3986 percent-encodes `{param}` / `{{param}}` placeholders in `base_url`.

    Supports `data.mapping` in both directions:
    - Forward alias (`{"action_code": "action-code"}` with `{action-code}` in URL and `action_code` passed)
    - Reverse alias (`{"action_code": "action-code"}` with `{action_code}` in URL and `action-code` passed)

    Returns:
        `(interpolated_url, consumed_keys, resolved_placeholder_values, errors)`
        where `errors` is a list of `(param_name, reason)` with `reason` in `("missing", "null")`.
    """
    norm_mapping: Dict[str, str] = (
        {str(k): str(v) for k, v in mapping.items()}
        if isinstance(mapping, dict)
        else {}
    )
    placeholders = extract_url_placeholders(base_url)
    consumed_params: Set[str] = set()
    placeholder_values: Dict[str, Any] = {}
    errors: List[Tuple[str, str]] = []
    url = base_url

    for param in placeholders:
        primary_keys = {param} | {
            src for src, dst in norm_mapping.items() if dst == param
        }
        consumed_params.update(primary_keys)

        found = False
        val: Any = None
        for k, v in resolved_inputs.items():
            if k in primary_keys:
                found = True
                val = v

        # Fallback: URL used `{src}` while `mapping` maps `src -> dst` and caller passed `dst`
        if not found and param in norm_mapping:
            reverse_key = norm_mapping[param]
            consumed_params.add(reverse_key)
            if reverse_key in resolved_inputs:
                found = True
                val = resolved_inputs[reverse_key]

        if not found:
            errors.append((param, "missing"))
            continue
        if val is None:
            errors.append((param, "null"))
            continue

        placeholder_values[param] = val
        raw_str = str(val)
        encoded_val = quote(raw_str, safe="") if encode else raw_str
        pattern = re.compile(r"\{+" + re.escape(param) + r"\}+")
        url = pattern.sub(lambda _m, ev=encoded_val: ev, url)

    return url, consumed_params, placeholder_values, errors


def parse_config(config: Union[Dict[str, Any], str, list]) -> Union[Dict[str, Any], list]:
    """Parses a configuration input which can be a dict, list, JSON string, or file/directory path."""
    if isinstance(config, (dict, list)):
        return config
    if isinstance(config, str):
        config_str = config.strip()
        # If it's a directory of JSON tool definitions
        if "\n" not in config_str and os.path.isdir(config_str):
            tools = []
            seen_names = set()
            for root, dirs, files in os.walk(config_str):
                dirs.sort()
                for fname in sorted(files):
                    if not fname.endswith(".json"):
                        continue
                    fpath = os.path.join(root, fname)
                    parsed = parse_config(fpath)
                    extracted = (
                        parsed.get("tools", [])
                        if isinstance(parsed, dict) and isinstance(parsed.get("tools"), list)
                        else ([parsed] if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else []))
                    )
                    for tool in extracted:
                        if not isinstance(tool, dict):
                            continue
                        name = tool.get("identity", {}).get("name")
                        if name:
                            if name in seen_names:
                                continue
                            seen_names.add(name)
                        tools.append(tool)
            return {"tools": tools}

        # If it's a file path
        if (config_str.endswith(".json") or "\n" not in config_str) and os.path.isfile(config_str):
            with open(config_str, "r", encoding="utf-8") as f:
                config_str = f.read().strip()

        try:
            return json.loads(config_str)
        except json.JSONDecodeError:
            # Resilient JSON repair: fix trailing commas and missing commas
            cleaned = re.sub(r",\s*([\]}])", r"\1", config_str)
            cleaned = re.sub(r'("|\d|true|false|null)\s*\n\s*("[a-zA-Z0-9_]+"\s*:)', r'\1,\n\2', cleaned)
            return json.loads(cleaned)
    raise ValueError(f"Unsupported config type: {type(config)}")


def extract_tool_def(config_data: Union[Dict[str, Any], list], tool_name: Optional[str] = None) -> Dict[str, Any]:
    """Extracts the target tool definition from parsed configuration data."""
    if isinstance(config_data, list):
        tools = config_data
    elif isinstance(config_data, dict):
        if "tools" in config_data and isinstance(config_data["tools"], list):
            tools = config_data["tools"]
        elif "connection" in config_data or "identity" in config_data:
            return config_data
        else:
            raise ValueError("Invalid config format: expected 'tools' list or a single tool definition with 'connection'")
    else:
        raise ValueError(f"Unexpected configuration format: {type(config_data)}")

    if not tools:
        raise ValueError("No tools found in config")

    if tool_name:
        for t in tools:
            if t.get("identity", {}).get("name") == tool_name:
                return t
        for t in tools:
            if t.get("identity", {}).get("name", "").lower() == tool_name.lower():
                return t
        available = [t.get("identity", {}).get("name") for t in tools]
        raise ValueError(f"Tool '{tool_name}' not found in config. Available tools: {available}")

    return tools[0]


def get_tool_auth_info(tool_def: Dict[str, Any]) -> Dict[str, Any]:
    """Inspects a tool definition to determine its authentication mechanism and config."""
    connection = tool_def.get("connection", {})
    auth_mechanism = connection.get("auth_mechanism")
    auth_id = (
        connection.get("auth_id")
        or connection.get("auth_config_id")
        or (connection.get("auth_config", {}).get("id") if isinstance(connection.get("auth_config"), dict) else None)
    )
    if auth_mechanism == "token" or auth_id or connection.get("auth_type") in ("token", "bearer", "oauth2"):
        return {
            "mechanism": "token",
            "auth_id": auth_id,
            "auth_config": connection.get("auth_config") or auth_id
        }
    return {
        "mechanism": "api_secret",
        "api_key": connection.get("api_key"),
        "api_secret": connection.get("api_secret"),
        "auth_type": connection.get("auth_type", "custom" if connection.get("api_key") else None)
    }


class ProxyService:
    def __init__(
        self,
        schema_controller: Optional[SchemaController] = None,
        verify: Optional[Any] = None,
    ):
        self._client: Optional[httpx.AsyncClient] = None
        self._client_loop: Optional[asyncio.AbstractEventLoop] = None
        self._verify = verify
        self.schema_controller: Optional[SchemaController] = (
            schema_controller if schema_controller is not None else SchemaController(enabled=True)
        )

    @property
    def client(self) -> httpx.AsyncClient:
        """Retrieves or initializes the AsyncClient bound to the current running event loop."""
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None

        if self._client is None or self._client.is_closed or (current_loop and self._client_loop != current_loop):
            try:
                from tls_utils import resolve_httpx_verify
            except ImportError:
                from .tls_utils import resolve_httpx_verify

            try:
                import h2  # noqa: F401
                enable_http2 = True
            except ImportError:
                enable_http2 = False

            self._client = httpx.AsyncClient(
                timeout=TIMEOUT,
                limits=LIMITS,
                follow_redirects=True,
                http2=enable_http2,  # Enable HTTP/2 for better performance where supported
                verify=resolve_httpx_verify(self._verify),
            )
            self._client_loop = current_loop
        return self._client

    async def close(self):
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None
            self._client_loop = None

    async def execute_request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        json_data: Optional[Union[Dict[str, Any], list]] = None,
        auth_type: Optional[str] = None,
        api_key: Optional[str] = None,
        api_secret: Optional[str] = None
    ) -> Dict[str, Any]:
        """Executes the HTTP request with provided configuration."""
        
        req_headers = headers.copy() if headers else {}
        
        # Handle Authentication
        if auth_type == "bearer" and api_key:
            req_headers["Authorization"] = f"Bearer {api_key}"
        elif auth_type == "basic" and api_key:
            import base64
            auth_str = f"{api_key}:{api_secret or ''}"
            encoded = base64.b64encode(auth_str.encode()).decode()
            req_headers["Authorization"] = f"Basic {encoded}"
        elif auth_type == "custom" and api_key:
            # Common pattern: X-API-Key
            req_headers["X-API-Key"] = api_key
            if api_secret:
                req_headers["X-API-Secret"] = api_secret

        effective_url = url
        effective_params: Optional[Any] = None
        if isinstance(params, dict):
            cleaned_params = {k: v for k, v in params.items() if v is not None}
            if cleaned_params:
                parsed_url = urlsplit(url)
                if parsed_url.query:
                    merged_q: Dict[str, Any] = {}
                    for qk, qv_list in parse_qs(parsed_url.query, keep_blank_values=True).items():
                        merged_q[qk] = qv_list[0] if len(qv_list) == 1 else qv_list
                    merged_q.update(cleaned_params)
                    effective_url = urlunsplit(
                        (parsed_url.scheme, parsed_url.netloc, parsed_url.path, "", parsed_url.fragment)
                    )
                    effective_params = merged_q
                else:
                    effective_params = cleaned_params
        elif params is not None:
            effective_params = params

        try:
            logger.info(f"Dispatching {method} to {effective_url}")
            
            response = await self.client.request(
                method=method.upper(),
                url=effective_url,
                headers=req_headers,
                params=effective_params,
                json=json_data
            )
            
            # Attempt to parse JSON, fallback to text
            try:
                result = response.json()
            except json.JSONDecodeError:
                result = response.text

            return {
                "status_code": response.status_code,
                "data": result,
                "headers": dict(response.headers),
                "success": response.is_success
            }

        except httpx.RequestError as exc:
            logger.error(f"Request failed: {exc}")
            return {
                "status_code": 500,
                "error": str(exc),
                "success": False
            }

    async def execute_from_config(
        self,
        config: Union[Dict[str, Any], str, list],
        inputs: Optional[Dict[str, Any]] = None,
        tool_name: Optional[str] = None,
        **kwargs: Any
    ) -> Dict[str, Any]:
        """Parses a tool configuration (like config.json) and executes the described function."""
        try:
            config_data = parse_config(config)
            tool_def = extract_tool_def(config_data, tool_name=tool_name)

            identity = tool_def.get("identity", {})
            connection = tool_def.get("connection", {})
            data = tool_def.get("data", {})

            tool_display_name = identity.get("name", "unnamed_tool")
            method = connection.get("method", "GET").upper()
            base_url = connection.get("url", "")
            headers = dict(connection.get("headers", {}))
            api_key_cfg = connection.get("api_key")
            api_secret_cfg = connection.get("api_secret")
            auth_type = connection.get("auth_type")

            # Inspect authentication mechanism: token mechanism vs api secrets mechanism
            auth_info = get_tool_auth_info(tool_def)
            auth_mechanism = auth_info["mechanism"]
            auth_id = auth_info.get("auth_id")

            # Check if token mechanism was explicitly requested or selected
            explicit_token = (
                kwargs.get("token")
                or kwargs.get("auth_token")
                or kwargs.get("bearer_token")
                or (inputs.get("token") if isinstance(inputs, dict) and "token" not in data.get("input", {}) else None)
                or (inputs.get("auth_token") if isinstance(inputs, dict) and "auth_token" not in data.get("input", {}) else None)
            )
            session_state = kwargs.get("session_state")

            if auth_mechanism == "token" or explicit_token:
                # Token mechanism selected
                auth_type = "bearer"
                token = explicit_token

                # If token is not explicitly provided, attempt to resolve from session_state or tool_auth
                if not token and auth_id:
                    if session_state and f"_token_{auth_id}" in session_state:
                        token = session_state[f"_token_{auth_id}"]
                    elif session_state and "_auth_tokens" in session_state and auth_id in session_state["_auth_tokens"]:
                        token = session_state["_auth_tokens"][auth_id].get("token")
                    elif tool_auth:
                        try:
                            token = await tool_auth.get_auth_token(auth_id, session_state=session_state)
                        except Exception as e:
                            logger.warning(f"Could not automatically resolve token for auth_id '{auth_id}': {e}")

                api_key = token
                api_secret = None
                if token:
                    headers["Authorization"] = f"Bearer {token}"
            else:
                # API secrets mechanism selected
                api_key = None
                if api_key_cfg and str(api_key_cfg).strip():
                    api_key = os.getenv(str(api_key_cfg), str(api_key_cfg))

                api_secret = None
                if api_secret_cfg and str(api_secret_cfg).strip():
                    api_secret = os.getenv(str(api_secret_cfg), str(api_secret_cfg))

                # Default to custom auth (X-API-Key/X-API-Secret) if auth_type not specified but api_key provided
                if not auth_type and api_key:
                    auth_type = "custom"

            # Aggregate inputs in strict precedence order across config defaults and call arguments
            resolved_inputs = aggregate_tool_inputs(
                config_data,
                tool_def,
                inputs=inputs,
                kwargs=kwargs,
            )

            mapping: Dict[str, str] = (
                {str(k): str(v) for k, v in data["mapping"].items()}
                if isinstance(data.get("mapping"), dict)
                else {}
            )
            input_schema_keys = (
                set(data["input"].keys()) if isinstance(data.get("input"), dict) else set()
            )
            path_placeholder_set = set(extract_url_placeholders(base_url))
            internal_consumed_keys: Set[str] = {
                ik
                for ik in INTERNAL_CONTEXT_KEYS
                if ik not in input_schema_keys
                and ik not in path_placeholder_set
                and mapping.get(ik) not in input_schema_keys
                and mapping.get(ik) not in path_placeholder_set
            }

            # Enforce input schema control if enabled
            if self.schema_controller is not None:
                user_inputs_for_schema = {
                    k: v
                    for k, v in resolved_inputs.items()
                    if k not in internal_consumed_keys
                }
                sc_res = self.schema_controller.validate_call_from_config(
                    tool_def,
                    user_inputs_for_schema,
                    schema_control=kwargs.get("schema_control"),
                )
                if not sc_res.valid:
                    return sc_res.to_error_response()

            # URL placeholder extraction, mapping resolution, null validation, and RFC 3986 encoding
            url, url_consumed_params, placeholder_values, placeholder_errors = (
                interpolate_url_placeholders(
                    base_url,
                    resolved_inputs,
                    mapping=mapping,
                    encode=True,
                )
            )
            error_context_inputs = {**resolved_inputs, **placeholder_values}

            if placeholder_errors:
                bad_param, reason = placeholder_errors[0]
                if reason == "null":
                    err_code_hint = "null_parameter"
                    err_msg = (
                        f"Path parameter '{bad_param}' cannot be null for tool "
                        f"'{tool_display_name}' (URL: {base_url})"
                    )
                else:
                    err_code_hint = "missing_parameter"
                    err_msg = (
                        f"Missing required path parameter '{bad_param}' for tool "
                        f"'{tool_display_name}' (URL: {base_url})"
                    )
                err_meta = resolve_tool_execution_error(
                    tool_def,
                    status_code=400,
                    response_data={"error_code": err_code_hint, "message": err_msg},
                    inputs=error_context_inputs,
                )
                return {
                    "status_code": 400,
                    "http_code": 400,
                    "error": err_msg,
                    "error_description": err_meta["error_description"],
                    "error_code": err_meta["error_code"],
                    "data": None,
                    "result": None,
                    "headers": {},
                    "success": False,
                }

            consumed_params = internal_consumed_keys | url_consumed_params
            payload: Dict[str, Any] = {}
            for k, v in resolved_inputs.items():
                if k in consumed_params:
                    continue
                target_key = mapping.get(k, k)
                payload[target_key] = v

            if method in ["POST", "PUT", "PATCH"]:
                req_params = None
                req_json = payload if payload else None
            else:
                non_null_params = {k: v for k, v in payload.items() if v is not None}
                req_params = non_null_params if non_null_params else None
                req_json = None

            logger.info(f"Executing tool '{tool_display_name}' via config proxy: {method} {url}")
            resp = await self.execute_request(
                method=method,
                url=url,
                headers=headers,
                params=req_params,
                json_data=req_json,
                auth_type=auth_type,
                api_key=api_key,
                api_secret=api_secret
            )

            status_code = int(resp.get("status_code", 500))
            resp["http_code"] = status_code
            resp["result"] = resp.get("data")
            if not resp.get("success", False):
                err_info = resolve_tool_execution_error(
                    tool_def,
                    status_code=status_code,
                    response_data=resp.get("data"),
                    transport_error=resp.get("error"),
                    inputs=error_context_inputs,
                )
                resp.update(err_info)
            return resp

        except Exception as exc:
            logger.error(f"Failed to execute tool from config: {exc}")
            return {
                "status_code": 400,
                "http_code": 400,
                "error": str(exc),
                "error_description": str(exc),
                "error_code": "invalid_tool_execution",
                "data": None,
                "result": None,
                "headers": {},
                "success": False
            }

    execute = execute_from_config


# Singleton instance of the proxy service
proxy = ProxyService()

@mcp.tool(
    name="call_api",
    description="Scalable tool to call any external API endpoint. Supports various methods, headers, and auth types."
)
async def call_api(
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
    body: Optional[Dict[str, Any]] = None,
    auth_config: Optional[Dict[str, str]] = None,
    schema_control: Optional[Union[bool, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Args:
        method: HTTP method (GET, POST, PUT, DELETE, etc.)
        url: Full destination URL.
        headers: Optional dictionary of HTTP headers.
        params: Optional query parameters.
        body: Optional JSON body for POST/PUT/PATCH.
        auth_config: Dict with 'type' (bearer, basic, custom), 'key', and optionally 'secret'.
        schema_control: Optional bool or schema dict for input validation.
    """
    if proxy.schema_controller is not None:
        sc_res = proxy.schema_controller.validate_call_api(
            method=method,
            url=url,
            params=params,
            body=body,
            schema_control=schema_control,
        )
        if not sc_res.valid:
            return sc_res.to_error_response()

    auth_type = auth_config.get("type") if auth_config else None
    api_key = auth_config.get("key") if auth_config else None
    api_secret = auth_config.get("secret") if auth_config else None
    
    return await proxy.execute_request(
        method=method,
        url=url,
        headers=headers,
        params=params,
        json_data=body,
        auth_type=auth_type,
        api_key=api_key,
        api_secret=api_secret
    )

async def call_from_config(
    config: Union[Dict[str, Any], str, list],
    inputs: Optional[Dict[str, Any]] = None,
    tool_name: Optional[str] = None,
    **kwargs: Any
) -> Dict[str, Any]:
    """
    Executes the API call described in a JSON configuration (like config.json).
    
    Args:
        config: Dict, JSON string, or file path to JSON configuration.
        inputs: Optional dictionary of input parameters for the tool.
        tool_name: Optional tool name if config contains multiple tools.
        **kwargs: Additional input values.
    """
    return await proxy.execute_from_config(config=config, inputs=inputs, tool_name=tool_name, **kwargs)


@mcp.tool(
    name="call_from_config",
    description="Scalable tool to execute an API endpoint described in a JSON config (like config.json) with provided inputs."
)
async def _mcp_call_from_config(
    config: Union[Dict[str, Any], str],
    inputs: Optional[Dict[str, Any]] = None,
    tool_name: Optional[str] = None,
    schema_control: Optional[Union[bool, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """MCP tool wrapper for call_from_config."""
    extra_kwargs: Dict[str, Any] = (
        {"schema_control": schema_control} if schema_control is not None else {}
    )
    return await proxy.execute_from_config(
        config=config,
        inputs=inputs,
        tool_name=tool_name,
        **extra_kwargs,
    )


# Aliases for flexibility
execute = call_from_config
execute_from_config = call_from_config
call_tool_from_config = call_from_config
call_api_from_config = call_from_config


def execute_from_config_sync(
    config: Union[Dict[str, Any], str, list],
    inputs: Optional[Dict[str, Any]] = None,
    tool_name: Optional[str] = None,
    **kwargs: Any
) -> Dict[str, Any]:
    """Synchronous helper for execute_from_config."""
    return asyncio.run(execute_from_config(config=config, inputs=inputs, tool_name=tool_name, **kwargs))


execute_sync = execute_from_config_sync
call_from_config_sync = execute_from_config_sync
call_api_from_config_sync = execute_from_config_sync

@mcp.resource("proxy://health")
def get_health() -> str:
    """Check the health status of the proxy service."""
    return "Service is healthy and pooling connections."

if __name__ == "__main__":
    # In a real scalable environment, you would run this via an ASGI server
    # or as multiple instances behind a load balancer.
    mcp.run()
