# Secure MCP — Universal API Proxy & Tool Registry

A scalable **Model Context Protocol (MCP)** server that enables AI agents to **discover, filter, search, and execute** arbitrary REST API endpoints securely—without exposing OAuth2 client secrets or API keys in the LLM context window.

---

## Features

- **Secret-Safe Tool Discovery (`list_tools`, `filter_tools`, `search_tools`)**: Exposes normalized tool metadata (`name`, `description`, `method`, `url`, `auth_method`, `input`, `output`, and MCP `annotations`) while keeping credentials server-side. Supports configurable field filtering (`tool_display_fields`, `display_fields`, `fields`) so operators can choose exactly what metadata an agent sees, with strict zero clear-text secret redaction.
- **Tri-Modal Tool Execution (`call_api`, `call_from_config`, `call_from_tool_id`)**: Supports executing arbitrary endpoints via proxy (`call_api`), executing registered tools with full or partial configurations (`call_from_config` with automated backend hydration when `--allow-partial-config` is enabled), or executing tools purely by unique ID (`call_from_tool_id`), keeping internal endpoints, URLs, and secrets completely removed from the LLM context window.
- **Multi-Backend Tool Registry (`ToolRegistry`)**: Load tool definitions at startup from a local **JSON** file or **directory of JSON files** (with automatic deduplication), **Redis**, **MongoDB**, **Google Cloud Firestore**, **PostgreSQL** (`jsonb` + optional `pgvector` semantic search), or **in-memory** dictionaries.
- **Automatic MCP Annotations**: Derives `readOnlyHint`, `writeOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`, and `requireHITLHint` (Human-in-the-Loop) automatically from tool definitions.
- **High-Performance Generic Proxy (`ProxyService`)**: Connection-pooled `httpx.AsyncClient` with HTTP/2 support, `{param}` / `{{param}}` path interpolation, parameter key mapping, and flexible authentication (`bearer`, `basic`, `custom` `X-API-Key`/`X-API-Secret`).
- **Managed Backend OAuth2 Token Lifecycle (`backend_auth.py` — `OAuth2TokenManager` / `BackendAuthManager`)**: Server-side task-safe `client_credentials` token acquisition, in-memory caching with expiration buffer, automatic renewal on expiry or HTTP `401 Unauthorized` responses, and an offline `mock_mode` for local testing.
- **Frontend Third-Party Authentication Facade (`frontend_auth.py`, `frontend_auth_config.py`)**: Configurable JSON-driven facade to connect to third-party authentication providers (e.g., a company's own auth server) via OAuth2 (`authorization_code` + PKCE `S256`, `client_credentials`, `refresh_token`, `device_code`), direct `id_password` login (with configurable `validated_id_types` like `email` & `phone` and `password_policy` enforcing length, capital/uppercase, lowercase, numbers, and special characters), and Bearer token introspection / `userinfo` verification when making MCP tool calls.
- **Agent Onboarding & Granular Permissioning (`agent_onboarding.py`, `agent_permissioning.py`)**: Validates agent MCP access via `AgentOnboarding` (`POST /agents/onboard`) from structured `agent_identity` metadata, manages approval/add/remove/add-all/remove-all permissions via `AgentPermissioning`, enforces per-request authorization via `PermissionController`, and features an explicit activation toggle (`agent_registration` / `--agent-registration`) to mandate onboarding before connecting to any upstream endpoints.
- **Declarative Input Schema Controller (`schema_controller.py`)**: Optional, JSON-defined input validation on `call_api`, `call_from_config`, and `call_from_tool_id` enforcing types (`text`, `list`, `object`, `int`, `real`) and value constraints (number ranges/thresholds/exclusions, text length/regex/edit distance/email/ISO-13616 IBAN/phone, list lengths & element types, and object `expected_keys`, `elem_type`, and `behaviour`).
- **Observability Module & Multi-Platform Client (`observability.py`, `observability_client.py`)**: Records secret-redacted tool-call telemetry (`timestamp`, `http_request`, `ip`, `agent_id`, `organization_id`, `user_id`, `session_id`, `message_id`, `unique_tool_call_id`, `input_params`, `output_params`, `error_code`, `error_message`, `api_endpoint_message`, `own_behaviour`) and server health/failure telemetry (`memory`, `cpu`, `lead_time`, `throttling`, `rate_limiting`, `cache`, `database_failure`, `ping_issues`) into a **separate Redis/Valkey or in-memory database** (`ObservabilityDatabase`), with `ObservabilityClient` filtering (`session_id`, `user_id`, `org_id`, `tool_call_id`, `agent_id`, `date`, `query`) and exporters for **Kibana**, **Grafana** (`graphana`), **Elasticsearch** (`elastic_search`), **Splunk**, and **Arize Phoenix**.
- **Multi-Provider Secret Manager (`SecretManager`)**: Unified secret lifecycle management across **Google Cloud Secret Manager** (`gcp`) and **HashiCorp Vault** (`vault` — KV v2 & KV v1 engines, Token / AppRole / Kubernetes auth, namespaces, versioned reads, and metadata labels).
- **Flexible Configuration (`--server-config` / CLI / Env)**: Supply all server, OAuth2, and registry settings via CLI flags, a single `server_config.json` or `server_config.yaml` file, or environment variables—with predictable layered precedence. Every configuration across the server (`server_config`, `tools`, `gateway_config`, `frontend_auth_config`, `agent_onboarding_config`, policy bundles) natively supports both **JSON** and **YAML** (`.yaml`, `.yml`).
- **Python SDK & CLI Client (`SecureMCPClient`)**: Companion client SDK and terminal CLI (`secure-mcp-client`) with unified `secure-mcp` CLI, `PolicyClient`, and `ApprovalClient` to call tools, manage policies, and approve gated actions over `streamable-http`, `sse`, or `stdio`.
- **Policy Engine, Multi-Backend Store & Server-Side HITL (`policy.py`, `policy_store.py`, `hitl.py`, `policy_manager.py`)**: Hierarchical policy framework separated into data structures (`policy.py`), multi-backend persistence (`policy_store.py`), dedicated Human-in-the-Loop execution engine (`hitl.py`), and central coordination (`policy_manager.py`). Evaluated before `call_api` and `call_from_config`, enforcing authentication, registry-only tool calling, global `call_api` disabling, dynamic triggers, precedence rules (`global_locked`, `tool_preferred`, `most_restrictive`), and server-side Human-in-the-Loop (`approval_required` / `/approvals/*`) gating for sensitive operations.
- **Strict SSRF Protection (`generic_proxy.py`)**: Built-in Server-Side Request Forgery prevention blocking private subnets (RFC 1918), loopback (`127.0.0.0/8`, `::1`), link-local / cloud metadata (`169.254.169.254`), 0.0.0.0, reserved IP blocks, and redirect attacks, with opt-in `--allow-internal-ips` and host allowlisting.
- **Traffic Gateway & Config Manager (`GatewayConfigManager`, `MCPGateway`)**: Per-endpoint and per-tool **throttling**, **rate limiting**, and **idempotency** powered by `throttled-py` and an in-memory database (`InMemoryGatewayDatabase`), across 5 scopes (`endpoint`, `endpoint*user_id`, `endpoint*ip`, `endpoint*session_level`, and `endpoint*user_id*input_param` for write/action queries) with configurable `429` rejection or `wait_and_retry` queueing.

---

## Project Structure

```text
secure-mcp-community/
├── src/
│   ├── server.py                  # FastMCP server factory (create_universal_mcp_server), MCP tools & CLI
│   ├── generic_proxy.py           # Async HTTP/2 ProxyService, URL placeholder interpolation, SSRF protection
│   ├── query_param_handler.py     # UrlQueryParameterHandler separating query-string vs JSON body params across all HTTP methods
│   ├── tool_registry.py           # Multi-backend ToolRegistry (JSON file/dir, Redis, MongoDB, Firestore, Postgres/pgvector, memory)
│   ├── tool_registry_client.py    # CLI and client to upload, validate, and inspect tools in any supported backend
│   ├── backend_auth.py            # Task-safe OAuth2TokenManager / BackendAuthManager with caching & 401 auto-renewal
│   ├── frontend_auth.py           # Third-party IdP authentication facade (OAuth2, PKCE, ID+password, MFA, introspection)
│   ├── frontend_auth_config.py    # Config parser, workflow definitions, validated_id_types & password_policy
│   ├── agent_onboarding.py        # AgentIdentity, AgentOnboardingPolicy & POST /agents/onboard validator
│   ├── agent_permissioning.py     # AgentPermissioning, PermissionController & PermissionRequestHandler
│   ├── policy.py                  # Policy structures & models (Policy, GlobalPolicy, ToolPolicy, HITLConfig, PolicyBehavior, PolicyDecision)
│   ├── policy_store.py            # Dedicated PolicyStore multi-backend persistence (memory, Redis/Valkey, Postgres, Mongo, Firestore, JSON/YAML bundles)
│   ├── hitl.py                    # Dedicated Human-in-the-Loop execution engine (ApprovalRecord, ApprovalStatus, HITLManager)
│   ├── policy_manager.py          # Central PolicyManager coordinating store, precedence, HITL gating & evaluation
│   ├── schema_controller.py       # Declarative input validator (types, ranges, regex, IBAN MOD-97, email, phone, edit distance)
│   ├── gateway_config_manager.py  # Throttling, rate-limiting & idempotency policy parser and scope merger
│   ├── gateway.py                 # MCPGateway & InMemoryGatewayDatabase / Redis-Valkey rate-limit execution
│   ├── observability.py           # Isolated ObservabilityDatabase (separate Redis/Valkey or memory) & ObservabilityManager
│   ├── observability_client.py    # ObservabilityClient & exporters (Kibana, Grafana, Elasticsearch, Splunk, Arize Phoenix)
│   ├── search_tools.py            # BM25 & keyword search engine across tools metadata
│   ├── secret_manager.py          # Unified Google Cloud Secret Manager (gcp) & HashiCorp Vault (KV v1/v2) client
│   └── tls_utils.py               # Shared TLS 1.2+, custom CA bundle, mTLS & datastore URL TLS helpers
├── tests/
│   ├── test_agent_onboarding.py   # Unit & MCP integration tests for agent onboarding and permissioning
│   ├── test_auth.py               # Unit & MCP integration tests for backend_auth and frontend_auth
│   ├── test_gateway.py            # Unit & MCP integration tests for GatewayConfigManager and MCPGateway
│   ├── test_observability.py      # Telemetry redaction, isolated DB & observability HTTP endpoint tests
│   ├── test_policy.py             # Policy hierarchy, store, overrides, HITL approvals & registry-only tests
│   ├── test_policy_store_and_client.py # Dedicated PolicyStore multi-backend & PolicyClient HTTP/direct store tests
│   ├── test_schema_controller.py  # Declarative input schema validation tests
│   ├── test_server.py             # End-to-end Streamable HTTP & stdio MCP server test suite
│   ├── test_ssrf_protection.py    # SSRF protection, loopback/private/metadata blocking & redirect guard tests
│   ├── test_tls_and_helm_chart.py # TLS 1.2+, mTLS, CA bundle & zero-cleartext deployment tests
│   ├── test_tool_registry_client.py # ToolRegistry normalization & multi-backend client tests
│   └── test_url_placeholders.py   # URL placeholder mapping, RFC 3986 encoding & null-rejection tests
├── docs/
│   ├── documentation.md           # End-to-end operations, secret setup, deployment & agent lifecycle guide
│   └── format.md                  # Exhaustive syntax & schema reference for all JSON/YAML config files
├── Dockerfile                     # Container build definition (Python 3.13 + uv)
├── pyproject.toml                 # Project metadata & dependencies
├── requirements.txt               # Pinned dependencies
├── AGENTS.md                      # AI Coding Agent Guide for secure-mcp-community
├── CONTRIBUTING.md                # Community contribution guidelines & Contributor Agreement
└── LICENSE                        # GNU Affero General Public License v3.0 (AGPL-3.0)
```

---

## Installation

### Using `uv` (Recommended)

```bash
uv sync
```

### Using `venv` + `pip`

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

---

## Quickstart

### 1. Run the MCP Server (stdio)

```bash
PYTHONPATH=src uv run python src/server.py \
  --tools-path ./tools.json \
  --api-base-url https://api.example.com \
  --token-url https://api.example.com/oauth2/token \
  --client-id "$CLIENT_ID" \
  --client-secret "$CLIENT_SECRET"
```

For local testing without live OAuth2 credentials, enable `--mock-mode` (note that `--tools-path` accepts either a single JSON file or a directory of JSON tool definitions such as `../test_tool_library`):

```bash
PYTHONPATH=src .venv/bin/python src/server.py --tools-path ../test_tool_library --mock-mode
```

### 2. Run over SSE or Streamable HTTP

```bash
PYTHONPATH=src .venv/bin/python src/server.py \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 8000 \
  --tools-path ../test_tool_library \
  --mock-mode
```

- **Streamable HTTP endpoint**: `http://127.0.0.1:8000/mcp`
- **SSE endpoint** (`--transport sse`): `http://127.0.0.1:8000/sse`

### 3. Run Using a Single `server_config.json` or `server_config.yaml` File

Alternatively, pass all server options through a single configuration file via `--server-config` (`-f`) or `SERVER_CONFIG` (any explicit CLI flags override values from the configuration file). Both **JSON** and **YAML** formats are natively supported:

```yaml
# server_config.yaml
client_id: "your-oauth-client-id"
client_secret: "your-oauth-client-secret"
token_url: "https://api.example.com/oauth2/token"
api_base_url: "https://api.example.com"
scope: "read write"
mock_mode: false
registry_source: "json"
tools_path: "../test_tool_library"
transport: "streamable-http"
host: "127.0.0.1"
port: 8000
```

```bash
# Launch with YAML config
PYTHONPATH=src .venv/bin/python src/server.py --server-config ./server_config.yaml

# Or launch with JSON config
PYTHONPATH=src .venv/bin/python src/server.py --server-config ./server_config.json
```

### 4. Connect from an MCP Client

Add to your MCP client configuration (e.g., `mcp_config.json` or `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "secure-api-proxy": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/secure-mcp-community",
        "run",
        "python",
        "src/server.py",
        "--tools-path",
        "/path/to/tools.json"
      ],
      "env": {
        "PYTHONPATH": "src",
        "CLIENT_ID": "your-oauth-client-id",
        "CLIENT_SECRET": "your-oauth-client-secret",
        "TOKEN_URL": "https://api.example.com/oauth2/token",
        "API_BASE_URL": "https://api.example.com",
        "SCOPE": "read write"
      }
    }
  }
}
```

Or simplify your client config using `--server-config`:

```json
{
  "mcpServers": {
    "secure-api-proxy": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/secure-mcp-community",
        "run",
        "python",
        "src/server.py",
        "--server-config",
        "/path/to/server_config.json"
      ],
      "env": {
        "PYTHONPATH": "src"
      }
    }
  }
}
```

---

## Exposed MCP Tools

| Tool | Description | Key Parameters |
| :--- | :--- | :--- |
| `list_tools` | Retrieve paginated tool definitions from the configured registry with configurable field filtering. | `limit` (`int`, optional), `offset` (`int`, default `0`), `fields` / `display_fields` (`list[str]`, optional) |
| `filter_tools` | Filter tools by name, auth presence, required input parameters, or annotations with field masking. | `name`, `auth`, `params` (`list[str]`), `annotations` (`dict`), `fields` (`list[str]`), `limit`, `offset` |
| `search_tools` | Search tools via text matching or `pgvector` semantic similarity with field masking. | `query` (`str`), `fields` (`list[str]`), `limit` (`int`, default `10`) |
| `call_api` | Execute an HTTP request against any full URL or path relative to `api_base_url`. Automatically injects/renews OAuth2 Bearer tokens when configured, or uses explicit `auth_config`. | `method`, `url`, `headers`, `params`, `body`, `auth_config` (`{type, key, secret}`) |
| `call_from_config` | Execute a tool from the loaded `ToolRegistry` or from a configuration object. Supports **partial configs** when `--allow-partial-config` is enabled (hydrating missing URL/method/auth from registry). | `config` (optional), `inputs` (`dict`), `tool_name` (`str`) |
| `call_from_tool_id` | Execute a registered tool **purely by its unique `tool_id`** (or name) without sending any tool configuration over MCP, keeping backend schemas and credentials completely isolated. | `tool_id` (`str`), `input_params` (`dict`), `headers` (`dict`), `agent_id`, `user_id`, `session_id`, `message_id` |

---

## Configuration & Environment Variables

Options are resolved in the following precedence order (highest to lowest):

1. **Explicit CLI flags** (e.g., `--port 9000`, `--no-mock-mode`)
2. **JSON `server_config` file** (`--server-config` / `-f` or `SERVER_CONFIG`)
3. **Environment variables**
4. **Built-in defaults**

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--server-config`, `-f` | `SERVER_CONFIG` | `None` | Path to a JSON file supplying server configuration options |
| `--client-id`, `-c` | `CLIENT_ID` | `""` | OAuth2 Client ID (optional when `--client-id-secret` is used) |
| `--client-secret`, `-s` | `CLIENT_SECRET` | `""` | OAuth2 Client Secret (optional when `--client-secret-secret` is used) |
| `--secret-manager` | `SECRET_MANAGER_PROVIDER` | `None` | Secret manager for OAuth2 credentials (`vault` or `google_secret_manager` / `gcp`) |
| `--secret-manager-key` | `SECRET_MANAGER_KEY` | `None` | Access key reference: for `vault`, **must** be an env var name (e.g. `VAULT_TOKEN`); for `gcp`, env var or SA JSON file path (omit for ADC) |
| `--secret-project-id` | `SECRET_PROJECT_ID` | `None` | GCP project ID (`gcp`) or optional secret path prefix (`vault`) |
| `--client-id-secret` | `CLIENT_ID_SECRET` | `None` | Secret name in the secret manager for OAuth2 `client_id` (supports `secret#key`) |
| `--client-secret-secret` | `CLIENT_SECRET_SECRET` | `None` | Secret name in the secret manager for OAuth2 `client_secret` (supports `secret#key`) |
| `--vault-addr` | `VAULT_ADDR` | `http://127.0.0.1:8200` | HashiCorp Vault server URL |
| `--vault-mount` | `VAULT_MOUNT_POINT` | `secret` | HashiCorp Vault KV secrets engine mount path |
| `--vault-namespace` | `VAULT_NAMESPACE` | `None` | HashiCorp Vault namespace |
| `--token-url` | `TOKEN_URL` | `http://localhost` | OAuth2 token endpoint URL |
| `--api-base-url` | `API_BASE_URL` | `http://localhost` | Base URL for relative paths in `call_api` |
| `--scope` | `SCOPE` | `default` | Space-separated OAuth2 scopes |
| `--mock-mode` / `--no-mock-mode` | `MOCK_MODE` | `false` | Enable or disable simulated OAuth2 tokens for offline testing |
| `--registry-source` | `REGISTRY_SOURCE` | Auto-detected | Backend: `json`, `redis`, `mongodb`, `firestore`, `postgres`, `memory` |
| `--tools-path` | `TOOLS_PATH` | `./tools.json` (if present) | Path to a local JSON file or directory of JSON tool definitions |
| `--gateway-config` | `GATEWAY_CONFIG` | `None` | Path to a separated JSON/YAML gateway config file (`defaults`, `tools`, `endpoints`) |
| `--frontend-auth-config` | `FRONTEND_AUTH_CONFIG` | `None` | Path to a JSON frontend authentication config file (`methods`, `endpoints`, `workflow`, `validated_id_types`, `password_policy`) |
| `--agent-onboarding-config` | `AGENT_ONBOARDING_CONFIG` | `None` | Path to a JSON agent onboarding & permissioning policy file |
| `--agent-registration` / `--no-agent-registration` | `REQUIRE_AGENT_REGISTRATION` | `None` (auto) | Activate or deactivate mandatory agent onboarding registration prior to endpoint connections |
| `--tool-display-fields` | `TOOL_DISPLAY_FIELDS` | `None` (safe defaults) | Comma-separated list or JSON array of tool config fields to expose to agents during discovery (`tool_id,name,description,input`) |
| `--partial-config` / `--allow-partial-config` | `ALLOW_PARTIAL_CONFIG` | `false` | Allow `call_from_config` to execute using partial configs by hydrating missing endpoint details from registry |
| `--schema-control` / `--no-schema-control` | `SCHEMA_CONTROL_ENABLED` | `true` | Enable or disable declarative input schema validation on `call_api` and `call_from_config` |
| `--observability` / `--no-observability` | `OBSERVABILITY_ENABLED` | `true` | Enable or disable tool-call and server failure observability recording |
| `--observability-redis-url` | `OBSERVABILITY_REDIS_URL` | `None` | Dedicated Redis or Valkey URL for the separate observability database (uses isolated in-memory store when unset) |
| `--rate-limit-cache-url` | `RATE_LIMIT_CACHE_URL` | `None` | Redis or Valkey URL (`redis://...` or `valkey://...`) for distributed rate-limiting cache |
| `--transport` | `MCP_TRANSPORT` | `stdio` | MCP transport: `stdio`, `sse`, or `streamable-http` |
| `--host` | `HOST` | `127.0.0.1` | Bind host for HTTP/SSE transports |
| `--port` | `PORT` | `8000` | Bind port for HTTP/SSE transports |
| `--tls-certfile` | `TLS_CERTFILE` | `None` | PEM server certificate path to enable HTTPS (TLS 1.2+) on HTTP/SSE transports |
| `--tls-keyfile` | `TLS_KEYFILE` | `None` | PEM private key path for HTTPS listener |
| `--tls-ca-certs` | `TLS_CA_CERTS` | `None` | PEM CA bundle path for verifying TLS connections across upstream APIs, OAuth2, Vault, Redis/Valkey, PostgreSQL, and MongoDB |
| `--tls-client-auth` / `--no-tls-client-auth` | `TLS_CLIENT_AUTH` | `false` | Require mutual TLS (mTLS) client certificates on the HTTPS listener |

### `server_config.json` Schema

`load_server_config` accepts either flat top-level keys (`snake_case` or `kebab-case`) or grouped `secret_manager`, `oauth` (or `auth`), `registry`, and `server` sections. Relative `tools_path` values are resolved relative to the current working directory first, falling back to the directory containing `server_config.json`, and `scope` may be either a space-delimited string or a JSON array of strings:

```json
{
  "secret_manager": {
    "provider": "vault",
    "vault_addr": "http://127.0.0.1:8200",
    "key": "MY_VAULT_ACCESS_KEY",
    "project_id": "client_id",
    "client_id_secret": "oauth_client_id",
    "client_secret_secret": "oauth_client_secret"
  },
  "oauth": {
    "token_url": "https://api.example.com/oauth2/token",
    "scope": ["identities:read", "identities:write"],
    "mock_mode": false
  },
  "registry": {
    "registry_source": "json",
    "tools_path": "../test_tool_library",
    "registry_options": {
      "deduplicate": true
    }
  },
  "server": {
    "api_base_url": "https://api.example.com",
    "transport": "streamable-http",
    "host": "127.0.0.1",
    "port": 8000
  }
}
```

### Resolving Server `client_id` & `client_secret` via Secret Manager

Instead of passing `client_id` and `client_secret` directly in configuration or CLI arguments, `server.py` can retrieve them at startup from **HashiCorp Vault** or **Google Secret Manager**:

- **Zero Clear-Text Vault Keys**: When `provider` is `"vault"` (`"hashicorp"` / `"hashicorp_vault"`), `key` (or `vault_key` / `vault_key_env` / `--secret-manager-key`) **must** be the name of a set environment variable (e.g., `"MY_VAULT_ACCESS_KEY"` or `"${MY_VAULT_ACCESS_KEY}"`). Passing a raw clear-text token or an unset variable raises a `ValueError`.
- **Flexible Secret Layouts**: Supports two separate plain-string secrets (`"oauth_client_id"` and `"oauth_client_secret"`), a single JSON/KV dictionary secret containing `"client_id"` and `"client_secret"`, or `secret_name#field_key` syntax (e.g., `"oauth_bundle#id"`).
- **Google Secret Manager (`"google secret manager"` / `"gcp"`)**: `key` may reference an environment variable (pointing to a service account JSON file path or inline JSON), a service account file path, or be omitted to use Application Default Credentials (ADC):

```json
{
  "secret_manager": {
    "provider": "google secret manager",
    "project_id": "my-gcp-project",
    "key": "GOOGLE_APPLICATION_CREDENTIALS",
    "client_id_secret": "oauth-client-id",
    "client_secret_secret": "oauth-client-secret"
  },
  "token_url": "https://api.example.com/oauth2/token",
  "api_base_url": "https://api.example.com",
  "tools_path": "../test_tool_library"
}
```

```bash
export MY_VAULT_ACCESS_KEY="hvs.your-runtime-vault-token"
PYTHONPATH=src .venv/bin/python src/server.py --server-config ./server_config.json
```

### Backend-Specific Environment Variables

- **Redis (`--registry-source redis`)**: `REDIS_URL` (default `redis://localhost:6379/0`)
- **MongoDB (`--registry-source mongodb`)**: `MONGO_URI` (default `mongodb://localhost:27017`), `MONGO_DB` (default `mcp`), `MONGO_COLLECTION` (default `tools`)
- **Firestore (`--registry-source firestore`)**: `GOOGLE_CLOUD_PROJECT`, `FIRESTORE_COLLECTION` (default `tools`)
- **PostgreSQL (`--registry-source postgres`)**: `POSTGRES_DSN` or `DATABASE_URL`

---

## Tool Definition Format (`tools.json`) & Registry Upload Client (`tool_registry_client.py`)

Tools are defined declaratively with `identity` (including comma-separated `tags`), `connection`, `data`, and `errors` blocks. When tool execution (`execute` / `execute_from_config` / `call_from_config`) fails, the matching description in `errors` (by upstream business error code, HTTP status code, `4xx`/`5xx` wildcard, or `default`, with `{param}` interpolation) is returned in `error`, `error_description`, and `error_code`:

```json
{
  "tools": [
    {
      "identity": {
        "name": "get_client",
        "group": "client",
        "category": "client",
        "description": "Retrieve a customer by ID",
        "version": "1.0.0",
        "tags": "clients,crm,read"
      },
      "connection": {
        "method": "GET",
        "url": "https://api.example.com/clients/{clientId}",
        "headers": {
          "Accept": "application/json"
        },
        "auth_mechanism": "token",
        "auth_id": "main_oauth"
      },
      "data": {
        "input": {
          "clientId": "string"
        },
        "output": {
          "result": "object"
        }
      },
      "errors": {
        "400": "Invalid clientId format '{clientId}'.",
        "401": "Authentication token is missing or expired.",
        "403": "Insufficient permissions to view customer '{clientId}'.",
        "404": {
          "code": "CLIENT_NOT_FOUND",
          "description": "Customer '{clientId}' was not found.",
          "retryable": false
        },
        "5xx": "Upstream customer service is temporarily unavailable.",
        "default": "Unexpected HTTP {status_code} error retrieving customer."
      }
    }
  ]
}
```

### Uploading Tool Dictionaries to Redis, Firestore, MongoDB, or PostgreSQL

Use `ToolRegistryClient` (or `upload_tools`) in `tool_registry_client.py` to normalize (`identity.tags` + `errors`) and upload tool dictionaries from a dict, list, JSON file, or directory of JSON files to **Redis**, **Google Cloud Firestore**, **MongoDB**, or **PostgreSQL** (`jsonb` + optional `pgvector` embeddings):

```python
from tool_registry_client import ToolRegistryClient, upload_tools

# Programmatic upload to Redis, Firestore, MongoDB, or PostgreSQL
upload_tools("redis", "./tools", redis_url="rediss://cache.internal:6379/0", extra_tags="production")
upload_tools("firestore", "./tools", project_id="my-gcp-project", collection="tools")
upload_tools("mongo", "./tools", mongo_uri="mongodb://mongo.internal:27017", mongo_db="mcp")
upload_tools("postgre", "./tools", postgres_dsn="postgresql://mcp@pg.internal:5432/mcp", replace=True)
```

Or via the CLI:

```bash
PYTHONPATH=src python3 src/tool_registry_client.py --backend postgre upload ./tools --extra-tags "banking,v1" --standard-http-errors
PYTHONPATH=src python3 src/tool_registry_client.py --backend redis list
PYTHONPATH=src python3 src/tool_registry_client.py --backend mongo get get_client
```

---

## Security Architecture & Defense-in-Depth

Secure MCP enforces a comprehensive **Zero-Trust Defense-in-Depth** architecture across the entire tool discovery and execution pipeline:

```text
MCP Client / Autonomous AI Agent
   │  (mTLS, TLS 1.2+, Frontend Auth Bearer Token, X-Agent-Id / X-Agent-Token)
   ▼
[ 1. FrontendAuthFacade ]
   │  Validates user session, OAuth2 PKCE/client_credentials, or password policy
   ▼
[ 2. PermissionController & Agent Registration Gate ]
   │  ⚡ PRE-FLIGHT CHECK: Rejects anonymous/unregistered agents when agent_registration=True
   │  Verifies agent identity, role, IP range, and per-tool permissions prior to endpoint connection
   ▼
[ 3. PolicyManager & Server-Side HITL ]
   │  Evaluates GlobalPolicy & ToolPolicy; triggers Human-in-the-Loop approvals for sensitive ops
   ▼
[ 4. SchemaController ]
   │  Enforces strict types, ranges, regex, IBAN MOD-97, email, phone BEFORE outbound network calls
   ▼
[ 5. MCPGateway ]
   │  Applies throttling, rate-limiting (throttled-py), and idempotency across 5 scopes
   ▼
[ 6. ProxyService & BackendAuthManager ]
   │  • Zero Clear-Text Secret Invariant: Resolves credentials via HashiCorp Vault / Google Secret Manager
   │  • Strict SSRF Protection: Blocks private RFC 1918 subnets, loopback, cloud metadata (169.254.169.254)
   │  • Safe Hydration: Hydrates URL/methods/headers for partial configs or call_from_tool_id
   ▼
[ 7. ObservabilityManager (Isolated Datastore) ]
      Redacts all API keys, Authorization headers, and secrets before logging telemetry
```

### Key Security Invariants & Guarantees

1. **Pre-Flight Agent Registration Enforcement (`agent_registration`)**:
   - When enabled (`agent_registration=True`), any anonymous caller or unverified agent is blocked pre-flight (HTTP 403 `agent_not_onboarded`) before any network dispatch can occur on `call_api`, `call_from_config`, or `call_from_tool_id`.
   - Discovery tools remain safely accessible for inspection (unless `protect_discovery_tools=True` is set), while all operational connections to backend systems require explicit onboarding and granted permissions.

2. **Configurable Visibility & Guaranteed Zero Secret Leakage**:
   - Operators can define exactly which fields of a tool schema are visible to the LLM agent via `tool_display_fields` (`--tool-display-fields`), per-tool `display_fields`, or request-level `fields`.
   - Even if requested, internal credentials (`connection.api_key`, `connection.api_secret`, bearer tokens, passwords, authorization headers) are permanently scrubbed by `_format_tool_entry`, preventing prompt leakage or context poisoning.

3. **Context Isolation via Partial Config Hydration & `call_from_tool_id`**:
   - Autonomous agents no longer need to hold or transmit internal REST endpoint URLs, HTTP methods, or connection configurations in their context window.
   - Using either `call_from_config` (with `allow_partial_config: true`) or the dedicated `call_from_tool_id` MCP tool, the server safely hydrates backend URLs and credentials from the trusted server-side `ToolRegistry`. This mitigates prompt injection attacks where a compromised model might attempt to manipulate upstream URLs or headers.

4. **Multi-Layer Defense Posture**:
   - **SSRF Prevention**: `ProxyService` blocks loopback, RFC 1918 private subnets, cloud metadata endpoints (`169.254.169.254`), and validates redirect targets.
   - **Pre-Flight Input Schema Validation**: `SchemaController` validates types and constraint rules before any outbound request.
   - **Gateway Throttling & Idempotency**: Rate limiting and write-action idempotency protect upstream services against denial-of-service or duplicate executions.
   - **Isolated Observability**: Telemetry is recorded in a separate datastore with automatic secret redaction.

### Policy Framework, Server-Side HITL & SSRF Protection (`policy.py`, `generic_proxy.py`)

Secure MCP implements a robust policy layer (`src/policy.py`) evaluated before any tool execution:

- **Policy Hierarchy (`GlobalPolicy` & `ToolPolicy`)**:
  - `GlobalPolicy`: Organization-wide defaults (enforcing authentication, disabling unregistered tool calls, restricting `call_api`, setting baseline rate limits).
  - `ToolPolicy`: Granular per-tool overrides automatically populated in the datastore (`tool_policy` table/collection) when a tool is registered.
  - `PolicyBehavior`: Defines merge rules and locks non-overridable security invariants (e.g., if `GlobalPolicy` forbids unauthenticated calls, a `ToolPolicy` cannot bypass authentication).
- **Server-Side Human-in-the-Loop (HITL)**:
  - Tools carrying `requireHITLHint: true` or write/destructive operations pause execution and return an approval request payload (`{"status": "approval_required", "approval_id": "appr_...", "message": "..."}`).
  - Execution resumes only after an authorized human reviews and approves the request via `POST /approvals/approve` or the `approve_tool_call` endpoint.
- **Agent Registration Pre-Flight Enforcement (`agent_registration`)**:
  - Validates that an agent has registered and onboarded with valid credentials before connecting to upstream endpoints (`call_api`, `call_from_config`, `call_from_tool_id`). Can be enabled/disabled via `--agent-registration` / `--no-agent-registration` or `agent_registration: true/false`.
- **Granular Tool Display Filtering & Zero Secret Leakage**:
  - Administrators can configure exactly which fields of a tool configuration are visible to LLM agents using `tool_display_fields` (`--tool-display-fields`), per-tool `display_fields`, or request-level `fields`.
  - Sensitive connection credentials (`api_key`, `api_secret`, bearer tokens, passwords, authorization headers) are permanently redacted and blocked on all discovery tools (`list_tools`, `filter_tools`, `search_tools`).
- **Partial Configuration Hydration & `call_from_tool_id`**:
  - When `--allow-partial-config` is enabled, agents can invoke `call_from_config` using truncated schemas; the server safely hydrates URL, method, and credentials from the registry.
  - Alternatively, `call_from_tool_id` lets agents execute endpoints using only their registered ID and inputs—completely eliminating internal backend URLs and configuration schemas from the agent prompt.
- **Registry-Only Enforcement**:
  - Disallows arbitrary, untracked HTTP requests. When enabled (`registry_only: true`), `call_api` is disabled or restricted exclusively to tools registered in the database, and `call_from_config` rejects inline ad-hoc configurations or local file references.
- **Strict SSRF Protection**:
  - `ProxyService` (`src/generic_proxy.py`) blocks attempts to reach private networks (RFC 1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local / cloud metadata (`169.254.169.254`), and verifies target addresses on HTTP redirects.
  - Internal networks can be explicitly allowed when required via `--allow-internal-ips` (or `ALLOW_INTERNAL_IPS=true`).
- **Authenticated Observability**:
  - Protects telemetry endpoints (`/observability/*`) with mandatory authentication (`--observability-auth`), requiring valid agent or admin bearer credentials.

---

## Traffic Gateway & Config Manager (`gateway_config_manager.py`, `gateway.py`)

Every outbound call invoked via `call_api` or `call_from_config` is intercepted by `MCPGateway`, which evaluates `throttling`, `rate_limiting` (via `throttled-py`: `token_bucket`, `leaking_bucket`, `sliding_window`, `fixed_window`, `gcra`), and `idempotency` policies against `InMemoryGatewayDatabase` (`throttled.asyncio.MemoryStore` + live queue & TTL idempotency tables) to **execute**, **queue** (`wait_and_retry`), or **deny** (`429 Too Many Requests`) the request.

### Supported Granularity Scopes

1. `endpoint` — Global per endpoint / tool.
2. `endpoint*user_id` — Per endpoint × `user_id` (`X-User-Id` header or `gateway_context.user_id`).
3. `endpoint*ip` — Per endpoint × client IP (`X-Forwarded-For` / `X-Real-IP` / socket peer or `gateway_context.ip`).
4. `endpoint*session_level` — Per endpoint × MCP/HTTP session (`Mcp-Session-Id` / `X-Session-Id` / MCP session or `gateway_context.session_id`).
5. `endpoint*user_id*input_param` — Per endpoint × `user_id` × canonical input parameter digest (**enforced on write/action queries** by default; optionally restricted to specific `param_names`).

### 1. Tool-Level Strategy Annotations (Inline on Tool JSON)

Each tool can declare `throttling`, `rate_limiting`, and `idempotency` blocks alongside `identity`, `connection`, `data`, and `annotations`:

```json
{
  "tools": [
    {
      "identity": {
        "name": "get_exchange_rate",
        "group": "Market Data",
        "category": "Market Data",
        "description": "Provide the amount in a given currency from a different currency",
        "version": "1.0.0"
      },
      "connection": {
        "method": "GET",
        "url": "https://api.frankfurter.app/{{currency_date}}",
        "headers": { "Content-Type": "application/json" }
      },
      "data": {
        "input": { "currency_date": "string", "from": "string", "to": "string" },
        "output": { "result": "object" }
      },
      "throttling": {
        "algorithm": "gcra",
        "behavior": "wait_and_retry",
        "max_wait_seconds": 3.0,
        "scopes": {
          "endpoint": { "quota": "20/s", "burst": 30 },
          "endpoint*session_level": { "quota": "5/s" }
        }
      },
      "rate_limiting": {
        "algorithm": "sliding_window",
        "behavior": "429",
        "scopes": {
          "endpoint*user_id": { "limit": 60, "window": "1m" },
          "endpoint*ip": { "quota": "120/m" }
        }
      },
      "idempotency": {
        "enabled": false
      }
    }
  ]
}
```

### 2. Separated Gateway Configuration (`--gateway-config` or `server_config.json`)

Policies can also be managed separately in a `gateway_config.json` file (passed via `--gateway-config`, `GATEWAY_CONFIG`, or `"gateway"` inside `server_config.json`), layering cleanly over tool-level definitions:

```json
{
  "defaults": {
    "throttling": {
      "algorithm": "token_bucket",
      "behavior": "wait_and_retry",
      "max_wait_seconds": 5.0,
      "scopes": {
        "endpoint": { "quota": "100/s", "burst": 100 }
      }
    }
  },
  "tools": {
    "create_identity": {
      "rate_limiting": {
        "behavior": "429",
        "scopes": {
          "endpoint*user_id": { "limit": 10, "window": "1m" },
          "endpoint*user_id*input_param": {
            "limit": 1,
            "window": "30s",
            "param_names": ["externalId"]
          }
        }
      },
      "idempotency": {
        "enabled": true,
        "ttl_seconds": 300,
        "scopes": ["endpoint*user_id*input_param"],
        "duplicate_behavior": "return_cached",
        "in_flight_behavior": "wait_and_retry"
      }
    }
  },
  "endpoints": {
    "POST /v1/events": {
      "rate_limiting": {
        "behavior": "429",
        "scopes": {
          "endpoint*ip": { "quota": "30/m" }
        }
      }
    }
  }
}
```

Live gateway telemetry and active configuration are also exposed as MCP resources at `gateway://status` and `gateway://config` (and programmatically on `server.gateway`, `server.gateway_db`, and `server.gateway_config_manager`).

---

## Programmatic Usage

You can instantiate and customize the server directly in Python (for example, injecting a custom `pgvector` embedding function into `ToolRegistry`):

```python
import psycopg2
from tool_registry import ToolRegistry
from server import create_universal_mcp_server

conn = psycopg2.connect("postgresql://user:pass@localhost:5432/mcp")
registry = ToolRegistry(
    "postgres",
    conn=conn,
    table="tools",
    embed_fn=my_embedding_function,
    vector_column="embedding",
)

mcp_server = create_universal_mcp_server(
    client_id="my_client_id",
    client_secret="my_client_secret",
    token_url="https://api.example.com/oauth2/token",
    api_base_url="https://api.example.com",
    registry=registry,
)

mcp_server.run(transport="stdio")
```

You can also initialize `create_universal_mcp_server` directly from a `server_config` file path or dictionary (explicit keyword arguments override values in `server_config`):

```python
from server import create_universal_mcp_server

mcp_server = create_universal_mcp_server(
    server_config="./server_config.json",
    port=8080,  # optional override
)
mcp_server.run(transport="streamable-http")
```

---

## MCP Client SDK & CLI (Companion Package: `secure-mcp-client`)

To connect to and interact with Secure MCP from application code or terminal sessions, use the companion SDK and CLI (`secure-mcp-client`, or standard MCP clients such as `fastmcp.Client`).

`mcp_client.py` (in `secure-mcp-client`) provides both a Python client library (`SecureMCPClient`) and a command-line interface to invoke every function exposed on `src/server.py` (`ping`, `list_mcp_tools`, `list_tools`, `filter_tools`, `search_tools`, `call_api`, `call_from_config`, and generic `call_tool`) over **Streamable HTTP**, **SSE**, or **stdio**.

### Python SDK (Async & Sync)

```python
# From secure-mcp-client package (or ../secure-mcp-client)
from mcp_client import SecureMCPClient

# 1. Persistent async session over Streamable HTTP (or SSE if URL ends with /sse)
async with SecureMCPClient("http://127.0.0.1:8000/mcp") as client:
    await client.ping()
    mcp_tools = await client.list_mcp_tools()
    all_tools = await client.list_tools(limit=10, offset=0)
    readonly_tools = await client.filter_tools(annotations={"readOnlyHint": True}, params=["identityId"])
    fx_tools = await client.search_tools("currency")

    # Execute a registered tool by name via server-side config
    fx_res = await client.call_from_config(
        tool_name="get_exchange_rate",
        inputs={"currency_date": "2026-11-24", "from": "EUR", "to": "USD"},
    )

    # Execute a registered tool purely by its tool_id (no config payload needed in prompt)
    id_res = await client.call_from_tool_id(
        tool_id="get_exchange_rate",
        input_params={"currency_date": "2026-11-24", "from": "EUR", "to": "USD"},
    )

    # Execute an arbitrary API call through the proxy
    api_res = await client.call_api("GET", "/v1/identities", params={"limit": 5})

# 2. Synchronous one-shot calls (e.g., spawning server.py over stdio)
stdio_client = SecureMCPClient(server_config="./server_config.json")
print(stdio_client.list_tools_sync(limit=5))
```

### CLI Usage

JSON arguments (`--headers`, `--params`, `--body`, `--inputs`, `--auth-config`, `--args`) accept either inline JSON strings or `@path/to/file.json`:

```bash
# Connect to a running Streamable HTTP MCP server using the companion CLI
python3 ../secure-mcp-client/mcp_client.py --url http://127.0.0.1:8000/mcp ping
python3 ../secure-mcp-client/mcp_client.py --url http://127.0.0.1:8000/mcp mcp-tools
python3 ../secure-mcp-client/mcp_client.py --url http://127.0.0.1:8000/mcp list-tools --limit 5
python3 ../secure-mcp-client/mcp_client.py --url http://127.0.0.1:8000/mcp filter-tools --annotations '{"readOnlyHint": true}' --params identityId
python3 ../secure-mcp-client/mcp_client.py --url http://127.0.0.1:8000/mcp search-tools "accounting"
python3 ../secure-mcp-client/mcp_client.py --url http://127.0.0.1:8000/mcp call-api GET /v1/identities --params '{"limit": 5}'
python3 ../secure-mcp-client/mcp_client.py --url http://127.0.0.1:8000/mcp call-from-config -t get_identity -i '{"identityId": "123"}'
python3 ../secure-mcp-client/mcp_client.py --url http://127.0.0.1:8000/mcp call search_tools --args '{"query": "onboarding"}'

# Or spawn server.py automatically over stdio using --server-config or --tools-path
python3 ../secure-mcp-client/mcp_client.py --server-config ./server_config.json list-tools
python3 ../secure-mcp-client/mcp_client.py --tools-path ../test_tool_library --mock-mode filter-tools --annotations '{"readOnlyHint": false}'
```

---

## Secret Management (`secret_manager.py`)

`secret_manager.py` provides a unified interface (`SecretManager` class and top-level helpers `get_secret`, `access_secret`, `create_secret`, `list_secrets`, `update_secret_labels`, `delete_secret_version`, `delete_secret`) supporting both **Google Cloud Secret Manager** (`gcp`, default) and **HashiCorp Vault** (`vault`).

### Provider Selection & Vault Environment Variables

Select the backend via `provider="gcp" | "vault"` or `SECRET_MANAGER_PROVIDER=vault`:

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `SECRET_MANAGER_PROVIDER` | `gcp` | Secret backend: `gcp` (`google`) or `vault` (`hashicorp`, `hashicorp_vault`) |
| `GOOGLE_CLOUD_PROJECT` | `None` | Default GCP project ID when `provider="gcp"` |
| `VAULT_ADDR` | `http://127.0.0.1:8200` | HashiCorp Vault server URL |
| `VAULT_TOKEN` | `~/.vault-token` | Vault authentication token |
| `VAULT_ROLE_ID` / `VAULT_SECRET_ID` | `None` | AppRole credentials (auto-authenticates via `/v1/auth/{VAULT_APPROLE_MOUNT}/login`) |
| `VAULT_K8S_ROLE` / `VAULT_K8S_JWT` | `None` | Kubernetes auth role & service account JWT |
| `VAULT_MOUNT_POINT` | `secret` | Vault KV secrets engine mount path |
| `VAULT_KV_VERSION` | `2` | Vault KV engine version (`2` or `1`) |
| `VAULT_NAMESPACE` | `None` | Vault Enterprise / HCP namespace (`X-Vault-Namespace` header) |
| `VAULT_SECRET_PREFIX` | `""` | Optional path prefix prepended to secret names |
| `VAULT_CACERT` / `VAULT_SKIP_VERIFY` | `None` / `false` | Custom TLS CA bundle path or TLS verification toggle |

### Usage Examples

```python
from secret_manager import SecretManager, create_secret, get_secret

# 1. HashiCorp Vault (KV v2) via SecretManager class
vault = SecretManager(
    provider="vault",
    vault_addr="https://vault.example.com:8200",
    role_id="my-approle-id",
    secret_id="my-approle-secret",
    namespace="banking/prod",
)

vault.create_secret(
    secret_id="oauth_credentials",
    project_id="skaleet",  # optional prefix -> secret/data/skaleet/oauth_credentials
    payload={"client_id": "cid_123", "client_secret": "csec_456"},
    labels={"env": "prod"},
)

client_secret = vault.get_secret(
    "oauth_credentials",
    project_id="skaleet",
    secret_key="client_secret",
)

# 2. Module-level functions (respects SECRET_MANAGER_PROVIDER or explicit `provider=`)
create_secret("api_token", payload="tok_v1", provider="vault")
token = get_secret("api_token", version_id="1", provider="vault")
```

---

## Policy Engine & Human-in-the-Loop (HITL) Execution

Secure MCP implements a modular, enterprise-grade policy framework designed to prevent untrusted agent actions, enforce authentication boundaries, and require Human-in-the-Loop approvals for sensitive actions.

### 1. Modular Subsystem Architecture

The policy architecture is divided into four cleanly separated modules:

```text
┌────────────────────────────────────────────────────────────────────────┐
│                          PolicyManager (src/policy_manager.py)         │
│  Coordinates store persistence, precedence resolution & HITL gating     │
└──────────────┬──────────────────────────────────────────┬──────────────┘
               │                                          │
               ▼                                          ▼
┌───────────────────────────────┐          ┌─────────────────────────────┐
│   PolicyStore Multi-Backend   │          │         HITLManager         │
│     (src/policy_store.py)     │          │        (src/hitl.py)        │
│                               │          │                             │
│ • Memory (InMemoryPolicyStore)│          │ • Pending Approvals Queue   │
│ • Redis / Valkey              │          │ • Approval / Rejection Log  │
│ • PostgreSQL                  │          │ • Timeout Auto-Rejection    │
│ • MongoDB                     │          │ • Batch Decision Processing │
│ • Firestore                   │          │                             │
│ • YAML / JSON Bundles         │          │                             │
└───────────────────────────────┘          └─────────────────────────────┘
               ▲
               │ Structured Models
┌──────────────┴────────────────┐
│      Policy Definitions       │
│        (src/policy.py)        │
│ • Policy, GlobalPolicy        │
│ • ToolPolicy, HITLConfig      │
│ • Precedence / Behaviors      │
└───────────────────────────────┘
```

1. **`src/policy.py`**: Declares immutable policy data models (`Policy`, `GlobalPolicy`, `ToolPolicy`, `HITLConfig`, `PolicyBehavior`, `PolicyDecision`).
2. **`src/policy_store.py`**: Dedicated storage abstraction supporting in-memory, Redis/Valkey, PostgreSQL, MongoDB, and Firestore backends, plus import/export of policy bundles in YAML or JSON.
3. **`src/hitl.py`**: Dedicated Human-in-the-Loop engine (`ApprovalRecord`, `ApprovalStatus`, `HITLManager`) managing approval lifecycles, context capture, and reviewer decisions.
4. **`src/policy_manager.py`**: Central coordinator managing policy evaluation, supersede rules (`global_locked`, `tool_preferred`, `most_restrictive`), and intercepting tool executions with approval requirements.

### 2. Policy Precedence & Superseding Strategies

When both a `GlobalPolicy` and a tool-specific `ToolPolicy` apply to a request, `PolicyManager` evaluates them according to the configured precedence mode:
- **`global_locked`**: Global security policies always override and take precedence over individual tool settings.
- **`tool_preferred`**: Explicit tool policies override corresponding global policy defaults.
- **`most_restrictive`**: Strict union—if either global policy or tool policy requires auth or HITL approval, the gate is enforced.

### 3. Policy & Approval HTTP REST Endpoints

The server exposes dedicated management endpoints:

| Endpoint | Method | Description |
|---|---|---|
| `/policies` | `GET` | Retrieve the active policy state and current precedence strategy. |
| `/policies/global` | `GET`, `POST` | Inspect or update the server-wide `GlobalPolicy`. |
| `/policies/tools` | `GET` | Retrieve all registered tool-specific policies. |
| `/policies/tools/{tool_name}` | `GET`, `POST`, `DELETE` | Inspect, set, or remove a policy for a specific tool. |
| `/policies/precedence` | `GET`, `POST` | Inspect or update the precedence mode (`global_locked`, `tool_preferred`, `most_restrictive`). |
| `/policies/bundle` | `GET` | Export the complete policy bundle. |
| `/policies/apply` | `POST` | Apply a multi-policy bundle (accepts JSON or YAML). |
| `/approvals` | `GET` | List approval requests (optional query param `?status=pending`). |
| `/approvals/{approval_id}` | `GET` | Inspect approval request details, inputs, and context. |
| `/approvals/{approval_id}/approve` | `POST` | Approve a gated tool execution (`{"comment": "...", "reviewer": "..."}`). |
| `/approvals/{approval_id}/reject` | `POST` | Reject a gated tool execution (`{"reason": "...", "reviewer": "..."}`). |
| `/approvals/batch` | `POST` | Process batch decisions from a YAML or JSON payload. |

### 4. Policy Bundle Syntax (YAML / JSON)

Policies can be declared in YAML or JSON and applied via the REST API or `secure-mcp-policies`:

```yaml
# policies.yaml
version: "1.0"
precedence: "tool_preferred"

global_policy:
  require_auth: true
  registry_only: true
  disable_call_api: false

tool_policies:
  execute_wire_transfer:
    require_auth: true
    approval_required: true
    hitl:
      approvers:
        - "security_lead@corp"
        - "compliance_officer"
      timeout_seconds: 600
      auto_reject_on_timeout: true
```

---

## Testing

The test suite in `tests/` provides exhaustive unit, integration, and end-to-end tests across all subsystems:

- `test_server.py`: End-to-end Streamable HTTP & stdio MCP server tests, tool discovery, secret redaction, annotations, and proxy execution.
- `test_policy.py`: Policy framework, `GlobalPolicy` & `ToolPolicy` hierarchy, overrides, registry-only enforcement, and server-side HITL approval gating.
- `test_ssrf_protection.py`: Strict SSRF protection, RFC 1918 private IP blocking, loopback, cloud metadata (`169.254.169.254`), and redirect guards.
- `test_agent_onboarding.py`: Agent identity onboarding, token validation, and permission controller enforcement.
- `test_auth.py`: Backend OAuth2 token lifecycle, 401 renewal, and frontend third-party authentication facade.
- `test_gateway.py`: Gateway scopes, rate limiting, token buckets, and idempotency cache.
- `test_schema_controller.py`: Declarative input validation (types, ranges, regex, email, IBAN, phone).
- `test_observability.py`: Secret-redacted telemetry, isolated datastore, and multi-platform exporters.
- `test_tls_and_helm_chart.py`: TLS 1.2+, mTLS, CA bundles, and deployment validation.
- `test_tool_registry_client.py`: Multi-backend tool normalization and uploads.
- `test_url_placeholders.py`: URL path parameter extraction and RFC 3986 encoding.

### Running Tests

Execute tests from the repository root (always setting `PYTHONPATH=src`):

```bash
# Run the complete test suite
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v

# Run targeted test suites
PYTHONPATH=src .venv/bin/python -m unittest tests/test_server.py -v
PYTHONPATH=src .venv/bin/python -m unittest tests/test_policy.py -v
PYTHONPATH=src .venv/bin/python -m unittest tests/test_ssrf_protection.py -v
```

### Run Tests Against a Live Server

Launch the server first, then run the test suite against it:

```bash
# Terminal 1: start the MCP server
PYTHONPATH=src .venv/bin/python src/server.py \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 8000 \
  --tools-path ../test_tool_library \
  --mock-mode

# Terminal 2: run tests against the live server
MCP_SERVER_URL="http://127.0.0.1:8000/mcp" TOOLS_PATH="../test_tool_library" PYTHONPATH=src .venv/bin/python -m unittest tests/test_server.py -v
```

---

## Observability & Multi-Platform Client

`observability.py` and `observability_client.py` record tool-call executions and server health into a **separate** Redis/Valkey (`--observability-redis-url`) or in-memory datastore (`ObservabilityDatabase`), isolated from the rate-limiting cache and tools registry.

### HTTP Endpoints & MCP Resources

- `GET /observability/tool-calls` — Filter recorded tool calls (`session_id`, `user_id`, `org_id`, `tool_call_id`, `agent_id`, `date`, `query`, `format`).
- `GET /observability/system` — Live `memory`, `cpu`, `lead_time`, `throttling`, `rate_limiting`, `cache`, and `database` status plus filtered system failure events.
- `GET /observability/export?format=<kibana|graphana|elastic_search|splunk|phoenix|prometheus>` — Multi-platform formatted export.
- `GET /observability/metrics` — Prometheus / Grafana OpenMetrics exposition endpoint.
- `POST /observability/ping` — Subsystem health check and active upstream ping probe (`{"url": "https://..."}`).
- MCP Resources: `observability://tool-calls` and `observability://system`.

### Querying & Pushing with `ObservabilityClient`

```python
from observability_client import ObservabilityClient

obs = ObservabilityClient(server_url="http://127.0.0.1:8000")

# Filter by session_id, user_id, org_id, tool_call_id, an_agent_id, date, or free-text/field:value query
calls = obs.get_tool_calls_sync(
    org_id="org_fintech_eu",
    an_agent_id="agent_01",
    date="2026-11-26",
    query="status_code:429",
)

# Format or push to Kibana, Grafana (Graphana), Elasticsearch, Splunk HEC, or Arize Phoenix
phoenix_spans = obs.get_observability_sync(platform="phoenix", session_id="sess_123")
obs.push_to_sync("splunk", "https://splunk.internal:8088/services/collector", api_key="$HEC_TOKEN")
```

---

## Docker & Cloud Run Deployment

### 1. Build with `--build-arg` Flags & Inject Secrets at Runtime

Pass non-sensitive server settings and secret manager references via `--build-arg`, and supply actual secret values at runtime (`docker run -e` / `--env-file` or mounted secret files) so clear-text secrets are never baked into image layers:

```bash
docker build \
  --build-arg SECRET_MANAGER_PROVIDER=vault \
  --build-arg SECRET_MANAGER_KEY=VAULT_TOKEN \
  --build-arg SECRET_PROJECT_ID=secure-mcp \
  --build-arg CLIENT_ID_SECRET="oauth#client_id" \
  --build-arg CLIENT_SECRET_SECRET="oauth#client_secret" \
  --build-arg VAULT_ADDR="https://vault.corp.internal:8200" \
  --build-arg TOKEN_URL="https://api.example.com/oauth2/token" \
  --build-arg API_BASE_URL="https://api.example.com" \
  --build-arg PORT=8080 \
  -t secure-mcp .

# Inject actual secret values at runtime (never via --build-arg)
docker run --rm -p 8080:8080 \
  -e VAULT_TOKEN="$VAULT_TOKEN" \
  secure-mcp
```

### 2. Pass or Override `CLIENT_ID_SECRET`, `CLIENT_SECRET_SECRET` & CLI Flags at Runtime

All build-time settings can also be supplied or overridden at `docker run` time via `-e` / `--env-file` or by appending `src/server.py` CLI flags directly:

```bash
# Override via runtime environment variables
docker run --rm -p 8080:8080 \
  -e SECRET_MANAGER_PROVIDER=vault \
  -e SECRET_MANAGER_KEY=VAULT_TOKEN \
  -e CLIENT_ID_SECRET="oauth#client_id" \
  -e CLIENT_SECRET_SECRET="oauth#client_secret" \
  -e VAULT_ADDR="https://vault.corp.internal:8200" \
  -e VAULT_TOKEN="$VAULT_TOKEN" \
  secure-mcp

# Or override via CLI flags (highest precedence)
docker run --rm -p 8080:8080 \
  -e VAULT_TOKEN="$VAULT_TOKEN" \
  secure-mcp \
  --client-id-secret "oauth#client_id" \
  --client-secret-secret "oauth#client_secret"
```

### 3. Pass `server_config.json` at Runtime

Mount `server_config.json` (or a configuration directory) read-only into the container and reference it with `--server-config` (`-f`) or `SERVER_CONFIG`:

```bash
# Option A: pass via --server-config (-f) CLI flag
docker run --rm -p 8000:8000 \
  -v "$(pwd)/server_config.json:/config/server_config.json:ro" \
  -e VAULT_TOKEN="$VAULT_TOKEN" \
  secure-mcp \
  --server-config /config/server_config.json

# Option B: pass via SERVER_CONFIG environment variable
docker run --rm -p 8000:8000 \
  -v "$(pwd)/server_config.json:/config/server_config.json:ro" \
  -e SERVER_CONFIG=/config/server_config.json \
  -e VAULT_TOKEN="$VAULT_TOKEN" \
  secure-mcp
```

- **Configuration precedence**: `CLI flags` > `server_config.json` > `ENV` (including `Dockerfile` defaults) > `built-in defaults`. When setting `"host"` inside `server_config.json`, use `"0.0.0.0"` (or pass `--host 0.0.0.0`) so Docker port publishing (`-p`) can reach the listener.
- **Referenced files**: If `server_config.json` references local paths (`tools_path`, `gateway_config`, `frontend_auth_config`, `agent_onboarding_config`), mount their directory into the container as well (e.g., `-v "$(pwd)/config:/config:ro"`).
- **File permissions**: The container runs as non-root user `mcp` (`uid=10001`). Ensure mounted files are readable by UID `10001` (e.g., `chmod 0644`), or run with `--user "$(id -u):$(id -g)"` when keeping `0600` permissions on the host.

---

## Kubernetes Deployment (Helm)

A production-ready Helm chart is maintained in the dedicated companion repository [**`secure-mcp-helm-charts`**](https://github.com/secure-mcp/secure-mcp-helm-charts) (under `charts/secure-mcp`), featuring **zero clear-text passwords** (all credentials must be supplied via secure files, environment variables, pre-existing Kubernetes Secrets, or HashiCorp Vault) and **end-to-end TLS 1.2+ / HTTPS encryption enabled by default** (`tls.enabled=true`) across all components:
- **Zero-cleartext credentials (`credentials.*`)**: Pass passwords via `--set-file` / `-f /secure/secrets.yaml` / mounted secret files (`credentials.filePaths.*`), pod environment variable names (`credentials.env.*` / `scripts/helm-install.sh --from-env`), or HashiCorp Vault (`credentials.vault.enabled=true`). Clear-text password fields and clear-text URL passwords are rejected at render time.
- **Separate observability cache**: Automatically deploys a dedicated **Redis** or **Valkey** pod (`observabilityCache.enabled=true`) when no external observability Redis URL (`observabilityCache.externalUrl`) is provided (`rediss://` / `valkeys://`).
- **Rate-limiting cache**: **Valkey** (`rateLimitCache.provider=valkey`) or **Redis** (`rateLimitCache.provider=redis`) over TLS (`rediss://` / `valkeys://`).
- **Tools database**: **PostgreSQL** with **`pgvector` enabled** (`toolsDatabase.type=postgres`, `sslmode=verify-full`), **MongoDB** (`toolsDatabase.type=mongodb`, `requireTLS`), or **Redis** (`toolsDatabase.type=redis`, `--tls-port`).
- **Secret manager**: **HashiCorp Vault** (`vault.enabled=true`, `dev` or `standalone` mode over HTTPS + `VAULT_CACERT`).

```bash
# Clone the helm chart repository
git clone https://github.com/secure-mcp/secure-mcp-helm-charts.git
cd secure-mcp-helm-charts/charts/secure-mcp

# 1. Install using secure files (--set-file)
helm install secure-mcp . \
  --set-file credentials.files.observabilityCachePassword=/etc/mcp-secrets/obs-cache.pwd \
  --set-file credentials.files.rateLimitCachePassword=/etc/mcp-secrets/ratelimit-cache.pwd \
  --set-file credentials.files.postgresPassword=/etc/mcp-secrets/postgres.pwd \
  --set-file credentials.files.vaultRootToken=/etc/mcp-secrets/vault.token

# 2. Install from host environment variables (streamed over stdin, never in CLI args or disk)
./scripts/helm-install.sh --from-env --release secure-mcp

# 3. Install resolving all passwords from HashiCorp Vault (zero Kubernetes password Secrets)
./scripts/helm-install.sh --from-vault https://vault.corp.internal:8200 --release secure-mcp
```

See the [`secure-mcp-helm-charts`](https://github.com/secure-mcp/secure-mcp-helm-charts) repository for full values and configuration documentation (`charts/secure-mcp/README.md` and `charts/secure-mcp/values.yaml`).
