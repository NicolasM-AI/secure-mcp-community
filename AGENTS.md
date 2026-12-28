# AGENTS.md — AI Coding Agent Guide for `secure-mcp-community`

This file provides essential architectural context, commands, and non-negotiable security invariants for autonomous and pair-programming AI agents working in **`secure-mcp-community`** (**Secure MCP — Universal API Proxy & Tool Registry**).

---

## 1. Project Summary & Request Pipeline

**Secure MCP** is an asynchronous Python **Model Context Protocol (MCP)** server (`FastMCP`) that allows AI agents to discover, filter, search, and invoke REST APIs without ever exposing upstream OAuth2 secrets or API keys in the LLM context window.

Every inbound MCP tool execution (`call_api`, `call_from_config`) flows through a strict, layered pipeline:

```text
MCP Client / AI Agent
  │  (stdio | sse | streamable-http over TLS 1.2+ / mTLS)
  ▼
FrontendAuthFacade       (src/frontend_auth.py, src/frontend_auth_config.py)
  │  Validates user/client OAuth2, PKCE, ID+password, or Bearer token session
  ▼
PermissionController     (src/agent_onboarding.py, src/agent_permissioning.py)
  │  Verifies onboarded agent identity & per-tool / per-endpoint permissions
  ▼
PolicyManager            (src/policy.py)
  │  Evaluates GlobalPolicy & ToolPolicy: auth requirements, registry-only, server-side HITL approval gates
  ▼
SchemaController         (src/schema_controller.py)
  │  Enforces declarative input types & constraints BEFORE outbound I/O
  ▼
MCPGateway               (src/gateway.py, src/gateway_config_manager.py)
  │  Applies throttling, rate_limiting (throttled-py), & idempotency across 5 scopes
  ▼
ProxyService             (src/generic_proxy.py, src/query_param_handler.py, src/backend_auth.py)
  │  Validates SSRF safety, interpolates URL placeholders, resolves OAuth2/Vault/GCP secrets, executes HTTP/2 request
  ▼
ObservabilityManager     (src/observability.py)
     Records secret-redacted tool-call & system health telemetry into an isolated store
```

---

## 2. Repository Layout

> **Important Path Note**: In `secure-mcp-community`, all server Python modules live inside **`src/`** (whereas some historical examples in `README.md` reference root-level `server.py` or sibling repositories such as `secure-mcp-client` and `secure-mcp-helm-charts`). Always set `PYTHONPATH=src` when executing modules or tests from the repository root.

```text
secure-mcp-community/
├── src/
│   ├── server.py                  # FastMCP server factory (create_universal_mcp_server), MCP tools & CLI
│   ├── generic_proxy.py           # Async HTTP/2 ProxyService, URL placeholder extraction/interpolation, SSRF protection
│   ├── query_param_handler.py     # UrlQueryParameterHandler separating query-string vs JSON body params across all HTTP methods
│   ├── tool_registry.py           # Multi-backend ToolRegistry (JSON file/dir, Redis, MongoDB, Firestore, Postgres/pgvector, memory)
│   ├── tool_registry_client.py    # CLI & client to upload, validate, and inspect tools in any supported backend
│   ├── backend_auth.py            # Task-safe OAuth2TokenManager / BackendAuthManager with caching & 401 auto-renewal
│   ├── frontend_auth.py           # Third-party IdP authentication facade (OAuth2, PKCE, ID+password, MFA, introspection)
│   ├── frontend_auth_config.py    # Config parser, workflow definitions, validated_id_types & password_policy
│   ├── agent_onboarding.py        # AgentIdentity, AgentOnboardingPolicy & POST /agents/onboard validator
│   ├── agent_permissioning.py     # AgentPermissioning, PermissionController & PermissionRequestHandler
│   ├── policy.py                  # Policy structures & models (Policy, GlobalPolicy, ToolPolicy, HITLConfig, PolicyBehavior, PolicyDecision)
│   ├── policy_store.py            # Dedicated PolicyStore multi-backend persistence (memory, Redis/Valkey, Postgres, Mongo, Firestore, JSON/YAML bundles)
│   ├── hitl.py                    # Dedicated Human-in-the-Loop execution engine (ApprovalRecord, ApprovalStatus, HITLManager)
│   ├── policy_manager.py          # Central PolicyManager coordinating store, precedence/superseding, HITL gating & evaluation
│   ├── schema_controller.py       # Declarative input validator (types, ranges, regex, IBAN MOD-97, email, phone, edit distance)
│   ├── gateway_config_manager.py  # Throttling, rate-limiting & idempotency policy parser and scope merger
│   ├── gateway.py                 # MCPGateway & InMemoryGatewayDatabase / Redis-Valkey rate-limit execution
│   ├── observability.py           # Isolated ObservabilityDatabase (separate Redis/Valkey or memory) & ObservabilityManager
│   ├── observability_client.py    # ObservabilityClient & exporters (Kibana, Grafana, Elasticsearch, Splunk, Arize Phoenix)
│   ├── search_tools.py            # BM25 & keyword search engine across tools metadata
│   ├── secret_manager.py          # Unified Google Cloud Secret Manager (gcp) & HashiCorp Vault (KV v1/v2) client
│   └── tls_utils.py               # Shared TLS 1.2+, custom CA bundle, mTLS & datastore URL TLS helpers
├── tests/
│   ├── test_agent_onboarding.py   # Agent onboarding & granular permissioning unit + MCP integration tests
│   ├── test_auth.py               # Backend OAuth2 & frontend auth facade unit + MCP integration tests
│   ├── test_gateway.py            # Gateway scopes, throttling, rate-limiting & idempotency tests
│   ├── test_observability.py      # Telemetry redaction, isolated DB & observability HTTP endpoint tests
│   ├── test_policy.py             # Policy hierarchy, store, overrides, HITL approvals & registry-only tests
│   ├── test_policy_store_and_client.py # Dedicated PolicyStore multi-backend & PolicyClient HTTP/direct store tests
│   ├── test_schema_controller.py  # Declarative input schema validation tests
│   ├── test_server.py             # End-to-end Streamable HTTP & stdio MCP server test suite
│   ├── test_ssrf_protection.py    # SSRF protection, loopback/private/metadata blocking & redirect guard tests
│   ├── test_tls_and_helm_chart.py # TLS 1.2+, mTLS, CA bundle & zero-cleartext deployment tests
│   ├── test_tool_registry_client.py # ToolRegistry normalization & multi-backend tests
│   └── test_url_placeholders.py   # URL placeholder mapping, RFC 3986 encoding & null-rejection tests
├── docs/
│   ├── documentation.md           # End-to-end operations, secret setup, deployment & agent lifecycle guide
│   └── format.md                  # Exhaustive syntax & schema reference for all JSON/YAML config files (French)
├── Dockerfile                     # Container build definition (Python 3.13 + uv)
├── pyproject.toml                 # Project metadata & dependencies (Python >= 3.10)
├── requirements.txt               # Pinned dependencies
├── CONTRIBUTING.md                # Community contribution guidelines & Contributor Agreement (Harry & Lisa SAS)
└── LICENSE                        # GNU Affero General Public License v3.0 (AGPL-3.0)
```

---

## 3. Build, Run & Test Commands

### Install Dependencies

```bash
# Preferred: uv
uv sync

# Alternative: standard virtualenv
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### Run the MCP Server Locally

Always run inside the project virtual environment (`uv run python` or `.venv/bin/python`—do not use global system `python3`) with `PYTHONPATH=src`:

```bash
# Stdio transport in offline mock mode
PYTHONPATH=src uv run python src/server.py --tools-path ./tools.json --mock-mode

# Streamable HTTP transport on port 8000
PYTHONPATH=src uv run python src/server.py \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 8000 \
  --mock-mode
```

### Run Tests

Always set `PYTHONPATH=src` and execute via `uv run python` (or `.venv/bin/python`) so intra-package imports (`from generic_proxy import ...`, `from server import ...`, etc.) and third-party dependencies (`fastmcp`, `throttled-py`, `httpx`) resolve cleanly:

```bash
# Run all unit and integration tests
PYTHONPATH=src uv run python -m unittest discover -s tests -v

# Run targeted test files when modifying specific subsystems
PYTHONPATH=src uv run python -m unittest tests/test_url_placeholders.py -v
PYTHONPATH=src uv run python -m unittest tests/test_schema_controller.py -v
PYTHONPATH=src uv run python -m unittest tests/test_gateway.py -v
PYTHONPATH=src uv run python -m unittest tests/test_auth.py -v
PYTHONPATH=src uv run python -m unittest tests/test_agent_onboarding.py -v
PYTHONPATH=src uv run python -m unittest tests/test_observability.py -v
PYTHONPATH=src uv run python -m unittest tests/test_tls_and_helm_chart.py -v
PYTHONPATH=src uv run python -m unittest tests/test_policy.py -v
PYTHONPATH=src uv run python -m unittest tests/test_ssrf_protection.py -v
```

*(Note: `tests/test_server.py`, `tests/test_tool_registry_client.py`, and parts of `tests/test_tls_and_helm_chart.py` may also check for optional sibling directories such as `../test_tool_library`, `../secure-mcp-client`, or `../secure-mcp-helm-charts` if present in the parent workspace.)*

---

## 4. Non-Negotiable Security & Architectural Invariants

When modifying or extending any file in `src/` or `tests/`, agents **MUST** preserve the following invariants:

1. **Zero Clear-Text Secrets**:
   * Never hardcode or commit real secrets, tokens, passwords, or private keys anywhere in code, config examples, or tests.
   * For HashiCorp Vault (`provider="vault"`), `secret_manager.key` (`--secret-manager-key`) **must** be the name of a set environment variable (e.g., `"VAULT_TOKEN"`), never a raw token value—passing a raw token or unset variable must continue to raise `ValueError`.
   * Frontend auth (`client_id_env`, `client_secret_env`), onboarding (`admin_api_key_env`), and tool `connection.api_key` / `api_secret` must support environment-variable indirection rather than requiring clear-text secrets in JSON files.

2. **Secret Redaction in Discovery & Observability**:
   * Discovery tools (`list_tools`, `filter_tools`, `search_tools`) must strip sensitive connection fields (`api_key`, `api_secret`, tokens, credentials) and expose only safe metadata (`name`, `description`, `method`, `url`, `auth_method`, `input`, `output`, `annotations`).
   * `ObservabilityManager` (`src/observability.py`) must redact secrets, passwords, `Authorization` headers, and API keys from recorded `input_params`, `output_params`, and `http_request` payloads.

3. **Isolated Observability Datastore**:
   * Keep `ObservabilityDatabase` (`--observability-redis-url` or dedicated in-memory store) strictly separated from the rate-limiting store (`--rate-limit-cache-url`) and the `ToolRegistry` backend.

4. **Consistent URL Placeholder & Query Parameter Handling**:
   * Reuse `extract_url_placeholders` and `interpolate_url_placeholders` from `src/generic_proxy.py` and `UrlQueryParameterHandler` from `src/query_param_handler.py` rather than writing ad-hoc regexes.
   * Support `{param}`, `{{param}}`, hyphens (`{action-code}`), and dots (`{user.id}`), honor bidirectional `data.mapping`, reject `None` values on path placeholders (with or without `SchemaController` enabled), and RFC 3986 percent-encode path values with `urllib.parse.quote(..., safe="")`.

5. **Pre-Flight Schema Validation & Gateway Enforcement**:
   * `SchemaController` validation (`status_code: 400`, `error_code: "schema_validation_failed"`) must execute **before** outbound network calls. Note that in Python `isinstance(True, int)` is `True`—keep strict boolean exclusion on `int` and `real` validators, and reject `NaN` / `Infinity` on `real`.
   * `MCPGateway` evaluates the 5 scopes in deterministic order (`endpoint` → `endpoint*ip` → `endpoint*session_level` → `endpoint*user_id` → `endpoint*user_id*input_param`, where `endpoint*user_id*input_param` defaults to `write_only: true`). Do not cache upstream error responses in the idempotency store unless `cache_errors: true` is explicitly configured.

6. **Configuration Precedence & Key Normalization**:
   * Preserve the 4-layer configuration resolution order in `src/server.py`:
     1. Explicit CLI flags
     2. `server_config.json` (`--server-config` / `SERVER_CONFIG`)
     3. Environment variables
     4. Built-in defaults
   * Maintain automatic `kebab-case` → `snake_case` normalization across JSON/YAML config loaders (`server_config.json`, `gateway_config.json`, `frontend_auth_config.json`, `agent_onboarding_config.json`, and `schema_control`).

7. **Unified TLS Handling**:
   * Route SSL context creation, custom CA bundle resolution (`TLS_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `VAULT_CACERT`), mTLS client auth, and datastore URL TLS parameters through `src/tls_utils.py`.

---

## 5. Coding & Contribution Practices for Agents

* **Async & Concurrency Safety**: Never block the `asyncio` event loop on the request hot path. Use `httpx.AsyncClient` and `asyncio.Lock` (as in `OAuth2TokenManager`) for concurrent token refresh and in-flight idempotency coordination.
* **Self-Contained Tests**: Write deterministic `unittest` tests (`unittest.IsolatedAsyncioTestCase` / `unittest.TestCase`) backed by local `ThreadingHTTPServer` mocks or in-memory stores—never depend on external internet endpoints in automated tests.
* **Documentation Integrity**: Preserve existing comments and docstrings unrelated to your changes. When adding or modifying configuration keys or behavior, consult and update [`README.md`](./README.md), [`docs/documentation.md`](./docs/documentation.md), and [`docs/format.md`](./docs/format.md).
* **Licensing & Governance**: This repository is licensed under **AGPL-3.0** (`Copyright © 2026 Harry & Lisa SAS` — see [`LICENSE`](./LICENSE)) and governed by [`CONTRIBUTING.md`](./CONTRIBUTING.md). Never copy code from incompatible licenses into the codebase.
