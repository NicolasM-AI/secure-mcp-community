# Secure MCP — End-to-End Operations, Deployment & Agent Lifecycle Guide

This guide documents the complete operational lifecycle for **Secure MCP**:

1. [Architecture Overview](#1-architecture-overview)
2. [Pre-Deployment Secret Setup (HashiCorp Vault & Google Secret Manager)](#2-pre-deployment-secret-setup-hashicorp-vault--google-secret-manager)
3. [Launching the Tools Database & Uploading Tool Definitions](#3-launching-the-tools-database--uploading-tool-definitions)
4. [Configuring Throttling, Rate Limiting & Idempotency](#4-configuring-throttling-rate-limiting--idempotency)
5. [Setting Up Authentication (Backend OAuth2 & Frontend Identity Provider)](#5-setting-up-authentication-backend-oauth2--frontend-identity-provider)
6. [Starting the MCP Server (Local, Kubernetes Cluster, or Serverless Cloud Run)](#6-starting-the-mcp-server-local-kubernetes-cluster-or-serverless-cloud-run)
7. [Onboarding a First Agent & Defining Agent Permissions](#7-onboarding-a-first-agent--defining-agent-permissions)
8. [Calling the MCP Server as an Authenticated Agent](#8-calling-the-mcp-server-as-an-authenticated-agent)
9. [Querying & Exporting Observability](#9-querying--exporting-observability)
10. [Policy Framework, Server-Side HITL & SSRF Protection](#10-policy-framework-server-side-hitl--ssrf-protection)
    - [10.7 Granular Tool Visibility, Zero Secret Leakage & Safe Execution](#107-granular-tool-visibility-zero-secret-leakage--safe-execution)

---

## 1. Architecture Overview

```
AI Agent (SecureMCPClient / MCP SDK)
   │  HTTPS / TLS 1.2+ (Frontend Auth Token + X-Agent-Id / X-Agent-Token)
   ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                         Secure MCP Server (src/server.py)                 │
│  ┌────────────────────┐  ┌───────────────────────┐  ┌──────────────────┐  │
│  │ FrontendAuthFacade │─▶│ PermissionController  │─▶│  PolicyManager   │  │
│  └────────────────────┘  └───────────────────────┘  └───┬──────────┬───┘  │
│                                                         │          │      │
│                                             PolicyStore ▼          ▼ HITL │
│                                             (policy_store.py) (hitl.py)   │
│                                                              │            │
│  ┌────────────────────┐  ┌───────────────────────┐           ▼            │
│  │ ObservabilityMgr   │◀─│      MCPGateway       │◀─┌──────────────────┐  │
│  │ (Separate Redis)   │  │ (Throttle/Rate/Idemp) │  │ SchemaController │  │
│  └────────────────────┘  └───────────┬───────────┘  └──────────────────┘  │
│                                      ▼                                    │
│                          ┌───────────────────────┐                        │
│                          │  ProxyService + Auth  │                        │
│                          │ (Vault / GCP / SSRF)  │                        │
│                          └───────────┬───────────┘                        │
└──────────────────────────────────────┼────────────────────────────────────┘
                                       ▼
                        Upstream REST APIs + OAuth2 Server
```

---

## 2. Pre-Deployment Secret Setup (HashiCorp Vault & Google Secret Manager)

Never store `client_id`, `client_secret`, API keys, or database passwords in clear text in configuration files or Helm charts. Populate them into **HashiCorp Vault** or **Google Cloud Secret Manager** prior to starting the server.

### 2.1 Option A — HashiCorp Vault (`vault`)

#### Step 1: Start or target a Vault server and store credentials

For local testing, launch a Vault server (or target your enterprise Vault cluster over HTTPS):

```bash
# Local dev Vault example (token passed via env var, never hardcoded in files)
export VAULT_ADDR="http://127.0.0.1:8200"
export VAULT_TOKEN="$(openssl rand -hex 24)"

docker run -d --name mcp-vault \
  -p 8200:8200 \
  -e VAULT_DEV_ROOT_TOKEN_ID="$VAULT_TOKEN" \
  hashicorp/vault:1.18 server -dev -dev-listen-address="0.0.0.0:8200"
```

Store your OAuth2 `client_id` and `client_secret` (plus backing database/cache passwords if deploying on Kubernetes) in Vault KV v2:

```bash
# Store OAuth2 client_id and client_secret in a structured KV v2 secret
vault kv put secret/secure-mcp/oauth \
  client_id="prod-oauth-client-id" \
  client_secret="prod-oauth-client-secret"

# (For Kubernetes deployments) Store backing cache and database passwords in Vault
vault kv put secret/secure-mcp/observability-cache password="$(openssl rand -base64 24)"
vault kv put secret/secure-mcp/rate-limit-cache    password="$(openssl rand -base64 24)"
vault kv put secret/secure-mcp/postgres            password="$(openssl rand -base64 24)"
```

Or store secrets programmatically via `secret_manager.py`:

```python
from secret_manager import SecretManager

vault_sm = SecretManager(
    provider="vault",
    vault_addr="https://vault.corp.internal:8200",
    vault_token_env="VAULT_TOKEN",  # Reference env var name, never a clear-text token
    mount_point="secret",
)

vault_sm.create_secret(
    secret_id="oauth",
    project_id="secure-mcp",  # Stored at secret/data/secure-mcp/oauth
    payload={
        "client_id": "prod-oauth-client-id",
        "client_secret": "prod-oauth-client-secret",
    },
    labels={"app": "secure-mcp", "env": "prod"},
)
```

#### Step 2: Reference Vault secrets in `server_config.json` or CLI

Notice that `key` **must** be the name of an environment variable (e.g. `"VAULT_TOKEN"`), never a raw token value. Use `<secret_name>#<field>` to extract individual keys from a structured secret:

```json
{
  "secret_manager": {
    "provider": "vault",
    "vault_addr": "https://vault.corp.internal:8200",
    "mount_point": "secret",
    "key": "VAULT_TOKEN",
    "project_id": "secure-mcp",
    "client_id_secret": "oauth#client_id",
    "client_secret_secret": "oauth#client_secret"
  },
  "oauth": {
    "token_url": "https://auth.api.example.com/oauth2/token",
    "scope": ["accounts:read", "transfers:write"]
  },
  "server": {
    "api_base_url": "https://api.example.com",
    "transport": "streamable-http",
    "host": "0.0.0.0",
    "port": 8000
  }
}
```

---

### 2.2 Option B — Google Cloud Secret Manager (`gcp`)

#### Step 1: Create secrets from restricted files (`--data-file`)

Write secret values into restricted (`chmod 0600`) temporary files or pass via `--data-file` so secrets never appear in shell argument lists:

```bash
export PROJECT_ID="your-gcp-project-id"

# Create a dedicated runtime Service Account for Secure MCP
gcloud iam service-accounts create secure-mcp-sa \
  --display-name="Secure MCP Runtime Service Account" \
  --project="${PROJECT_ID}" \
  --quiet

# Create OAuth2 client_id and client_secret in Google Secret Manager
gcloud secrets create mcp-oauth-client-id \
  --replication-policy=automatic \
  --data-file=/etc/mcp-secrets/oauth-client-id \
  --project="${PROJECT_ID}" \
  --quiet

gcloud secrets create mcp-oauth-client-secret \
  --replication-policy=automatic \
  --data-file=/etc/mcp-secrets/oauth-client-secret \
  --project="${PROJECT_ID}" \
  --quiet

# Grant least-privilege Secret Accessor role to the runtime Service Account
gcloud secrets add-iam-policy-binding mcp-oauth-client-id \
  --member="serviceAccount:secure-mcp-sa@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/secretmanager.secretAccessor" \
  --project="${PROJECT_ID}" \
  --quiet

gcloud secrets add-iam-policy-binding mcp-oauth-client-secret \
  --member="serviceAccount:secure-mcp-sa@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/secretmanager.secretAccessor" \
  --project="${PROJECT_ID}" \
  --quiet
```

*(To rotate an existing secret later, use `gcloud secrets versions add mcp-oauth-client-secret --data-file=/etc/mcp-secrets/new-client-secret --project="${PROJECT_ID}" --quiet`.)*

#### Step 2: Reference Google Secret Manager in `server_config.json` or CLI

Omit `key` so the server uses **Application Default Credentials (ADC)**, **GKE Workload Identity**, or the **attached Cloud Run Service Account** without static service account key files:

```json
{
  "secret_manager": {
    "provider": "gcp",
    "project_id": "your-gcp-project-id",
    "client_id_secret": "mcp-oauth-client-id",
    "client_secret_secret": "mcp-oauth-client-secret"
  },
  "oauth": {
    "token_url": "https://auth.api.example.com/oauth2/token",
    "scope": "read write"
  },
  "server": {
    "api_base_url": "https://api.example.com",
    "transport": "streamable-http",
    "host": "0.0.0.0",
    "port": 8080
  }
}
```

For local development against Google Secret Manager, authenticate with ADC rather than downloading JSON keys:

```bash
gcloud auth application-default login
```

---

## 3. Launching the Tools Database & Uploading Tool Definitions

`ToolRegistry` (`tool_registry.py`) and `ToolRegistryClient` (`tool_registry_client.py`) support **PostgreSQL (`pgvector`)**, **Redis / Valkey**, **MongoDB**, and **Google Cloud Firestore**.

### 3.1 Launch a Backing Database & Separate Caches

#### Option 1: PostgreSQL + `pgvector` (Recommended for Semantic Search)

```bash
export PG_PASS="$(openssl rand -base64 24)"

docker run -d --name mcp-tools-postgres \
  -p 5432:5432 \
  -e POSTGRES_USER=mcp \
  -e POSTGRES_PASSWORD="${PG_PASS}" \
  -e POSTGRES_DB=mcp \
  pgvector/pgvector:pg17

export POSTGRES_DSN="postgresql://mcp:${PG_PASS}@127.0.0.1:5432/mcp"
```

#### Option 2: Redis / Valkey (Tools Registry + Isolated Rate-Limit & Observability Caches)

Deploy separate instances (or DB indices) for the tools registry, gateway rate-limiting cache, and observability telemetry cache:

```bash
export REDIS_TOOLS_PASS="$(openssl rand -base64 24)"
export REDIS_RL_PASS="$(openssl rand -base64 24)"
export REDIS_OBS_PASS="$(openssl rand -base64 24)"

# 1. Tools Registry Redis (port 6379)
docker run -d --name mcp-tools-redis -p 6379:6379 \
  redis:7.4-alpine redis-server --requirepass "${REDIS_TOOLS_PASS}" --appendonly yes

# 2. Gateway Rate-Limiting Cache (port 6380)
docker run -d --name mcp-ratelimit-cache -p 6380:6379 \
  valkey/valkey:8.0-alpine valkey-server --requirepass "${REDIS_RL_PASS}"

# 3. Dedicated Observability Cache (port 6381)
docker run -d --name mcp-observability-cache -p 6381:6379 \
  redis:7.4-alpine redis-server --requirepass "${REDIS_OBS_PASS}"

export REDIS_URL="redis://:${REDIS_TOOLS_PASS}@127.0.0.1:6379/0"
export RATE_LIMIT_CACHE_URL="redis://:${REDIS_RL_PASS}@127.0.0.1:6380/0"
export OBSERVABILITY_REDIS_URL="redis://:${REDIS_OBS_PASS}@127.0.0.1:6381/0"
```

#### Option 3: MongoDB

```bash
export MONGO_PASS="$(openssl rand -base64 24)"

docker run -d --name mcp-tools-mongo \
  -p 27017:27017 \
  -e MONGO_INITDB_ROOT_USERNAME=mcp \
  -e MONGO_INITDB_ROOT_PASSWORD="${MONGO_PASS}" \
  mongo:8.0

export MONGO_URI="mongodb://mcp:${MONGO_PASS}@127.0.0.1:27017/?authSource=admin"
export MONGO_DB="mcp"
export MONGO_COLLECTION="tools"
```

#### Option 4: Google Cloud Firestore

Ensure Firestore is initialized in Native mode in your GCP project and grant `roles/datastore.user` to your runtime Service Account (`GOOGLE_CLOUD_PROJECT="your-gcp-project-id"`, `FIRESTORE_COLLECTION="tools"`).

---

### 3.2 Author Tool Definitions (`identity.tags`, `errors`, `schema_control`, & Gateway Policies)

Create a `./tools` directory (or a single `tools.json` file). Each tool includes:
- `identity.name` / `identity.tool_id`: Unique identifier for the tool (also supports root-level `tool_id`).
- `identity.tags`: A `,`-separated string of tags (e.g. `"accounts,balance,read"`).
- `display_fields`: Optional list of metadata fields to expose to agents during discovery (e.g. `["tool_id", "name", "description", "input"]`), ensuring sensitive operational details remain hidden.
- `errors`: Maps HTTP status codes (`"400"`, `"404"`, `"5xx"`), upstream business error codes (`"INSUFFICIENT_FUNDS"`), or `"default"` to human/agent-readable descriptions (supporting `{param}` interpolation) returned automatically by `execute` / `call_from_config` / `call_from_tool_id`.
- Optional `schema_control`, `throttling`, `rate_limiting`, and `idempotency` blocks.

Save as `./tools/banking_tools.json`:

```json
{
  "tools": [
    {
      "identity": {
        "name": "get_account_balance",
        "group": "Accounts",
        "category": "Accounts",
        "author": "Platform Team",
        "editor": "Core Banking",
        "description": "Retrieve real-time account balance by accountId",
        "version": "1.0.0",
        "tags": "accounts,balance,read,core-banking"
      },
      "connection": {
        "method": "GET",
        "url": "https://api.example.com/v1/accounts/{accountId}/balance",
        "headers": {
          "Accept": "application/json"
        },
        "auth_mechanism": "token",
        "auth_id": "main_oauth"
      },
      "data": {
        "input": {
          "accountId": "string"
        },
        "output": {
          "balance": "object"
        }
      },
      "errors": {
        "400": "Invalid accountId format '{accountId}'.",
        "401": "OAuth2 token is missing, invalid, or expired.",
        "403": "Caller is not authorized to view account '{accountId}'.",
        "404": {
          "code": "ACCOUNT_NOT_FOUND",
          "description": "Account '{accountId}' does not exist.",
          "retryable": false
        },
        "429": "Rate limit exceeded while querying account balances.",
        "5xx": "Core banking ledger service is temporarily unavailable.",
        "default": "Failed to fetch balance for '{accountId}' (HTTP {status_code})."
      },
      "throttling": {
        "algorithm": "gcra",
        "behavior": "wait_and_retry",
        "max_wait_seconds": 3.0,
        "scopes": {
          "endpoint": { "quota": "50/s", "burst": 60 },
          "endpoint*session_level": { "quota": "10/s" }
        }
      },
      "rate_limiting": {
        "algorithm": "sliding_window",
        "behavior": "429",
        "scopes": {
          "endpoint*user_id": { "limit": 120, "window": "1m" },
          "endpoint*ip": { "quota": "300/m" }
        }
      }
    },
    {
      "identity": {
        "name": "create_sepa_transfer",
        "group": "Payments",
        "category": "Payments",
        "author": "Platform Team",
        "editor": "Core Banking",
        "description": "Initiate an outbound SEPA credit transfer",
        "version": "1.0.0",
        "tags": "payments,sepa,iban,write"
      },
      "connection": {
        "method": "POST",
        "url": "https://api.example.com/v1/transfers/sepa",
        "headers": {
          "Accept": "application/json",
          "Content-Type": "application/json"
        },
        "auth_mechanism": "token",
        "auth_id": "main_oauth"
      },
      "data": {
        "input": {
          "debtorAccountId": "string",
          "creditorIban": "string",
          "amount": "number"
        },
        "output": {
          "transfer": "object"
        }
      },
      "schema_control": {
        "enabled": true,
        "fields": {
          "creditorIban": { "type": "text", "format": "iban" },
          "amount": { "type": "real", "min": 0.01, "max": 100000.0 }
        }
      },
      "errors": {
        "400": "Invalid SEPA transfer request parameters.",
        "INSUFFICIENT_FUNDS": "Account '{debtorAccountId}' has insufficient funds.",
        "IBAN_BLOCKED": "Destination IBAN '{creditorIban}' was rejected by compliance.",
        "default": "SEPA transfer failed with HTTP {status_code}."
      },
      "rate_limiting": {
        "algorithm": "token_bucket",
        "behavior": "429",
        "scopes": {
          "endpoint*user_id": { "limit": 10, "window": "1m" },
          "endpoint*user_id*input_param": {
            "limit": 1,
            "window": "30s",
            "param_names": ["debtorAccountId", "creditorIban", "amount"]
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
  ]
}
```

---

### 3.3 Upload Tool Definitions (`tool_registry_client.py`)

Use `tool_registry_client.py` via CLI or Python to upload `./tools` into **PostgreSQL**, **Redis**, **MongoDB**, or **Firestore**:

#### CLI Upload

```bash
# Upload to PostgreSQL (uses POSTGRES_DSN env var; auto-creates `tools` JSONB table)
PYTHONPATH=src .venv/bin/python src/tool_registry_client.py --backend postgre upload ./tools \
  --extra-tags "prod,v1" \
  --standard-http-errors \
  --replace

# Upload to Redis (uses REDIS_URL env var; stores per-tool hash in `tools`)
PYTHONPATH=src .venv/bin/python src/tool_registry_client.py --backend redis upload ./tools --replace

# Upload to MongoDB (uses MONGO_URI & MONGO_DB env vars)
PYTHONPATH=src .venv/bin/python src/tool_registry_client.py --backend mongo upload ./tools --replace

# Upload to Google Cloud Firestore (uses ADC + GOOGLE_CLOUD_PROJECT)
PYTHONPATH=src .venv/bin/python src/tool_registry_client.py --backend firestore \
  --project-id "${PROJECT_ID}" \
  upload ./tools --replace

# Verify uploaded tools
PYTHONPATH=src .venv/bin/python src/tool_registry_client.py --backend postgre list
```

#### Python SDK Upload (Including Optional `pgvector` Embeddings)

```python
from tool_registry_client import ToolRegistryClient

with ToolRegistryClient(
    "postgre",
    table="tools",
    embed_fn=my_embedding_fn,  # Optional callable(str) -> list[float] for pgvector search
) as reg_client:
    summary = reg_client.upload("./tools", extra_tags="banking,verified", replace=True)
    print(summary)
```

---

## 4. Configuring Throttling, Rate Limiting & Idempotency

Traffic governance can be configured **inline on each tool** (as shown above) and/or centrally in a separated **`gateway_config.json`** passed via `--gateway-config` (`GATEWAY_CONFIG`), which layers cleanly over tool-level definitions.

### Supported Granularity Scopes

| Scope | Key Granularity | Typical Use Case |
| :--- | :--- | :--- |
| `endpoint` | Global per endpoint / tool | Protect upstream service capacity |
| `endpoint*ip` | Endpoint × client IP | Mitigate per-IP bursts |
| `endpoint*session_level` | Endpoint × `session_id` | Smooth single-agent conversation loops |
| `endpoint*user_id` | Endpoint × `user_id` | Fair per-user tenant quotas |
| `endpoint*user_id*input_param` | Endpoint × `user_id` × canonical payload digest | Prevent duplicate write/transfer actions |

### Example `gateway_config.json`

```json
{
  "defaults": {
    "throttling": {
      "algorithm": "gcra",
      "behavior": "wait_and_retry",
      "max_wait_seconds": 3.0,
      "scopes": {
        "endpoint": { "quota": "100/s", "burst": 120 }
      }
    },
    "rate_limiting": {
      "algorithm": "sliding_window",
      "behavior": "429",
      "scopes": {
        "endpoint*ip": { "limit": 600, "window": "1m" }
      }
    }
  },
  "tools": {
    "create_sepa_transfer": {
      "rate_limiting": {
        "algorithm": "token_bucket",
        "behavior": "429",
        "scopes": {
          "endpoint*user_id": { "limit": 5, "window": "1m" },
          "endpoint*user_id*input_param": {
            "limit": 1,
            "window": "60s",
            "param_names": ["debtorAccountId", "creditorIban", "amount"]
          }
        }
      },
      "idempotency": {
        "enabled": true,
        "ttl_seconds": 600,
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
          "endpoint*session_level": { "quota": "30/m" }
        }
      }
    }
  }
}
```

Set `RATE_LIMIT_CACHE_URL` (`--rate-limit-cache-url`) to a Redis or Valkey URL so throttling and rate-limiting counters are shared across all server replicas.

---

## 5. Setting Up Authentication (Backend OAuth2 & Frontend Identity Provider)

Secure MCP separates **Backend Authentication** (MCP Server $\rightarrow$ Upstream APIs) from **Frontend Authentication** (Users / Agents $\rightarrow$ MCP Server).

### 5.1 Backend Authentication (`backend_auth.py`)

- **Managed OAuth2 (`client_credentials`)**: Configured via `token_url`, `scope`, and credentials loaded from Vault / Google Secret Manager (`client_id_secret`, `client_secret_secret`). `OAuth2TokenManager` caches tokens in memory, refreshes ahead of expiry, and automatically invalidates + retries once on `HTTP 401`.
- **Per-Tool API Secrets (`connection.auth_type`)**: Supports `"bearer"`, `"basic"`, or `"custom"` (`X-API-Key` / `X-API-Secret`), resolving `connection.api_key` and `connection.api_secret` from environment variables by name.

### 5.2 Frontend Authentication (`frontend_auth_config.json`)

Connect Secure MCP to your organization's identity provider (OIDC / OAuth2 with PKCE `S256`, direct `id_password` login with ID & password complexity validation, and Bearer token verification).

Save as `./frontend_auth_config.json` (note `client_id_env` and `client_secret_env` reference environment variable names, never clear-text secrets):

```json
{
  "default_provider": "company_auth",
  "expose_mcp_tools": true,
  "providers": {
    "company_auth": {
      "name": "Company Identity Provider",
      "enabled": true,
      "methods": ["oauth2", "id_password", "bearer_token"],
      "endpoints": {
        "base_url": "https://auth.company.example.com",
        "authorize": { "url": "/oauth2/authorize", "method": "GET" },
        "token": { "url": "/oauth2/token", "method": "POST" },
        "login": {
          "url": "/api/v1/auth/login",
          "method": "POST",
          "content_type": "application/json",
          "id_field": "id",
          "password_field": "password",
          "id_type_field": "id_type"
        },
        "userinfo": { "url": "/oauth2/userinfo", "method": "GET" },
        "introspect": { "url": "/oauth2/introspect", "method": "POST" },
        "revoke": { "url": "/oauth2/revoke", "method": "POST" }
      },
      "workflow": {
        "default_method": "oauth2",
        "oauth_grant_type": "authorization_code_pkce",
        "use_pkce": true,
        "token_verification": "userinfo",
        "auto_refresh": true,
        "require_auth_for_tool_calls": true,
        "protect_discovery_tools": false,
        "propagate_token_to_backend": false,
        "propagate_user_to_gateway": true,
        "session_ttl_seconds": 3600
      },
      "validated_id_types": {
        "types": ["email", "phone"],
        "min_phone_digits": 8,
        "max_phone_digits": 15
      },
      "password_policy": {
        "min_length": 10,
        "max_length": 128,
        "capital": 1,
        "lowercase": 1,
        "numbers": 1,
        "special_characters": 1,
        "forbid_whitespace": true,
        "disallow_id_in_password": true
      },
      "oauth": {
        "client_id_env": "FRONTEND_OAUTH_CLIENT_ID",
        "client_secret_env": "FRONTEND_OAUTH_CLIENT_SECRET",
        "scope": ["openid", "profile", "email", "mcp:tools"],
        "redirect_uri": "https://mcp.company.example.com/auth/oauth/callback"
      }
    }
  }
}
```

When enabled, the server exposes `/auth/providers`, `/auth/oauth/authorize`, `/auth/oauth/callback`, `/auth/login`, `/auth/refresh`, `/auth/verify`, and `/auth/logout`, and enforces authentication on every MCP tool call.

---

## 6. Starting the MCP Server (Local, Kubernetes Cluster, or Serverless Cloud Run)

### 6.1 Running Locally

#### Step 1: Install dependencies

```bash
# Option A: using uv
uv sync

# Option B: using venv + pip
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

#### Step 2: Start the server

```bash
# Streamable HTTP with PostgreSQL registry, Vault secrets, Gateway, Frontend Auth, Agent Onboarding & Observability
export VAULT_TOKEN="..."
export FRONTEND_OAUTH_CLIENT_ID="..."
export FRONTEND_OAUTH_CLIENT_SECRET="..."
export AGENT_ADMIN_API_KEY="$(openssl rand -hex 32)"

PYTHONPATH=src .venv/bin/python src/server.py \
  --server-config ./server_config.json \
  --registry-source postgres \
  --gateway-config ./gateway_config.json \
  --rate-limit-cache-url "${RATE_LIMIT_CACHE_URL}" \
  --observability-redis-url "${OBSERVABILITY_REDIS_URL}" \
  --frontend-auth-config ./frontend_auth_config.json \
  --agent-onboarding-config ./agent_onboarding_config.json \
  --agent-registration \
  --tool-display-fields "tool_id,name,description,input" \
  --allow-partial-config \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 8000
```

- **Local HTTPS / mTLS**: Add `--tls-certfile ./certs/server.crt --tls-keyfile ./certs/server.key --tls-ca-certs ./certs/ca.crt` (and `--tls-client-auth` for mTLS).
- **Local Offline Smoke Test (`stdio` or `streamable-http` with `--mock-mode`)**:
  ```bash
  PYTHONPATH=src .venv/bin/python src/server.py \
    --transport streamable-http \
    --host 127.0.0.1 \
    --port 8000 \
    --tools-path ./tools \
    --mock-mode
  ```
- **Local Docker Container (`--build-arg` Secret References, Runtime Overrides & Mounted `server_config.json`)**:
  - **Build with secret-manager references & inject secret values at runtime**:
    ```bash
    docker build \
      --build-arg SECRET_MANAGER_PROVIDER=vault \
      --build-arg SECRET_MANAGER_KEY=VAULT_TOKEN \
      --build-arg SECRET_PROJECT_ID=secure-mcp \
      --build-arg CLIENT_ID_SECRET="oauth#client_id" \
      --build-arg CLIENT_SECRET_SECRET="oauth#client_secret" \
      --build-arg VAULT_ADDR="https://vault.corp.internal:8200" \
      --build-arg PORT=8000 \
      -t secure-mcp:local .

    docker run --rm -p 8000:8000 \
      -e VAULT_TOKEN="${VAULT_TOKEN}" \
      secure-mcp:local
    ```
  - **Pass or override `CLIENT_ID_SECRET` & `CLIENT_SECRET_SECRET` at runtime** (via `-e` / `--env-file` or CLI flags):
    ```bash
    # Via runtime environment variables
    docker run --rm -p 8000:8000 \
      -e CLIENT_ID_SECRET="oauth#client_id" \
      -e CLIENT_SECRET_SECRET="oauth#client_secret" \
      -e VAULT_TOKEN="${VAULT_TOKEN}" \
      secure-mcp:local

    # Or via CLI flags (highest precedence)
    docker run --rm -p 8000:8000 \
      -e VAULT_TOKEN="${VAULT_TOKEN}" \
      secure-mcp:local \
      --client-id-secret "oauth#client_id" \
      --client-secret-secret "oauth#client_secret"
    ```
  - **Mount `server_config.json` (and companion config/tools directories) at runtime**:
    ```bash
    # Via --server-config (-f) CLI flag (or set -e SERVER_CONFIG=/config/server_config.json)
    docker run --rm -p 8000:8000 \
      -v "$(pwd)/config:/config:ro" \
      -e VAULT_TOKEN="${VAULT_TOKEN}" \
      secure-mcp:local \
      --server-config /config/server_config.json
    ```
    - **Precedence**: `CLI flags` > `server_config.json` > `ENV` (including `Dockerfile` defaults) > `built-in defaults`. Ensure `"host": "0.0.0.0"` is set in `server_config.json` (or pass `--host 0.0.0.0`) so published Docker ports (`-p`) can reach the server.
    - **Referenced paths**: Mount any directory referenced by `tools_path`, `gateway_config`, `frontend_auth_config`, or `agent_onboarding_config` inside `server_config.json` (e.g., `-v "$(pwd)/config:/config:ro"`).
    - **Non-root user (`uid=10001`)**: The container runs as `mcp` (`10001:10001`). Ensure mounted files are readable by UID `10001` (`chmod 0644`), or pass `--user "$(id -u):$(id -g)"` when keeping restricted `0600` permissions on the host.

---

### 6.2 Running in a Kubernetes Cluster (Helm)

#### Step 1: Provision a Kubernetes Cluster (if none exists)

**Option A — Managed Google Kubernetes Engine (GKE Autopilot) Cluster**:

```bash
export PROJECT_ID="your-gcp-project-id"
export REGION="europe-west1"
export CLUSTER_NAME="secure-mcp-cluster"

# Create a GKE Autopilot cluster (Workload Identity Federation is enabled automatically on Autopilot)
gcloud container clusters create-auto "${CLUSTER_NAME}" \
  --region="${REGION}" \
  --release-channel=regular \
  --project="${PROJECT_ID}" \
  --quiet

# Configure local kubectl context
gcloud container clusters get-credentials "${CLUSTER_NAME}" \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --quiet
```

**Option B — Local Kubernetes Cluster (`kind`)**:

```bash
kind create cluster --name secure-mcp
kubectl cluster-info --context kind-secure-mcp
```

#### Step 2: Build and push the container image

For GKE, create an Artifact Registry repository and build via Cloud Build:

```bash
gcloud artifacts repositories create secure-mcp-repo \
  --repository-format=docker \
  --location="${REGION}" \
  --description="Secure MCP container images" \
  --project="${PROJECT_ID}" \
  --quiet

gcloud builds submit . \
  --tag="${REGION}-docker.pkg.dev/${PROJECT_ID}/secure-mcp-repo/secure-mcp:0.1.0" \
  --project="${PROJECT_ID}" \
  --quiet
```

*(For `kind`, run `docker build -t secure-mcp:0.1.0 . && kind load docker-image secure-mcp:0.1.0 --name secure-mcp`.)*

#### Step 3: Install the Helm Chart with Zero Clear-Text Passwords

The production-ready Helm chart is maintained in the companion repository [**`secure-mcp-helm-charts`**](https://github.com/secure-mcp/secure-mcp-helm-charts) (under `charts/secure-mcp`). It enforces end-to-end TLS 1.2+ (`tls.enabled=true`), deploys dedicated pods for the **Observability Cache** (Redis/Valkey), **Rate-Limiting Cache** (Redis/Valkey), **Tools Database** (PostgreSQL + `pgvector`, MongoDB, or Redis), and **Vault**, and **forbids clear-text passwords**. Pass all credentials via **Vault**, **secure files**, or **environment variables**:

```bash
# Clone the helm chart repository
git clone https://github.com/secure-mcp/secure-mcp-helm-charts.git
cd secure-mcp-helm-charts/charts/secure-mcp
```

**Method A — Resolve All Passwords & OAuth Secrets Directly from HashiCorp Vault (Zero K8s Password Secrets)**:

```bash
./scripts/helm-install.sh \
  --release secure-mcp \
  --namespace mcp-prod \
  --from-vault "https://vault.corp.internal:8200" \
  --vault-role "secure-mcp" \
  -- \
  --create-namespace \
  --set image.repository="${REGION}-docker.pkg.dev/${PROJECT_ID}/secure-mcp-repo/secure-mcp" \
  --set image.tag="0.1.0" \
  --set server.apiBaseUrl="https://api.example.com" \
  --set server.tokenUrl="https://auth.api.example.com/oauth2/token" \
  --set credentials.vault.secrets.oauthClientId="secure-mcp/oauth#client_id" \
  --set credentials.vault.secrets.oauthClientSecret="secure-mcp/oauth#client_secret"
```

*(Add `--vault-agent-inject` to use HashiCorp Vault Agent Injector `/vault/secrets/*` annotations instead of the built-in tmpfs `/run/mcp-secrets/*` initContainer.)*

**Method B — Pass Credentials via Restricted (`0600`) Secure Files (`--set-file` / `--secrets-file`)**:

```bash
helm upgrade --install secure-mcp . \
  --namespace mcp-prod \
  --create-namespace \
  --set image.repository="${REGION}-docker.pkg.dev/${PROJECT_ID}/secure-mcp-repo/secure-mcp" \
  --set image.tag="0.1.0" \
  --set-file credentials.files.observabilityCachePassword=/etc/mcp-secrets/obs-cache.pwd \
  --set-file credentials.files.rateLimitCachePassword=/etc/mcp-secrets/ratelimit-cache.pwd \
  --set-file credentials.files.postgresPassword=/etc/mcp-secrets/postgres.pwd \
  --set-file credentials.files.vaultRootToken=/etc/mcp-secrets/vault.token \
  --set-file credentials.files.oauthClientId=/etc/mcp-secrets/oauth-client.id \
  --set-file credentials.files.oauthClientSecret=/etc/mcp-secrets/oauth-client.secret
```

**Method C — Stream Host Environment Variables Over `stdin` (`--from-env`)**:

```bash
export MCP_OBSERVABILITY_CACHE_PASSWORD="..."
export MCP_RATE_LIMIT_CACHE_PASSWORD="..."
export MCP_POSTGRES_PASSWORD="..."
export MCP_VAULT_ROOT_TOKEN="..."
export MCP_OAUTH_CLIENT_ID="..."
export MCP_OAUTH_CLIENT_SECRET="..."

./scripts/helm-install.sh \
  --from-env \
  --release secure-mcp \
  --namespace mcp-prod \
  -- --create-namespace
```

Verify readiness:

```bash
kubectl -n mcp-prod get pods
kubectl -n mcp-prod port-forward svc/secure-mcp 8000:8000
```

---

### 6.3 Running in a Serverless Environment (Google Cloud Run)

#### Step 1: Set up Cloud Run prerequisites (if not already existing)

Ensure your GCP project has **Cloud Run**, **Cloud Build**, **Artifact Registry**, **Secret Manager**, and (if using Firestore for tools) **Firestore** enabled, and that the `secure-mcp-sa` Service Account created in [Section 2.2](#22-option-b--google-cloud-secret-manager-gcp) has `roles/secretmanager.secretAccessor` on your secrets (plus `roles/datastore.user` when using Firestore).

Build and push the image using Cloud Build (if not already pushed in Section 6.2):

```bash
export PROJECT_ID="your-gcp-project-id"
export REGION="europe-west1"
export IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/secure-mcp-repo/secure-mcp:0.1.0"

gcloud artifacts repositories create secure-mcp-repo \
  --repository-format=docker \
  --location="${REGION}" \
  --project="${PROJECT_ID}" \
  --quiet

gcloud builds submit . \
  --tag="${IMAGE_URI}" \
  --project="${PROJECT_ID}" \
  --quiet
```

#### Step 2: Deploy Secure MCP to Cloud Run

Deploy with `--no-allow-unauthenticated` (requiring IAM / OIDC authentication at the Cloud Run ingress), attach the least-privilege `secure-mcp-sa` Service Account, and resolve `CLIENT_ID` & `CLIENT_SECRET` directly from Google Secret Manager:

```bash
gcloud run deploy secure-mcp \
  --image="${IMAGE_URI}" \
  --region="${REGION}" \
  --service-account="secure-mcp-sa@${PROJECT_ID}.iam.gserviceaccount.com" \
  --no-allow-unauthenticated \
  --port=8080 \
  --cpu=1 \
  --memory=512Mi \
  --min-instances=1 \
  --max-instances=10 \
  --set-env-vars="MCP_TRANSPORT=streamable-http,HOST=0.0.0.0,SECRET_MANAGER_PROVIDER=gcp,SECRET_PROJECT_ID=${PROJECT_ID},CLIENT_ID_SECRET=mcp-oauth-client-id,CLIENT_SECRET_SECRET=mcp-oauth-client-secret,REGISTRY_SOURCE=firestore,GOOGLE_CLOUD_PROJECT=${PROJECT_ID},FIRESTORE_COLLECTION=tools,API_BASE_URL=https://api.example.com,TOKEN_URL=https://auth.api.example.com/oauth2/token" \
  --set-secrets="AGENT_ADMIN_API_KEY=mcp-agent-admin-key:latest" \
  --project="${PROJECT_ID}" \
  --quiet
```

*(If connecting to private Cloud SQL PostgreSQL or Memorystore Redis/Valkey for `POSTGRES_DSN`, `RATE_LIMIT_CACHE_URL`, and `OBSERVABILITY_REDIS_URL`, attach Direct VPC egress via `--network=<VPC_NAME> --subnet=<SUBNET_NAME> --vpc-egress=private-ranges-only` and mount DSN/URL secrets via `--set-secrets`.)*

---

## 7. Onboarding a First Agent & Defining Agent Permissions

### 7.1 Configure the Agent Onboarding Policy (`agent_onboarding_config.json`)

Create `./agent_onboarding_config.json` to enforce which agent providers, organizations, roles, LLMs, IP ranges, and endpoints are allowed, and require valid agent tokens and approved permissions on tool calls:

```json
{
  "allowed_providers": ["google", "anthropic", "openai", "internal"],
  "allowed_organizations": ["FinTechCorp", "Skaleet"],
  "allowed_roles": ["treasury_assistant", "kyc_analyst"],
  "allowed_clients": ["secure-mcp-sdk", "agent-studio"],
  "allowed_llms": ["gemini-2.5-pro", "claude-sonnet-4"],
  "allowed_languages": ["python", "typescript"],
  "allowed_ip_ranges": ["127.0.0.1/32", "10.0.0.0/8"],
  "allowed_endpoints": [
    "get_account_balance",
    "create_sepa_transfer",
    "GET /v1/accounts/*",
    "POST /v1/transfers/sepa"
  ],
  "disallowed_endpoints": ["DELETE *"],
  "auto_approve_permissions": false,
  "auto_approve_permission_requests": false,
  "enforce_agent_permissions": true,
  "agent_registration": true,
  "require_agent_token": true,
  "require_ip_match": false,
  "protect_discovery_tools": false,
  "expose_mcp_tools": true,
  "admin_api_key_env": "AGENT_ADMIN_API_KEY"
}
```

### 7.2 Onboard Your First Agent (`POST /agents/onboard`)

Submit the agent's `agent_identity` metadata to `/agents/onboard`. When validated against `AgentOnboardingPolicy`, the server returns `agent_id` and a secret `agent_token` (`agtok_...`), and places requested `endpoints` in `pending_permissions` (unless `auto_approve_permissions: true`):

```bash
curl -sS -X POST "https://127.0.0.1:8000/agents/onboard" \
  --cacert ./certs/ca.crt \
  -H "Content-Type: application/json" \
  -d '{
    "agent_identity": {
      "agent_name": "treasury-bot-01",
      "agent_provider": "google",
      "agent_author_organization": "FinTechCorp",
      "agent_role": "treasury_assistant",
      "agent_client": "secure-mcp-sdk",
      "agent_ip_address": "127.0.0.1",
      "agent_primary_language": "python",
      "agent_llm": "gemini-2.5-pro",
      "endpoints": [
        "get_account_balance"
      ]
    }
  }'
```

Save the returned `agent_id` and `agent_token` into environment variables for the agent runtime:

```bash
export MCP_AGENT_ID="agent_..."
export MCP_AGENT_TOKEN="agtok_..."
```

### 7.3 Define & Manage Permissions for the Agent

Administrators authenticate with `X-Admin-API-Key: $AGENT_ADMIN_API_KEY` to inspect, approve, add, or revoke permissions:

```bash
# 1. Inspect current agent permissions (granted vs pending)
curl -sS "https://127.0.0.1:8000/agents/${MCP_AGENT_ID}/permissions" \
  --cacert ./certs/ca.crt

# 2. Approve the pending permissions requested during onboarding
curl -sS -X POST "https://127.0.0.1:8000/agents/${MCP_AGENT_ID}/permissions/approve" \
  --cacert ./certs/ca.crt \
  -H "X-Admin-API-Key: ${AGENT_ADMIN_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "permissions": ["get_account_balance"],
    "approved_by": "secops-admin",
    "note": "Approved read-only balance access"
  }'

# 3. Add additional tool or HTTP method+path permissions explicitly
curl -sS -X POST "https://127.0.0.1:8000/agents/${MCP_AGENT_ID}/permissions/add" \
  --cacert ./certs/ca.crt \
  -H "X-Admin-API-Key: ${AGENT_ADMIN_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "permissions": ["GET /v1/accounts/{accountId}/balance"],
    "added_by": "secops-admin"
  }'

# 4. (Agent side) Dynamically request a new permission at runtime
curl -sS -X POST "https://127.0.0.1:8000/agents/permissions/request" \
  --cacert ./certs/ca.crt \
  -H "Content-Type: application/json" \
  -d "{
    \"agent_id\": \"${MCP_AGENT_ID}\",
    \"agent_token\": \"${MCP_AGENT_TOKEN}\",
    \"permissions\": [\"create_sepa_transfer\"],
    \"reason\": \"Execute scheduled supplier payout\"
  }"

# 5. (Admin side) Approve or reject a runtime permission request
curl -sS -X POST "https://127.0.0.1:8000/agents/permissions/requests/${REQUEST_ID}/approve" \
  --cacert ./certs/ca.crt \
  -H "X-Admin-API-Key: ${AGENT_ADMIN_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"approved_by": "treasury-lead"}'

# Other administrative operations:
# - Grant wildcard access:  POST /agents/${MCP_AGENT_ID}/permissions/add-all
# - Remove specific access: POST /agents/${MCP_AGENT_ID}/permissions/remove  {"permissions": ["create_sepa_transfer"]}
# - Remove all access:      POST /agents/${MCP_AGENT_ID}/permissions/remove-all
# - Revoke agent entirely:  POST /agents/${MCP_AGENT_ID}/revoke              {"reason": "Decommissioned"}
```

---

## 8. Calling the MCP Server as an Authenticated Agent

Once onboarded and granted permissions, an agent authenticates (if Frontend Auth is enabled) and invokes MCP tools via `SecureMCPClient` (`../secure-mcp-client/mcp_client.py` or `fastmcp.Client`), passing `X-Agent-Id` and `X-Agent-Token` headers (plus `Authorization: Bearer <OIDC_OR_FRONTEND_TOKEN>` when required).

### 8.1 Python SDK (`SecureMCPClient`)

```python
import asyncio
import os
import httpx
from mcp_client import SecureMCPClient

MCP_BASE_URL = "https://127.0.0.1:8000"


async def run_agent_workflow() -> None:
    # 1. Authenticate user/session via Frontend Auth (when frontend_auth_config is enabled)
    async with httpx.AsyncClient(verify="./certs/ca.crt") as http:
        login_resp = await http.post(
            f"{MCP_BASE_URL}/auth/login",
            json={
                "method": "id_password",
                "id": "alice@company.example.com",
                "id_type": "email",
                "password": os.environ["USER_LOGIN_PASSWORD"],
            },
        )
        login_resp.raise_for_status()
        fe_session = login_resp.json()

    # 2. Connect to Secure MCP with Agent credentials + Frontend session token
    headers = {
        "X-Agent-Id": os.environ["MCP_AGENT_ID"],
        "X-Agent-Token": os.environ["MCP_AGENT_TOKEN"],
        "Authorization": f"Bearer {fe_session['access_token']}",
        "X-Session-Id": fe_session["session_id"],
    }

    async with SecureMCPClient(f"{MCP_BASE_URL}/mcp", headers=headers) as agent_mcp:
        await agent_mcp.ping()

        # Discover tools with selective field filtering (e.g., exposing only tool_id, name, input)
        read_tools = await agent_mcp.call_tool(
            "filter_tools",
            {
                "tags": "accounts,balance",
                "annotations": {"readOnlyHint": True},
                "fields": ["tool_id", "name", "description", "input"],
            },
        )
        print("Matching tools:", [t["name"] for t in read_tools["tools"]])

        # Option A: Execute a registered tool by tool_id directly (recommended - zero config exposure)
        id_result = await agent_mcp.call_tool(
            "call_from_tool_id",
            {
                "tool_id": "get_account_balance",
                "input_params": {"accountId": "acc_001"},
            },
        )
        if id_result.get("success"):
            print("Balance (via tool_id):", id_result.get("data"))

        # Option B: Execute a registered tool with gateway & observability context (via full or partial config)
        result = await agent_mcp.call_from_config(
            tool_name="get_account_balance",
            inputs={"accountId": "acc_001"},
            gateway_context={
                "session_id": fe_session["session_id"],
                "message_id": "msg_20261128_01",
                "unique_tool_call_id": "tc_20261128_0001",
            },
        )

        if result["success"]:
            print("Balance:", result["data"])
        else:
            # Structured error resolved from the tool's `errors` definition
            print(f"Tool error [{result.get('error_code')}]: {result.get('error_description')}")


asyncio.run(run_agent_workflow())
```

### 8.2 Calling Cloud Run with OIDC Service-to-Service Auth + Agent Headers

When Secure MCP is deployed on Cloud Run with `--no-allow-unauthenticated`, pass a Google-signed OIDC ID token in `Authorization: Bearer <OIDC_TOKEN>` and supply the Frontend Auth session (if also enabled) inside `frontend_auth`:

```bash
OIDC_TOKEN="$(gcloud auth print-identity-token)"

python3 ../secure-mcp-client/mcp_client.py \
  --url "https://secure-mcp-xxxxx-ew.a.run.app/mcp" \
  --header "Authorization:Bearer ${OIDC_TOKEN}" \
  --header "X-Agent-Id:${MCP_AGENT_ID}" \
  --header "X-Agent-Token:${MCP_AGENT_TOKEN}" \
  call-from-config \
  --tool-name get_account_balance \
  --inputs '{"accountId": "acc_001"}'
```

---

## 9. Querying & Exporting Observability

Every MCP tool call and server subsystem event (CPU, memory, lead time, throttling, rate limiting, cache/DB health, upstream ping failures, and resolved tool `error_code` / `error_message`) is recorded in a secret-redacted **isolated Observability Database** (`OBSERVABILITY_REDIS_URL` or in-memory).

### 9.1 HTTP Endpoints & MCP Resources

- **Tool Calls**: `GET /observability/tool-calls?agent_id=...&session_id=...&user_id=...&org_id=...&tool_call_id=...&date=2026-11-28&query=status_code:404`
- **System Health & Events**: `GET /observability/system?severity=error&category=rate_limiting`
- **Prometheus / OpenMetrics**: `GET /observability/metrics`
- **Platform Formatted Export**: `GET /observability/export?format=<kibana|grafana|elastic_search|splunk|phoenix|prometheus>`
- **Subsystem & Upstream Ping Probe**: `POST /observability/ping` with `{"url": "https://api.example.com/health"}`
- **MCP Resources**: `observability://tool-calls` and `observability://system`

### 9.2 Querying & Pushing Telemetry with `ObservabilityClient` (`observability_client.py`)

```python
from observability_client import ObservabilityClient

obs = ObservabilityClient(
    server_url="https://127.0.0.1:8000",
    ca_cert="./certs/ca.crt",
)

# 1. Filter recorded tool calls by agent_id, org_id, session_id, tool_call_id, date, or query
calls = obs.get_tool_calls_sync(
    org_id="FinTechCorp",
    agent_id=os.environ["MCP_AGENT_ID"],
    date="2026-11-28",
)
for call in calls:
    print(
        call["unique_tool_call_id"],
        call["tool_name"],
        call["status_code"],
        call["lead_time_ms"],
        call.get("error_code"),
    )

# 2. Inspect live server memory, CPU, gateway queues, cache & DB status
sys_health = obs.get_system_observability_sync()
print(sys_health["server_status"])

# 3. Export or push directly to Kibana, Grafana (Loki/Prometheus), Elasticsearch, Splunk HEC, or Arize Phoenix
phoenix_spans = obs.get_observability_sync(platform="phoenix", agent_id=os.environ["MCP_AGENT_ID"])

obs.push_to_sync(
    "splunk",
    "https://splunk.corp.internal:8088/services/collector",
    api_key=os.environ["SPLUNK_HEC_TOKEN"],
    org_id="FinTechCorp",
)

obs.push_to_sync(
    "elastic_search",
    "https://elastic.corp.internal:9200/mcp-telemetry/_bulk",
    api_key=os.environ["ELASTIC_API_KEY"],
)

obs.push_to_sync(
    "grafana",
    "https://loki.corp.internal:3100/loki/api/v1/push",
    api_key=os.environ["GRAFANA_LOKI_TOKEN"],
)
```

Or query observability from the CLI:

```bash
PYTHONPATH=src .venv/bin/python src/observability_client.py \
  --url "https://127.0.0.1:8000" \
  --ca-cert ./certs/ca.crt \
  --agent-id "${MCP_AGENT_ID}" \
  --format json
```

---

## 10. Policy Framework, Multi-Backend Store, Server-Side HITL & SSRF Protection

Secure MCP incorporates a modular policy framework, dedicated persistence store, and Human-in-the-Loop execution engine to govern tool calls before requests reach upstream APIs.

### 10.1 Subsystem Architecture & Separation of Concerns

The policy and governance capabilities are divided into four dedicated modules:

1. **`src/policy.py` (Data Structures & Models)**:
   - `Policy`: Abstract base policy representation.
   - `GlobalPolicy`: Server-wide defaults (`require_auth`, `registry_only`, `disable_call_api`, `default_hitl_timeout`).
   - `ToolPolicy`: Tool-specific overrides (`require_auth`, `approval_required`, `hitl_config`, `dynamic_triggers`).
   - `HITLConfig`: Configuration for Human-in-the-Loop approvals (`approvers`, `timeout_seconds`, `auto_reject_on_timeout`, `escalation_channel`).
   - `PolicyBehavior`: Precedence and override rules (`allow_tool_override`, `locked_fields`, `precedence_mode`).
   - `PolicyDecision`: Evaluation outcome (`allowed`, `reason`, `requires_hitl`, `hitl_config`).

2. **`src/policy_store.py` (Multi-Backend Persistence)**:
   - Decoupled from evaluation logic; manages persistence across backends:
     - `InMemoryPolicyStore`: Default lightweight store for testing and single-node setups.
     - `RedisPolicyStore` / Valkey: High-throughput distributed key-value policy storage.
     - `PostgresPolicyStore`: Relational storage with JSONB columns.
     - `MongoPolicyStore`: Document-based collection storage.
     - `FirestorePolicyStore`: Cloud-native NoSQL document store.
   - Supports exporting and importing entire policy bundles in **YAML** (`.yaml`, `.yml`) and **JSON** (`.json`).

3. **`src/hitl.py` (Human-in-the-Loop Execution Engine)**:
   - `ApprovalRecord`: Structured record capturing `approval_id`, `tool_name`, sanitized `inputs`, execution `context` (`agent_id`, `user_id`, `session_id`, `client_ip`), timestamps, and current `status`.
   - `ApprovalStatus`: Enum tracking lifecycle: `PENDING`, `APPROVED`, `REJECTED`, `EXPIRED`.
   - `HITLManager`: Thread-safe approval queue manager handling creation, lookup, approval, rejection, timeout evaluation, and batch decisions.

4. **`src/policy_manager.py` (Coordination & Enforcement)**:
   - Coordinates the active `PolicyStore` and `HITLManager`.
   - Resolves precedence between `GlobalPolicy` and `ToolPolicy`.
   - Evaluates pre-flight policy rules on inbound `call_api` and `call_from_config`.
   - Intercepts calls requiring approval, returning `approval_required` payloads with unique `approval_id` references.

### 10.2 Policy Precedence & Superseding Modes

When evaluating policies, `PolicyManager` reconciles global rules with per-tool overrides using one of three configurable precedence strategies:

- **`global_locked`**: Global security policies always override and take precedence over individual tool settings. Any tool attempt to relax a global requirement (e.g., bypassing auth or registry-only) is rejected.
- **`tool_preferred`**: Explicit tool policies override corresponding global policy defaults. Useful when specific trusted internal tools have customized auth or approval rules.
- **`most_restrictive`**: Strict union—if either global policy or tool policy requires auth or HITL approval, the gate is enforced.

Precedence can be inspected and updated at runtime via `GET /policies/precedence` and `POST /policies/precedence`.

### 10.3 HTTP REST API for Policies and Approvals

Secure MCP exposes REST endpoints for policy administration and HITL governance:

#### Policy Management Endpoints
- `GET /policies`: Retrieve active policy configuration, global policy, tool policies, and precedence strategy.
- `GET /policies/global`: Retrieve the active `GlobalPolicy`.
- `POST /policies/global`: Update the `GlobalPolicy` (JSON or YAML body).
- `GET /policies/tools`: List all registered `ToolPolicy` definitions.
- `GET /policies/tools/{tool_name}`: Retrieve the policy for a specific tool.
- `POST /policies/tools/{tool_name}`: Create or update a tool-specific policy.
- `DELETE /policies/tools/{tool_name}`: Delete a tool policy (falls back to global policy).
- `GET /policies/precedence`: Get current precedence mode (`global_locked`, `tool_preferred`, `most_restrictive`).
- `POST /policies/precedence`: Set precedence mode (`{"precedence": "tool_preferred"}`).
- `GET /policies/bundle`: Export the full policy bundle (global policy + all tool policies + precedence).
- `POST /policies/apply`: Import and apply a multi-policy bundle from JSON or YAML payload.

#### Human-in-the-Loop Approval Endpoints
- `GET /approvals`: List approval records (supports filtering by `?status=pending|approved|rejected|expired`).
- `GET /approvals/{approval_id}`: Retrieve detailed context and inputs for a pending approval.
- `POST /approvals/{approval_id}/approve`: Approve a gated tool execution (`{"comment": "...", "reviewer": "..."}`).
- `POST /approvals/{approval_id}/reject`: Reject a gated tool execution (`{"reason": "...", "reviewer": "..."}`).
- `POST /approvals/batch`: Process batch decisions from a JSON or YAML file (`{"decisions": [{"approval_id": "...", "decision": "approve"}]}`).

### 10.4 Universal YAML & JSON Configuration Support

Every configuration subsystem within Secure MCP natively accepts both **JSON** and **YAML** formats:

- `server_config.yaml` / `server_config.json`: Server-wide settings, ports, secret managers, and database URLs.
- `tools.yaml` / `tools.json` / directory of `.yaml` and `.json` files: Declarative tool catalog.
- `gateway_config.yaml` / `gateway_config.json`: Throttling, rate-limiting, and idempotency rules across 5 scopes.
- `frontend_auth_config.yaml` / `frontend_auth_config.json`: Third-party IdP facades, PKCE, and password policies.
- `agent_onboarding_config.yaml` / `agent_onboarding_config.json`: Agent identity onboarding rules and permissions.
- `policy_bundle.yaml` / `policy_bundle.json`: Multi-policy bundles and precedence rules.
- `decisions.yaml` / `decisions.json`: HITL batch approval decisions.

### 10.5 Server-Side Human-in-the-Loop (HITL) Gate Execution

When an agent invokes a tool that requires human approval (`requireHITLHint: true` or write operation under HITL policy):

1. The server intercepts execution and returns:
   ```json
   {
     "status": "approval_required",
     "approval_id": "appr_9a8b7c6d5e4f3a2b",
     "tool_name": "create_transfer",
     "message": "Tool execution requires human approval before proceeding."
   }
   ```
2. The approval request is tracked in `HITLManager`.
3. An authorized reviewer inspects and approves the request:
   ```bash
   curl -X POST http://127.0.0.1:8000/approvals/appr_9a8b7c6d5e4f3a2b/approve \
     -H "Content-Type: application/json" \
     -d '{"comment": "Verified transaction", "reviewer": "ops_lead@corp"}'
   ```
   Or via the CLI in `secure-mcp-client`:
   ```bash
   secure-mcp approvals approve appr_9a8b7c6d5e4f3a2b --comment "Verified transaction" --reviewer "ops_lead@corp"
   ```
4. Once approved, the agent re-dispatches the call, which resolves successfully.

### 10.6 Strict SSRF Protection

`ProxyService` (`src/generic_proxy.py`) enforces strict validation against Server-Side Request Forgery before dispatching outbound HTTP requests:

- **Blocked targets by default**:
  - Private IP subnets (RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
  - Loopback addresses (`127.0.0.0/8`, `::1`)
  - Cloud metadata endpoints (AWS, GCP, Azure: `169.254.169.254`)
  - Current network broadcast / link-local (`0.0.0.0/8`, `100.64.0.0/10`, `198.18.0.0/15`, IPv6 equivalents)
  - Forbidden DNS suffixes (`.internal`, `.local`, `.localhost`)
- **HTTP Redirect Validation**: Redirect targets (`301`, `302`, `307`, `308`) are dynamically validated before following, preventing open redirect SSRF attacks.
- **Configurable Opt-In**: In development or container-internal environments where local networking is required, pass `--allow-internal-ips` (or set `ALLOW_INTERNAL_IPS=true`). Specific trusted upstream hostnames can be whitelisted via `--allowed-hosts api.example.com,internal-service.corp`.

---

### 10.7 Granular Tool Visibility, Zero Secret Leakage & Safe Execution

To defend against Prompt Injection, Context Poisoning, and unintentional data/secret exfiltration by autonomous LLM agents, Secure MCP provides strict controls over tool metadata exposure and execution:

1. **Agent Registration Pre-Flight Enforcement (`agent_registration`)**:
   - When `agent_registration` is active (`--agent-registration` or `agent_registration: true`), all endpoint execution routes (`call_api`, `call_from_config`, `call_from_tool_id`) require the caller to present a validated, onboarded `agent_id` with approved permissions before any connection or proxying occurs. Anonymous requests are blocked with HTTP 403 `agent_not_onboarded`.
   - When deactivated (`--no-agent-registration` or `agent_registration: false`), open or direct proxying without prior registration is allowed.

2. **Configurable Tool Display Filtering**:
   - Operators can restrict which tool attributes are exposed across `list_tools`, `filter_tools`, and `search_tools`:
     - **Server-level**: `--tool-display-fields="tool_id,name,description,input"` (or `tool_display_fields` in `server_config.json`).
     - **Tool-level**: `"display_fields": ["tool_id", "name", "input"]` on individual tool definitions.
     - **Request-level**: Agents can pass `"fields": ["tool_id", "name"]` to request only needed properties.

3. **Guaranteed Zero Secret Leakage**:
   - Even if requested in display fields, sensitive operational fields (`connection.api_key`, `connection.api_secret`, passwords, tokens, auth headers, and client secrets) are **unconditionally stripped** from discovery responses via `_format_tool_entry`.
   - Upstream credentials remain strictly server-side inside `BackendAuthManager`, `SecretManager` (Vault/GCP), or the protected `ToolRegistry`.

4. **Safe Partial Config Hydration (`allow_partial_config`)**:
   - When `allow_partial_config: true` (or `--allow-partial-config`), agents need only supply high-level parameters and a `tool_id` / `name` to `call_from_config`.
   - The server dynamically locates the registered tool and hydrates missing backend details (`url`, `method`, `headers`, and backend credentials) before executing the request.
   - If disabled (`allow_partial_config: false`), incomplete configs are rejected with HTTP 400 `partial_config_disabled` to prevent configuration tampering.

5. **Direct Tool Invocation by ID (`call_from_tool_id`)**:
   - Provides a dedicated tool enabling execution purely by `tool_id` without transporting configuration objects back and forth across the LLM context window.
   - Completely isolates internal endpoint topology and headers from model reasoning prompts.
