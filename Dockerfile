# syntax=docker/dockerfile:1
# check=skip=SecretsUsedInArgOrEnv

# Use the official lightweight Python 3.13 image
FROM python:3.13-slim

# Install CA certificates for outbound TLS 1.2+ (OAuth2, Vault, GCP Secret Manager, HTTPS APIs)
# and create an unprivileged runtime user upfront to avoid recursive chown layer duplication.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 mcp \
    && useradd --system --uid 10001 --gid mcp --home-dir /app --shell /usr/sbin/nologin mcp \
    && mkdir -p /app \
    && chown mcp:mcp /app

# Install uv
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

WORKDIR /app

# Install project dependencies into /app/.venv before copying source code for layer caching.
# Supports optional BuildKit secret mounts (e.g. --secret id=netrc,target=/root/.netrc) without persisting them.
COPY --chown=mcp:mcp pyproject.toml ./
RUN uv sync --no-dev --no-install-project --no-cache --compile-bytecode \
    && uv pip install --no-cache --compile-bytecode \
        "httpx[http2]>=0.27.0" \
        "google-cloud-secret-manager>=2.20.0" \
        "google-cloud-firestore>=2.16.0"

# Copy server source and project metadata
COPY --chown=mcp:mcp src/ ./src/
COPY --chown=mcp:mcp LICENSE README.md ./

# ---------------------------------------------------------------------------
# Build-time configuration & secret-reference flags (`docker build --build-arg ...`)
#
# SECURITY INVARIANT (Zero Clear-Text Secrets):
# Only pass secret NAMES / IDs, env-var references, and non-sensitive server settings
# via `--build-arg`. Never pass raw secret values (e.g. CLIENT_SECRET, VAULT_TOKEN,
# database passwords, or private keys) at build time, as Docker records `ARG` values
# in image metadata/history. Inject actual secret values at runtime via
# `docker run -e` / `--env-file` or mounted secret files (e.g. `/run/secrets/*`).
# ---------------------------------------------------------------------------
ARG SECRET_MANAGER_PROVIDER=""
ARG SECRET_MANAGER_KEY=""
ARG SECRET_PROJECT_ID=""
ARG CLIENT_ID_SECRET=""
ARG CLIENT_SECRET_SECRET=""
ARG VAULT_ADDR=""
ARG VAULT_MOUNT_POINT=""
ARG VAULT_NAMESPACE=""

ARG SERVER_CONFIG=""
ARG TOKEN_URL=""
ARG API_BASE_URL=""
ARG SCOPE=""
ARG MOCK_MODE=""
ARG REGISTRY_SOURCE=""
ARG TOOLS_PATH=""
ARG GATEWAY_CONFIG=""
ARG FRONTEND_AUTH_CONFIG=""
ARG AGENT_ONBOARDING_CONFIG=""
ARG SCHEMA_CONTROL_ENABLED=""
ARG OBSERVABILITY_ENABLED=""

ARG MCP_TRANSPORT="streamable-http"
ARG HOST="0.0.0.0"
ARG PORT="8000"
ARG TLS_CERTFILE=""
ARG TLS_KEYFILE=""
ARG TLS_CA_CERTS=""
ARG TLS_CLIENT_AUTH=""

# Guard against accidentally passing a raw Vault token or PEM key in SECRET_MANAGER_KEY at build time
RUN case "${SECRET_MANAGER_KEY}" in \
      hvs.*|s.*|*BEGIN\ *PRIVATE\ KEY*) \
        echo "ERROR: SECRET_MANAGER_KEY must be an environment variable name (e.g. VAULT_TOKEN), never a raw secret." >&2; \
        exit 1 ;; \
    esac

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app/src \
    PATH="/app/.venv/bin:${PATH}" \
    SECRET_MANAGER_PROVIDER="${SECRET_MANAGER_PROVIDER}" \
    SECRET_MANAGER_KEY="${SECRET_MANAGER_KEY}" \
    SECRET_PROJECT_ID="${SECRET_PROJECT_ID}" \
    CLIENT_ID_SECRET="${CLIENT_ID_SECRET}" \
    CLIENT_SECRET_SECRET="${CLIENT_SECRET_SECRET}" \
    VAULT_ADDR="${VAULT_ADDR}" \
    VAULT_MOUNT_POINT="${VAULT_MOUNT_POINT}" \
    VAULT_NAMESPACE="${VAULT_NAMESPACE}" \
    SERVER_CONFIG="${SERVER_CONFIG}" \
    TOKEN_URL="${TOKEN_URL}" \
    API_BASE_URL="${API_BASE_URL}" \
    SCOPE="${SCOPE}" \
    MOCK_MODE="${MOCK_MODE}" \
    REGISTRY_SOURCE="${REGISTRY_SOURCE}" \
    TOOLS_PATH="${TOOLS_PATH}" \
    GATEWAY_CONFIG="${GATEWAY_CONFIG}" \
    FRONTEND_AUTH_CONFIG="${FRONTEND_AUTH_CONFIG}" \
    AGENT_ONBOARDING_CONFIG="${AGENT_ONBOARDING_CONFIG}" \
    SCHEMA_CONTROL_ENABLED="${SCHEMA_CONTROL_ENABLED}" \
    OBSERVABILITY_ENABLED="${OBSERVABILITY_ENABLED}" \
    MCP_TRANSPORT="${MCP_TRANSPORT}" \
    HOST="${HOST}" \
    PORT="${PORT}" \
    TLS_CERTFILE="${TLS_CERTFILE}" \
    TLS_KEYFILE="${TLS_KEYFILE}" \
    TLS_CA_CERTS="${TLS_CA_CERTS}" \
    TLS_CLIENT_AUTH="${TLS_CLIENT_AUTH}"

USER mcp

EXPOSE ${PORT}

# Run the Secure MCP server; any extra CLI flags passed to `docker run` are forwarded to src/server.py
ENTRYPOINT ["/app/.venv/bin/python", "src/server.py"]
CMD []
