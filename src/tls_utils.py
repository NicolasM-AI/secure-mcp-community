"""
Shared TLS / HTTPS Configuration & Connection Utilities (`tls_utils.py`).

Provides consistent TLS 1.2+ verification, custom CA bundle loading, optional mTLS
client certificate presentation, and TLS-aware connection URL enrichment across:
- Inbound FastMCP HTTP/SSE server (`uvicorn` SSL config)
- Outbound HTTPS clients (`ProxyService`, `OAuth2TokenManager`, `FrontendAuthFacade`,
  `VaultSecretManager`, `ObservabilityManager`, `ObservabilityClient`)
- Backing datastores (`ObservabilityDatabase` Redis/Valkey, `MCPGateway` Redis/Valkey,
  `ToolRegistry` PostgreSQL, MongoDB, and Redis)
"""

from __future__ import annotations

import os
import ssl
from typing import Any, Dict, Optional, Tuple, Union
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


def _env_truthy(val: Optional[str]) -> bool:
    if val is None:
        return False
    return val.strip().lower() in ("1", "true", "yes", "on")


def resolve_ca_certs_path(explicit_ca_certs: Optional[str] = None) -> Optional[str]:
    """Resolves a custom CA bundle path from explicit input or standard environment variables."""
    for candidate in (
        explicit_ca_certs,
        os.getenv("TLS_CA_CERTS"),
        os.getenv("SSL_CERT_FILE"),
        os.getenv("REQUESTS_CA_BUNDLE"),
        os.getenv("VAULT_CACERT"),
    ):
        if candidate and str(candidate).strip():
            return str(candidate).strip()
    return None


def resolve_client_cert_pair(
    certfile: Optional[str] = None,
    keyfile: Optional[str] = None,
) -> Optional[Tuple[str, str]]:
    """Resolves an optional mTLS client `(certfile, keyfile)` pair."""
    eff_cert = certfile or os.getenv("TLS_CLIENT_CERT")
    eff_key = keyfile or os.getenv("TLS_CLIENT_KEY")
    if eff_cert and eff_key:
        return str(eff_cert).strip(), str(eff_key).strip()
    return None


def build_ssl_context(
    *,
    ca_certs: Optional[str] = None,
    client_cert: Optional[str] = None,
    client_key: Optional[str] = None,
    verify: Optional[bool] = None,
) -> ssl.SSLContext:
    """Builds a TLS 1.2+ `ssl.SSLContext` for outbound HTTPS or TLS socket connections."""
    skip_verify = (verify is False) or (
        verify is None and _env_truthy(os.getenv("TLS_SKIP_VERIFY"))
    )
    resolved_ca = resolve_ca_certs_path(ca_certs)

    if skip_verify:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx = ssl.create_default_context(
            purpose=ssl.Purpose.SERVER_AUTH,
            cafile=resolved_ca if resolved_ca and os.path.exists(resolved_ca) else None,
        )
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    cert_pair = resolve_client_cert_pair(client_cert, client_key)
    if cert_pair and os.path.exists(cert_pair[0]) and os.path.exists(cert_pair[1]):
        ctx.load_cert_chain(certfile=cert_pair[0], keyfile=cert_pair[1])

    return ctx


def resolve_httpx_verify(
    explicit_verify: Optional[Union[bool, str, ssl.SSLContext]] = None,
    *,
    ca_certs: Optional[str] = None,
    client_cert: Optional[str] = None,
    client_key: Optional[str] = None,
) -> Union[bool, str, ssl.SSLContext]:
    """
    Returns an `httpx`-compatible `verify` parameter (`bool` or `ssl.SSLContext`)
    honoring `TLS_CA_CERTS`, `SSL_CERT_FILE`, `TLS_CLIENT_CERT`/`TLS_CLIENT_KEY`,
    and `TLS_SKIP_VERIFY`.
    """
    if isinstance(explicit_verify, ssl.SSLContext):
        return explicit_verify
    if isinstance(explicit_verify, str) and explicit_verify.strip():
        return build_ssl_context(
            ca_certs=explicit_verify.strip(),
            client_cert=client_cert,
            client_key=client_key,
            verify=True,
        )
    if explicit_verify is False or (
        explicit_verify is None and _env_truthy(os.getenv("TLS_SKIP_VERIFY"))
    ):
        return False

    resolved_ca = resolve_ca_certs_path(ca_certs)
    cert_pair = resolve_client_cert_pair(client_cert, client_key)
    if (resolved_ca and os.path.exists(resolved_ca)) or (
        cert_pair and os.path.exists(cert_pair[0]) and os.path.exists(cert_pair[1])
    ):
        return build_ssl_context(
            ca_certs=resolved_ca,
            client_cert=client_cert,
            client_key=client_key,
            verify=True,
        )
    return True if explicit_verify is None else bool(explicit_verify)


def _merge_url_query_params(url: str, defaults: Dict[str, str]) -> str:
    parsed = urlparse(url)
    existing = dict(parse_qsl(parsed.query, keep_blank_values=True))
    changed = False
    for k, v in defaults.items():
        if v and k not in existing:
            existing[k] = v
            changed = True
    if not changed:
        return url
    return urlunparse(parsed._replace(query=urlencode(existing)))


def enrich_redis_tls_url(
    url: str,
    *,
    ca_certs: Optional[str] = None,
    client_cert: Optional[str] = None,
    client_key: Optional[str] = None,
    cert_reqs: Optional[str] = None,
) -> str:
    """
    Normalizes `valkey(s)://` to `redis(s)://` and enriches `rediss://` URLs with
    `ssl_ca_certs`, `ssl_certfile`, `ssl_keyfile`, and `ssl_cert_reqs` when configured.
    """
    trimmed = url.strip()
    lower = trimmed.lower()
    if lower.startswith("valkeys://"):
        trimmed = "rediss://" + trimmed[len("valkeys://") :]
    elif lower.startswith("valkey://"):
        trimmed = "redis://" + trimmed[len("valkey://") :]

    if not trimmed.lower().startswith("rediss://"):
        return trimmed

    skip_verify = _env_truthy(os.getenv("TLS_SKIP_VERIFY"))
    resolved_ca = resolve_ca_certs_path(ca_certs)
    cert_pair = resolve_client_cert_pair(client_cert, client_key)

    extra_qp: Dict[str, str] = {}
    if skip_verify:
        extra_qp["ssl_cert_reqs"] = "none"
    else:
        eff_reqs = cert_reqs or os.getenv("TLS_CERT_REQS") or ("required" if resolved_ca else "")
        if eff_reqs:
            extra_qp["ssl_cert_reqs"] = eff_reqs
        if resolved_ca:
            extra_qp["ssl_ca_certs"] = resolved_ca

    if cert_pair:
        extra_qp["ssl_certfile"] = cert_pair[0]
        extra_qp["ssl_keyfile"] = cert_pair[1]

    return _merge_url_query_params(trimmed, extra_qp)


def enrich_postgres_tls_dsn(
    dsn: str,
    *,
    ca_certs: Optional[str] = None,
    client_cert: Optional[str] = None,
    client_key: Optional[str] = None,
) -> str:
    """Enriches a `postgresql://` DSN with `sslmode` and `sslrootcert` when TLS CA is configured."""
    trimmed = dsn.strip()
    if not trimmed.lower().startswith(("postgres://", "postgresql://")):
        return trimmed

    resolved_ca = resolve_ca_certs_path(ca_certs) or os.getenv("PGSSLROOTCERT")
    cert_pair = resolve_client_cert_pair(client_cert, client_key)
    skip_verify = _env_truthy(os.getenv("TLS_SKIP_VERIFY"))

    extra_qp: Dict[str, str] = {}
    if resolved_ca:
        extra_qp["sslmode"] = "require" if skip_verify else (os.getenv("PGSSLMODE") or "verify-full")
        extra_qp["sslrootcert"] = resolved_ca
    elif os.getenv("PGSSLMODE"):
        extra_qp["sslmode"] = str(os.getenv("PGSSLMODE"))

    if cert_pair:
        extra_qp["sslcert"] = cert_pair[0]
        extra_qp["sslkey"] = cert_pair[1]

    if not extra_qp:
        return trimmed

    if "?" in trimmed:
        base, qstr = trimmed.split("?", 1)
        existing = dict(parse_qsl(qstr, keep_blank_values=True))
    else:
        base, qstr = trimmed, ""
        existing = {}

    changed = False
    for k, v in extra_qp.items():
        if v and k not in existing:
            existing[k] = v
            changed = True

    if not changed:
        return trimmed
    return base + "?" + urlencode(existing)


def enrich_mongo_tls_uri(
    uri: str,
    *,
    ca_certs: Optional[str] = None,
    client_cert_key_pem: Optional[str] = None,
) -> str:
    """Enriches a `mongodb://` URI with `tls=true` and `tlsCAFile` when TLS CA is configured."""
    trimmed = uri.strip()
    if not trimmed.lower().startswith("mongodb://"):
        return trimmed

    parsed = urlparse(trimmed)
    existing = dict(parse_qsl(parsed.query, keep_blank_values=True))
    if "tls" in existing or "ssl" in existing:
        return trimmed

    resolved_ca = resolve_ca_certs_path(ca_certs)
    if not resolved_ca:
        return trimmed

    extra_qp: Dict[str, str] = {
        "tls": "true",
        "tlsCAFile": resolved_ca,
    }
    if _env_truthy(os.getenv("TLS_SKIP_VERIFY")):
        extra_qp["tlsAllowInvalidCertificates"] = "true"
    if client_cert_key_pem:
        extra_qp["tlsCertificateKeyFile"] = client_cert_key_pem

    # Ensure path is at least "/" before query params so MongoDB URI parser accepts options cleanly
    if not parsed.path:
        parsed = parsed._replace(path="/")
        trimmed = urlunparse(parsed)

    return _merge_url_query_params(trimmed, extra_qp)
