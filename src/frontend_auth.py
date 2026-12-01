"""
Frontend Authentication Facade (`frontend_auth.py`).

Serves as a unified facade in front of third-party authentication providers
(for example, a company's own authentication server exposing both OAuth2 endpoints
and direct ID + password login endpoints, or enterprise OIDC/OAuth2 providers).

Works with `FrontendAuthConfigManager` (`frontend_auth_config.py`) so callers and
the MCP server (`server.py`) can connect to the third-party authentication provider
of their choice when making MCP tool calls.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import logging
import os
import secrets
import time
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
from urllib.parse import urlencode

import httpx

try:
    from frontend_auth_config import (
        EndpointConfig,
        FrontendAuthConfigManager,
        FrontendAuthMethod,
        IdValidationResult,
        OAuthGrantType,
        PasswordValidationResult,
        ProviderAuthConfig,
        TokenVerificationStrategy,
        normalize_auth_method,
        normalize_grant_type,
        normalize_token_verification,
    )
except ImportError:
    from .frontend_auth_config import (
        EndpointConfig,
        FrontendAuthConfigManager,
        FrontendAuthMethod,
        IdValidationResult,
        OAuthGrantType,
        PasswordValidationResult,
        ProviderAuthConfig,
        TokenVerificationStrategy,
        normalize_auth_method,
        normalize_grant_type,
        normalize_token_verification,
    )

logger = logging.getLogger("secure-mcp.frontend_auth")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class FrontendAuthError(Exception):
    """Base error raised by the frontend authentication facade."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 401,
        error_code: str = "authentication_error",
        provider_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.provider_id = provider_id
        self.details: Dict[str, Any] = details or {}

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "status_code": self.status_code,
            "http_code": self.status_code,
            "error": self.message,
            "error_code": self.error_code,
            "success": False,
        }
        if self.provider_id:
            payload["provider_id"] = self.provider_id
        if self.details:
            payload["auth_details"] = self.details
        return payload


class FrontendAuthValidationError(FrontendAuthError):
    """Raised when an ID or password fails policy validation before authentication."""

    def __init__(
        self,
        message: str,
        *,
        provider_id: Optional[str] = None,
        id_validation: Optional[IdValidationResult] = None,
        password_validation: Optional[PasswordValidationResult] = None,
    ) -> None:
        details: Dict[str, Any] = {}
        if id_validation is not None:
            details["id_validation"] = id_validation.to_dict()
        if password_validation is not None:
            details["password_validation"] = password_validation.to_dict()
        super().__init__(
            message,
            status_code=400,
            error_code="invalid_credentials_format",
            provider_id=provider_id,
            details=details,
        )
        self.id_validation = id_validation
        self.password_validation = password_validation


class FrontendAuthenticationFailedError(FrontendAuthError):
    """Raised when authentication or token verification against the provider fails."""

    def __init__(
        self,
        message: str,
        *,
        provider_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message,
            status_code=401,
            error_code="unauthorized",
            provider_id=provider_id,
            details=details,
        )


# ---------------------------------------------------------------------------
# Session & OAuth State Models
# ---------------------------------------------------------------------------


@dataclass
class PendingOAuthAuthorization:
    """Tracks an initiated OAuth2 Authorization Code (+ optional PKCE) flow."""

    state: str
    provider_id: str
    authorization_url: str
    redirect_uri: str
    scopes: List[str]
    code_verifier: Optional[str] = None
    code_challenge: Optional[str] = None
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + 600.0)

    @property
    def is_expired(self) -> bool:
        return time.time() >= self.expires_at


@dataclass
class AuthSession:
    """Represents an authenticated frontend user/client session with a third-party provider."""

    session_id: str
    provider_id: str
    method: str
    user_id: str
    access_token: str
    refresh_token: Optional[str] = None
    token_type: str = "Bearer"
    id_type: Optional[str] = None
    scopes: List[str] = field(default_factory=list)
    user_info: Dict[str, Any] = field(default_factory=dict)
    workflow_trace: List[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + 3600.0)

    def is_expired(self, buffer_seconds: float = 0.0) -> bool:
        return (self.expires_at - time.time()) <= buffer_seconds

    @property
    def remaining_seconds(self) -> float:
        return max(0.0, self.expires_at - time.time())

    def to_dict(self, *, include_tokens: bool = False) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "session_id": self.session_id,
            "provider_id": self.provider_id,
            "method": self.method,
            "user_id": self.user_id,
            "token_type": self.token_type,
            "expires_at": self.expires_at,
            "remaining_seconds": round(self.remaining_seconds, 2),
            "scopes": list(self.scopes),
            "workflow_trace": list(self.workflow_trace),
        }
        if self.id_type:
            out["id_type"] = self.id_type
        if self.user_info:
            out["user_info"] = dict(self.user_info)
        if include_tokens:
            out["access_token"] = self.access_token
            if self.refresh_token:
                out["refresh_token"] = self.refresh_token
        return out


# ---------------------------------------------------------------------------
# Helpers (PKCE, JSON path extraction, MCP runtime context inspection)
# ---------------------------------------------------------------------------


def generate_pkce_pair() -> Tuple[str, str]:
    """Generates an RFC 7636 PKCE `(code_verifier, S256 code_challenge)` pair."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _extract_by_path(data: Dict[str, Any], path: str) -> Any:
    """Extracts a value from a nested dictionary using dot-separated keys."""
    current: Any = data
    for segment in path.split("."):
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        else:
            return None
    return current


def _extract_incoming_mcp_auth_headers() -> Dict[str, str]:
    """
    Extracts HTTP headers from the active FastMCP / low-level MCP request context
    when running over Streamable HTTP or SSE. Returns lowercase header keys.
    """
    http_req: Any = None
    try:
        from mcp.server.lowlevel.server import request_ctx

        ctx = request_ctx.get()
        http_req = getattr(ctx, "request", None) if ctx is not None else None
    except Exception:
        http_req = None

    if http_req is None:
        try:
            from fastmcp.server.dependencies import get_http_request

            http_req = get_http_request()
        except Exception:
            http_req = None

    if http_req is None:
        return {}

    raw_headers = getattr(http_req, "headers", None) or {}
    return {str(k).lower(): str(v) for k, v in raw_headers.items()}


# ---------------------------------------------------------------------------
# FrontendAuthFacade
# ---------------------------------------------------------------------------


class FrontendAuthFacade:
    """
    Facade over third-party authentication providers configured via `FrontendAuthConfigManager`.

    Supports:
    - OAuth2 Authorization Code (+ PKCE `S256`), Client Credentials, Password (ROPC),
      Device Code, and Refresh Token workflows.
    - Direct ID + Password authentication with pre-flight ID type validation (`email`,
      `phone`, `username`, `uuid`, `employee_id`, `numeric_id`, or custom regex) and
      password policy enforcement (length, capital, lowercase, numbers, special characters).
    - Bearer token verification via session cache, RFC 7662 token introspection, or
      OIDC/OAuth2 `userinfo` endpoints.
    - Seamless session caching, automatic token refresh, and per-tool-call enforcement
      for MCP servers and clients.
    """

    def __init__(
        self,
        config: Union[str, os.PathLike, Dict[str, Any], FrontendAuthConfigManager],
        *,
        default_provider: Optional[str] = None,
        on_auth_event: Optional[Callable[[str, Dict[str, Any]], None]] = None,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self.config_manager = (
            config
            if isinstance(config, FrontendAuthConfigManager)
            else FrontendAuthConfigManager(config, default_provider=default_provider)
        )
        if default_provider is not None:
            self.config_manager.select_provider(default_provider)

        self.on_auth_event = on_auth_event
        self._external_client = http_client
        self._managed_client: Optional[httpx.AsyncClient] = None
        self._managed_client_loop: Optional[asyncio.AbstractEventLoop] = None

        self._lock = asyncio.Lock()
        self._sessions_by_id: Dict[str, AuthSession] = {}
        self._sessions_by_token: Dict[str, AuthSession] = {}
        self._credential_cache: Dict[str, str] = {}  # HMAC digest -> session_id
        self._pending_oauth: Dict[str, PendingOAuthAuthorization] = {}
        self._hmac_secret = secrets.token_bytes(32)
        self._auth_count: int = 0

    @property
    def auth_count(self) -> int:
        """Total number of third-party token/login exchanges performed."""
        return self._auth_count

    def _emit_event(self, event_type: str, payload: Dict[str, Any]) -> None:
        if self.on_auth_event is not None:
            try:
                self.on_auth_event(event_type, payload)
            except Exception as exc:
                logger.debug("Frontend auth event callback error: %s", exc)

    def _get_http_client(self, timeout: float = 15.0) -> httpx.AsyncClient:
        if self._external_client is not None:
            return self._external_client
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None

        if (
            self._managed_client is None
            or self._managed_client.is_closed
            or (current_loop is not None and self._managed_client_loop is not current_loop)
        ):
            try:
                from tls_utils import resolve_httpx_verify
            except ImportError:
                from .tls_utils import resolve_httpx_verify

            self._managed_client = httpx.AsyncClient(
                timeout=httpx.Timeout(timeout, connect=10.0),
                follow_redirects=True,
                verify=resolve_httpx_verify(),
            )
            self._managed_client_loop = current_loop
        return self._managed_client

    async def close(self) -> None:
        """Closes any internally managed `httpx.AsyncClient`."""
        if self._managed_client is not None and not self._managed_client.is_closed:
            await self._managed_client.aclose()
            self._managed_client = None
            self._managed_client_loop = None

    # ------------------------------------------------------------------
    # Provider Discovery & Selection
    # ------------------------------------------------------------------

    def select_provider(self, provider_id: str) -> ProviderAuthConfig:
        """Selects the active default third-party authentication provider."""
        return self.config_manager.select_provider(provider_id)

    def get_provider(self, provider_id: Optional[str] = None) -> ProviderAuthConfig:
        """Retrieves `ProviderAuthConfig` for `provider_id` (or the default provider)."""
        try:
            provider = self.config_manager.get_provider(provider_id)
        except KeyError as exc:
            raise FrontendAuthError(
                str(exc),
                status_code=400,
                error_code="unknown_provider",
                provider_id=provider_id,
            ) from exc
        if not provider.enabled:
            raise FrontendAuthError(
                f"Authentication provider '{provider.provider_id}' is disabled.",
                status_code=403,
                error_code="provider_disabled",
                provider_id=provider.provider_id,
            )
        return provider

    def list_providers(self) -> List[Dict[str, Any]]:
        """Returns secret-safe metadata for all configured authentication providers."""
        return [
            p.to_dict(redact_secrets=True)
            for p in self.config_manager.providers.values()
        ]

    def stats(self) -> Dict[str, Any]:
        """Returns live frontend authentication facade status and active session counts."""
        now = time.time()
        active_sessions = [
            s for s in self._sessions_by_id.values() if s.expires_at > now
        ]
        return {
            "default_provider": self.config_manager.default_provider,
            "configured_providers": list(self.config_manager.providers.keys()),
            "active_sessions": len(active_sessions),
            "pending_oauth_flows": sum(
                1 for p in self._pending_oauth.values() if not p.is_expired
            ),
            "auth_count": self._auth_count,
        }

    # ------------------------------------------------------------------
    # Internal Session & Request Helpers
    # ------------------------------------------------------------------

    def _credential_cache_key(self, provider_id: str, kind: str, principal: str, secret: str) -> str:
        msg = f"{provider_id}|{kind}|{principal}|{secret}".encode("utf-8")
        return hmac.new(self._hmac_secret, msg, hashlib.sha256).hexdigest()

    def _store_session(
        self,
        session: AuthSession,
        *,
        cred_cache_key: Optional[str] = None,
    ) -> AuthSession:
        self._sessions_by_id[session.session_id] = session
        if session.access_token:
            self._sessions_by_token[session.access_token] = session
        if cred_cache_key:
            self._credential_cache[cred_cache_key] = session.session_id
        return session

    def get_session(self, session_id: str) -> Optional[AuthSession]:
        """Looks up a cached `AuthSession` by `session_id`."""
        return self._sessions_by_id.get(session_id)

    async def _send_endpoint_request(
        self,
        provider: ProviderAuthConfig,
        endpoint: EndpointConfig,
        *,
        payload: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        basic_auth: Optional[Tuple[str, str]] = None,
        bearer_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Executes an HTTP call against a configured third-party `EndpointConfig`."""
        url = endpoint.resolve_url(provider.endpoints.base_url)
        req_headers: Dict[str, str] = {"Accept": "application/json"}
        req_headers.update(endpoint.headers)
        if headers:
            req_headers.update(headers)

        merged_payload: Dict[str, Any] = dict(endpoint.extra_params)
        if payload:
            merged_payload.update({k: v for k, v in payload.items() if v is not None})

        # Apply endpoint auth_mode if configured
        eff_auth_mode = endpoint.auth_mode
        cid = provider.resolved_client_id
        csec = provider.resolved_client_secret

        if bearer_token:
            req_headers["Authorization"] = f"Bearer {bearer_token}"
        elif basic_auth is not None:
            raw_pair = f"{basic_auth[0]}:{basic_auth[1]}".encode("utf-8")
            req_headers["Authorization"] = f"Basic {base64.b64encode(raw_pair).decode('ascii')}"
        elif eff_auth_mode == "basic" and cid:
            raw_pair = f"{cid}:{csec}".encode("utf-8")
            req_headers["Authorization"] = f"Basic {base64.b64encode(raw_pair).decode('ascii')}"
        elif eff_auth_mode in (None, "body") and cid and endpoint.method.upper() != "GET":
            merged_payload.setdefault("client_id", cid)
            if csec:
                merged_payload.setdefault("client_secret", csec)

        client = self._get_http_client(timeout=endpoint.timeout_seconds)
        method_upper = endpoint.method.upper()

        try:
            if method_upper == "GET":
                resp = await client.get(
                    url,
                    params=merged_payload or None,
                    headers=req_headers,
                )
            elif "json" in endpoint.content_type.lower():
                req_headers.setdefault("Content-Type", "application/json")
                resp = await client.request(
                    method_upper,
                    url,
                    json=merged_payload,
                    headers=req_headers,
                )
            else:
                req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
                resp = await client.request(
                    method_upper,
                    url,
                    data=merged_payload,
                    headers=req_headers,
                )
        except httpx.RequestError as exc:
            raise FrontendAuthenticationFailedError(
                f"Network error contacting auth provider '{provider.provider_id}' at {url}: {exc}",
                provider_id=provider.provider_id,
            ) from exc

        try:
            body_data = resp.json()
        except ValueError:
            body_data = {"raw": resp.text}

        if resp.status_code >= 400:
            err_desc = (
                (
                    body_data.get("error_description")
                    or body_data.get("message")
                    or body_data.get("detail")
                    or body_data.get("error")
                )
                if isinstance(body_data, dict)
                else str(body_data)
            )
            raise FrontendAuthenticationFailedError(
                f"Authentication failed at provider '{provider.provider_id}' "
                f"(HTTP {resp.status_code}): {err_desc}",
                provider_id=provider.provider_id,
                details={"upstream_status": resp.status_code, "upstream_response": body_data},
            )

        return body_data if isinstance(body_data, dict) else {"data": body_data}

    def _extract_tokens_from_response(
        self,
        provider: ProviderAuthConfig,
        response_data: Dict[str, Any],
        *,
        fallback_user_id: str = "authenticated_user",
    ) -> Tuple[str, Optional[str], float, str, str]:
        """
        Extracts `(access_token, refresh_token, expires_in, token_type, user_id)`
        using `provider.workflow.token_response_mapping` and standard OAuth/REST fallbacks.
        """
        mapping = provider.workflow.token_response_mapping

        access_token = (
            _extract_by_path(response_data, mapping.get("access_token", "access_token"))
            or _extract_by_path(response_data, "access_token")
            or _extract_by_path(response_data, "token")
            or _extract_by_path(response_data, "jwt")
            or _extract_by_path(response_data, "id_token")
            or _extract_by_path(response_data, "data.access_token")
            or _extract_by_path(response_data, "data.token")
        )
        if not access_token or not isinstance(access_token, str):
            raise FrontendAuthenticationFailedError(
                f"Auth provider '{provider.provider_id}' response did not include an access token.",
                provider_id=provider.provider_id,
                details={"response_keys": list(response_data.keys())},
            )

        refresh_token = (
            _extract_by_path(response_data, mapping.get("refresh_token", "refresh_token"))
            or _extract_by_path(response_data, "refresh_token")
            or _extract_by_path(response_data, "data.refresh_token")
        )
        raw_expires = (
            _extract_by_path(response_data, mapping.get("expires_in", "expires_in"))
            or _extract_by_path(response_data, "expires_in")
            or _extract_by_path(response_data, "data.expires_in")
            or provider.workflow.session_ttl_seconds
        )
        try:
            expires_in = float(raw_expires)
        except (TypeError, ValueError):
            expires_in = float(provider.workflow.session_ttl_seconds)

        token_type = str(
            _extract_by_path(response_data, mapping.get("token_type", "token_type"))
            or _extract_by_path(response_data, "token_type")
            or "Bearer"
        )

        user_id_val = (
            _extract_by_path(response_data, mapping.get("user_id", "sub"))
            or _extract_by_path(response_data, "sub")
            or _extract_by_path(response_data, "user_id")
            or _extract_by_path(response_data, "id")
            or _extract_by_path(response_data, "email")
            or _extract_by_path(response_data, "user.id")
            or _extract_by_path(response_data, "user.email")
            or fallback_user_id
        )

        return (
            access_token,
            str(refresh_token) if refresh_token else None,
            expires_in,
            token_type,
            str(user_id_val),
        )

    async def _run_post_token_steps(
        self,
        provider: ProviderAuthConfig,
        steps: List[str],
        session: AuthSession,
    ) -> None:
        """Executes optional post-token workflow steps (`fetch_userinfo`, `verify_token`)."""
        for step in steps:
            if step == "fetch_userinfo" and provider.endpoints.userinfo is not None:
                if provider.mock_mode:
                    session.user_info.setdefault("sub", session.user_id)
                else:
                    profile = await self._send_endpoint_request(
                        provider,
                        provider.endpoints.userinfo,
                        bearer_token=session.access_token,
                    )
                    session.user_info.update(profile)
                    uid = (
                        profile.get("sub")
                        or profile.get("user_id")
                        or profile.get("id")
                        or profile.get("email")
                    )
                    if uid:
                        session.user_id = str(uid)
                session.workflow_trace.append("fetch_userinfo")

            elif step == "verify_token":
                if not provider.mock_mode:
                    await self._verify_remote_token(
                        provider,
                        session.access_token,
                        strategy=provider.workflow.token_verification,
                        session=session,
                    )
                session.workflow_trace.append("verify_token")

    # ------------------------------------------------------------------
    # 1. ID & Password Authentication Workflow
    # ------------------------------------------------------------------

    async def authenticate_with_id_password(
        self,
        identifier: str,
        password: str,
        *,
        id_type: Optional[str] = None,
        provider_id: Optional[str] = None,
        session_id: Optional[str] = None,
        mfa_code: Optional[str] = None,
        extra_fields: Optional[Dict[str, Any]] = None,
        force_refresh: bool = False,
    ) -> AuthSession:
        """
        Authenticates against the chosen third-party provider using `identifier` (`id`)
        and `password`, enforcing the configured `validated_id_types` and `password_policy`
        and executing the provider's `id_password` workflow steps.
        """
        provider = self.get_provider(provider_id)
        if not provider.supports_method(FrontendAuthMethod.ID_PASSWORD):
            raise FrontendAuthError(
                f"Provider '{provider.provider_id}' does not allow 'id_password' authentication. "
                f"Allowed methods: {[m.value for m in provider.methods]}.",
                status_code=400,
                error_code="method_not_allowed",
                provider_id=provider.provider_id,
            )

        steps = provider.workflow.get_steps_for_method(FrontendAuthMethod.ID_PASSWORD)
        trace: List[str] = []

        # Pre-flight validation steps (always validate if configured in workflow)
        id_res: Optional[IdValidationResult] = None
        pw_res: Optional[PasswordValidationResult] = None

        if "validate_id" in steps:
            id_res = provider.id_validation.validate(identifier, id_type=id_type)
            trace.append("validate_id")
        else:
            id_res = IdValidationResult(
                valid=True,
                matched_type=id_type,
                normalized_id=str(identifier).strip(),
            )

        if "validate_password" in steps:
            pw_res = provider.password_policy.validate(
                password,
                identifier=id_res.normalized_id or identifier,
            )
            trace.append("validate_password")
        else:
            pw_res = PasswordValidationResult(valid=True)

        if not id_res.valid or not pw_res.valid:
            msg_parts: List[str] = []
            if not id_res.valid:
                msg_parts.extend(id_res.errors)
            if not pw_res.valid:
                msg_parts.extend(pw_res.violations)
            raise FrontendAuthValidationError(
                "Invalid ID or password: " + "; ".join(msg_parts),
                provider_id=provider.provider_id,
                id_validation=id_res,
                password_validation=pw_res,
            )

        normalized_id = id_res.normalized_id
        matched_id_type = id_res.matched_type
        cache_key = self._credential_cache_key(
            provider.provider_id, "id_password", normalized_id, password
        )

        async with self._lock:
            if not force_refresh and cache_key in self._credential_cache:
                cached_sid = self._credential_cache[cache_key]
                cached_sess = self._sessions_by_id.get(cached_sid)
                if cached_sess and not cached_sess.is_expired(provider.workflow.token_buffer_seconds):
                    self._emit_event(
                        "session_reused",
                        {
                            "provider_id": provider.provider_id,
                            "method": FrontendAuthMethod.ID_PASSWORD.value,
                            "user_id": cached_sess.user_id,
                        },
                    )
                    return cached_sess

            if provider.mock_mode:
                self._auth_count += 1
                trace.append("authenticate_credentials")
                trace.append("extract_tokens")
                eff_sid = session_id or f"sess_{secrets.token_hex(12)}"
                mock_tok = f"mock_fe_idpw_v{self._auth_count}_{secrets.token_hex(8)}"
                sess = AuthSession(
                    session_id=eff_sid,
                    provider_id=provider.provider_id,
                    method=FrontendAuthMethod.ID_PASSWORD.value,
                    user_id=normalized_id,
                    id_type=matched_id_type,
                    access_token=mock_tok,
                    refresh_token=f"mock_refresh_{secrets.token_hex(8)}",
                    expires_at=time.time() + provider.workflow.session_ttl_seconds,
                    scopes=list(provider.scopes),
                    workflow_trace=trace,
                )
                await self._run_post_token_steps(provider, steps, sess)
                self._store_session(sess, cred_cache_key=cache_key)
                self._emit_event(
                    "authenticated",
                    {
                        "provider_id": provider.provider_id,
                        "method": FrontendAuthMethod.ID_PASSWORD.value,
                        "user_id": sess.user_id,
                        "id_type": matched_id_type,
                        "mock": True,
                    },
                )
                return sess

            use_ropc = (
                "oauth_password_grant" in steps
                or (provider.endpoints.login is None and provider.endpoints.token is not None)
            )

            if use_ropc:
                ep = provider.endpoints.token
                if ep is None:
                    raise FrontendAuthError(
                        f"Provider '{provider.provider_id}' has no token endpoint configured.",
                        provider_id=provider.provider_id,
                    )
                payload: Dict[str, Any] = {
                    "grant_type": "password",
                    "username": normalized_id,
                    "password": password,
                }
                if provider.scope_string:
                    payload["scope"] = provider.scope_string
                if extra_fields:
                    payload.update(extra_fields)
                raw_resp = await self._send_endpoint_request(provider, ep, payload=payload)
                trace.append("oauth_password_grant")
            else:
                ep = provider.endpoints.login
                assert ep is not None
                target_id_field = (
                    ep.id_type_field_map.get(matched_id_type, ep.id_field)
                    if matched_id_type
                    else ep.id_field
                )
                basic_pair: Optional[Tuple[str, str]] = None
                payload = {}
                if ep.auth_mode == "basic":
                    basic_pair = (normalized_id, password)
                else:
                    payload[target_id_field] = normalized_id
                    payload[ep.password_field] = password
                if ep.id_type_field and matched_id_type:
                    payload[ep.id_type_field] = matched_id_type
                if provider.scope_string and "scope" not in payload:
                    payload["scope"] = provider.scope_string
                if extra_fields:
                    payload.update(extra_fields)

                raw_resp = await self._send_endpoint_request(
                    provider,
                    ep,
                    payload=payload,
                    basic_auth=basic_pair,
                )
                trace.append("authenticate_credentials")

            # Optional MFA challenge step if requested by workflow or response
            if (
                ("mfa_challenge" in steps or raw_resp.get("mfa_required"))
                and provider.endpoints.mfa_verify is not None
            ):
                if not mfa_code:
                    raise FrontendAuthenticationFailedError(
                        "MFA verification code ('mfa_code') is required by the auth workflow.",
                        provider_id=provider.provider_id,
                        details={"mfa_required": True, "challenge": raw_resp.get("challenge_id")},
                    )
                mfa_payload: Dict[str, Any] = {"code": mfa_code, "id": normalized_id}
                if raw_resp.get("challenge_id"):
                    mfa_payload["challenge_id"] = raw_resp["challenge_id"]
                if raw_resp.get("mfa_token"):
                    mfa_payload["mfa_token"] = raw_resp["mfa_token"]
                raw_resp = await self._send_endpoint_request(
                    provider,
                    provider.endpoints.mfa_verify,
                    payload=mfa_payload,
                )
                trace.append("mfa_challenge")

            self._auth_count += 1
            access_token, refresh_token, expires_in, token_type, user_id = (
                self._extract_tokens_from_response(
                    provider,
                    raw_resp,
                    fallback_user_id=normalized_id,
                )
            )
            trace.append("extract_tokens")

            eff_sid = session_id or f"sess_{secrets.token_hex(12)}"
            sess = AuthSession(
                session_id=eff_sid,
                provider_id=provider.provider_id,
                method=FrontendAuthMethod.ID_PASSWORD.value,
                user_id=user_id,
                id_type=matched_id_type,
                access_token=access_token,
                refresh_token=refresh_token,
                token_type=token_type,
                expires_at=time.time() + expires_in,
                scopes=list(provider.scopes),
                user_info=(
                    dict(raw_resp["user"]) if isinstance(raw_resp.get("user"), dict) else {}
                ),
                workflow_trace=trace,
            )
            await self._run_post_token_steps(provider, steps, sess)
            self._store_session(sess, cred_cache_key=cache_key)
            self._emit_event(
                "authenticated",
                {
                    "provider_id": provider.provider_id,
                    "method": FrontendAuthMethod.ID_PASSWORD.value,
                    "user_id": sess.user_id,
                    "id_type": matched_id_type,
                    "expires_in": expires_in,
                },
            )
            return sess

    # Convenient aliases
    login_with_credentials = authenticate_with_id_password
    connect_with_id_password = authenticate_with_id_password

    # ------------------------------------------------------------------
    # 2. OAuth2 Workflows (Authorization Code + PKCE, Client Credentials, Device, Refresh)
    # ------------------------------------------------------------------

    def create_oauth_authorization_url(
        self,
        *,
        provider_id: Optional[str] = None,
        redirect_uri: Optional[str] = None,
        scope: Optional[Union[str, List[str]]] = None,
        state: Optional[str] = None,
        use_pkce: Optional[bool] = None,
        extra_params: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Builds an OAuth2 authorization URL for redirecting a user to the third-party
        provider's `authorize` endpoint (with optional S256 PKCE).
        """
        provider = self.get_provider(provider_id)
        if not provider.supports_method(FrontendAuthMethod.OAUTH2):
            raise FrontendAuthError(
                f"Provider '{provider.provider_id}' does not allow 'oauth2' authentication.",
                status_code=400,
                error_code="method_not_allowed",
                provider_id=provider.provider_id,
            )
        if provider.endpoints.authorize is None and not provider.mock_mode:
            raise FrontendAuthError(
                f"Provider '{provider.provider_id}' does not define 'endpoints.authorize'.",
                status_code=400,
                error_code="missing_endpoint",
                provider_id=provider.provider_id,
            )

        base_authorize_url = (
            provider.endpoints.authorize.resolve_url(provider.endpoints.base_url)
            if provider.endpoints.authorize is not None
            else f"{provider.endpoints.base_url or 'http://localhost'}/oauth2/authorize"
        )
        eff_redirect = redirect_uri or provider.redirect_uri
        if isinstance(scope, list):
            eff_scopes = [str(s) for s in scope if str(s).strip()]
        elif isinstance(scope, str) and scope.strip():
            eff_scopes = scope.strip().split()
        else:
            eff_scopes = list(provider.scopes)

        eff_state = state or secrets.token_urlsafe(24)
        eff_pkce = provider.workflow.use_pkce if use_pkce is None else bool(use_pkce)

        code_verifier: Optional[str] = None
        code_challenge: Optional[str] = None
        if eff_pkce:
            code_verifier, code_challenge = generate_pkce_pair()

        query_params: Dict[str, str] = {
            "response_type": "code",
            "state": eff_state,
        }
        if provider.resolved_client_id:
            query_params["client_id"] = provider.resolved_client_id
        if eff_redirect:
            query_params["redirect_uri"] = eff_redirect
        if eff_scopes:
            query_params["scope"] = " ".join(eff_scopes)
        if provider.audience:
            query_params["audience"] = provider.audience
        if code_challenge:
            query_params["code_challenge"] = code_challenge
            query_params["code_challenge_method"] = "S256"
        if extra_params:
            query_params.update({str(k): str(v) for k, v in extra_params.items()})

        sep = "&" if "?" in base_authorize_url else "?"
        full_url = f"{base_authorize_url}{sep}{urlencode(query_params)}"

        pending = PendingOAuthAuthorization(
            state=eff_state,
            provider_id=provider.provider_id,
            authorization_url=full_url,
            redirect_uri=eff_redirect,
            scopes=eff_scopes,
            code_verifier=code_verifier,
            code_challenge=code_challenge,
        )
        self._pending_oauth[eff_state] = pending

        result: Dict[str, Any] = {
            "provider_id": provider.provider_id,
            "authorization_url": full_url,
            "state": eff_state,
            "redirect_uri": eff_redirect,
            "scopes": eff_scopes,
        }
        if code_challenge:
            result["code_challenge"] = code_challenge
            result["code_challenge_method"] = "S256"
        return result

    async def exchange_oauth_code(
        self,
        code: str,
        *,
        state: Optional[str] = None,
        redirect_uri: Optional[str] = None,
        code_verifier: Optional[str] = None,
        provider_id: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> AuthSession:
        """Exchanges an OAuth2 authorization `code` for tokens at `endpoints.token`."""
        if not code or not str(code).strip():
            raise FrontendAuthError(
                "OAuth2 authorization 'code' must be non-empty.",
                status_code=400,
                error_code="invalid_oauth_code",
                provider_id=provider_id,
            )

        pending: Optional[PendingOAuthAuthorization] = None
        if state:
            pending = self._pending_oauth.pop(state, None)
            if pending is None:
                raise FrontendAuthenticationFailedError(
                    "Invalid or unknown OAuth2 'state' parameter.",
                    provider_id=provider_id,
                )
            if pending.is_expired:
                raise FrontendAuthenticationFailedError(
                    "OAuth2 authorization 'state' has expired.",
                    provider_id=pending.provider_id,
                )

        eff_provider_id = provider_id or (pending.provider_id if pending else None)
        provider = self.get_provider(eff_provider_id)
        if not provider.supports_method(FrontendAuthMethod.OAUTH2):
            raise FrontendAuthError(
                f"Provider '{provider.provider_id}' does not allow 'oauth2' authentication.",
                status_code=400,
                error_code="method_not_allowed",
                provider_id=provider.provider_id,
            )

        steps = provider.workflow.get_steps_for_method(FrontendAuthMethod.OAUTH2)
        trace: List[str] = []
        if pending is not None and "oauth_authorize" in steps:
            trace.append("oauth_authorize")

        eff_redirect = redirect_uri or (pending.redirect_uri if pending else provider.redirect_uri)
        eff_verifier = code_verifier or (pending.code_verifier if pending else None)

        async with self._lock:
            self._auth_count += 1
            if provider.mock_mode:
                trace.extend(["oauth_exchange_code", "extract_tokens"])
                eff_sid = session_id or f"sess_{secrets.token_hex(12)}"
                sess = AuthSession(
                    session_id=eff_sid,
                    provider_id=provider.provider_id,
                    method=FrontendAuthMethod.OAUTH2.value,
                    user_id=f"oauth_user_{self._auth_count}",
                    access_token=f"mock_fe_oauth_v{self._auth_count}_{secrets.token_hex(8)}",
                    refresh_token=f"mock_fe_refresh_{secrets.token_hex(8)}",
                    expires_at=time.time() + provider.workflow.session_ttl_seconds,
                    scopes=list(pending.scopes if pending else provider.scopes),
                    workflow_trace=trace,
                )
                await self._run_post_token_steps(provider, steps, sess)
                self._store_session(sess)
                return sess

            if provider.endpoints.token is None:
                raise FrontendAuthError(
                    f"Provider '{provider.provider_id}' does not define 'endpoints.token'.",
                    status_code=400,
                    error_code="missing_endpoint",
                    provider_id=provider.provider_id,
                )

            payload: Dict[str, Any] = {
                "grant_type": "authorization_code",
                "code": code.strip(),
            }
            if eff_redirect:
                payload["redirect_uri"] = eff_redirect
            if eff_verifier:
                payload["code_verifier"] = eff_verifier

            raw_resp = await self._send_endpoint_request(
                provider,
                provider.endpoints.token,
                payload=payload,
            )
            trace.append("oauth_exchange_code")

            access_token, refresh_token, expires_in, token_type, user_id = (
                self._extract_tokens_from_response(
                    provider,
                    raw_resp,
                    fallback_user_id="oauth_user",
                )
            )
            trace.append("extract_tokens")

            eff_sid = session_id or f"sess_{secrets.token_hex(12)}"
            sess = AuthSession(
                session_id=eff_sid,
                provider_id=provider.provider_id,
                method=FrontendAuthMethod.OAUTH2.value,
                user_id=user_id,
                access_token=access_token,
                refresh_token=refresh_token,
                token_type=token_type,
                expires_at=time.time() + expires_in,
                scopes=list(pending.scopes if pending else provider.scopes),
                workflow_trace=trace,
            )
            await self._run_post_token_steps(provider, steps, sess)
            self._store_session(sess)
            self._emit_event(
                "authenticated",
                {
                    "provider_id": provider.provider_id,
                    "method": FrontendAuthMethod.OAUTH2.value,
                    "grant_type": "authorization_code",
                    "user_id": sess.user_id,
                    "expires_in": expires_in,
                },
            )
            return sess

    async def authenticate_oauth_client_credentials(
        self,
        *,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        scope: Optional[Union[str, List[str]]] = None,
        provider_id: Optional[str] = None,
        session_id: Optional[str] = None,
        force_refresh: bool = False,
    ) -> AuthSession:
        """Obtains a token from a third-party provider via OAuth2 `client_credentials`."""
        provider = self.get_provider(provider_id)
        if not provider.supports_method(FrontendAuthMethod.OAUTH2):
            raise FrontendAuthError(
                f"Provider '{provider.provider_id}' does not allow 'oauth2' authentication.",
                status_code=400,
                error_code="method_not_allowed",
                provider_id=provider.provider_id,
            )

        eff_cid = client_id or provider.resolved_client_id
        eff_csec = client_secret or provider.resolved_client_secret
        if isinstance(scope, list):
            eff_scope_str = " ".join(str(s) for s in scope if str(s).strip())
        elif isinstance(scope, str) and scope.strip():
            eff_scope_str = scope.strip()
        else:
            eff_scope_str = provider.scope_string

        if not provider.mock_mode and (not eff_cid or not eff_csec):
            raise FrontendAuthenticationFailedError(
                f"OAuth2 client_credentials for provider '{provider.provider_id}' requires "
                "'client_id' and 'client_secret'.",
                provider_id=provider.provider_id,
            )

        cache_key = self._credential_cache_key(
            provider.provider_id, "client_credentials", eff_cid, f"{eff_csec}|{eff_scope_str}"
        )

        async with self._lock:
            if not force_refresh and cache_key in self._credential_cache:
                cached_sess = self._sessions_by_id.get(self._credential_cache[cache_key])
                if cached_sess and not cached_sess.is_expired(provider.workflow.token_buffer_seconds):
                    return cached_sess

            self._auth_count += 1
            steps = provider.workflow.get_steps_for_method(FrontendAuthMethod.OAUTH2)
            trace = ["oauth_client_credentials", "extract_tokens"]

            if provider.mock_mode:
                eff_sid = session_id or f"sess_{secrets.token_hex(12)}"
                sess = AuthSession(
                    session_id=eff_sid,
                    provider_id=provider.provider_id,
                    method=FrontendAuthMethod.OAUTH2.value,
                    user_id=eff_cid or "mock_client",
                    access_token=f"mock_fe_cc_v{self._auth_count}_{secrets.token_hex(8)}",
                    expires_at=time.time() + provider.workflow.session_ttl_seconds,
                    scopes=eff_scope_str.split() if eff_scope_str else [],
                    workflow_trace=trace,
                )
                self._store_session(sess, cred_cache_key=cache_key)
                return sess

            if provider.endpoints.token is None:
                raise FrontendAuthError(
                    f"Provider '{provider.provider_id}' does not define 'endpoints.token'.",
                    status_code=400,
                    error_code="missing_endpoint",
                    provider_id=provider.provider_id,
                )

            payload: Dict[str, Any] = {
                "grant_type": "client_credentials",
                "client_id": eff_cid,
                "client_secret": eff_csec,
            }
            if eff_scope_str:
                payload["scope"] = eff_scope_str
            if provider.audience:
                payload["audience"] = provider.audience

            raw_resp = await self._send_endpoint_request(
                provider,
                provider.endpoints.token,
                payload=payload,
                basic_auth=(
                    (eff_cid, eff_csec)
                    if provider.endpoints.token.auth_mode == "basic"
                    else None
                ),
            )
            access_token, refresh_token, expires_in, token_type, user_id = (
                self._extract_tokens_from_response(
                    provider,
                    raw_resp,
                    fallback_user_id=eff_cid,
                )
            )
            eff_sid = session_id or f"sess_{secrets.token_hex(12)}"
            sess = AuthSession(
                session_id=eff_sid,
                provider_id=provider.provider_id,
                method=FrontendAuthMethod.OAUTH2.value,
                user_id=user_id,
                access_token=access_token,
                refresh_token=refresh_token,
                token_type=token_type,
                expires_at=time.time() + expires_in,
                scopes=eff_scope_str.split() if eff_scope_str else [],
                workflow_trace=trace,
            )
            await self._run_post_token_steps(provider, steps, sess)
            self._store_session(sess, cred_cache_key=cache_key)
            self._emit_event(
                "authenticated",
                {
                    "provider_id": provider.provider_id,
                    "method": FrontendAuthMethod.OAUTH2.value,
                    "grant_type": "client_credentials",
                    "user_id": sess.user_id,
                    "expires_in": expires_in,
                },
            )
            return sess

    async def start_oauth_device_flow(
        self,
        *,
        provider_id: Optional[str] = None,
        scope: Optional[Union[str, List[str]]] = None,
    ) -> Dict[str, Any]:
        """Initiates an OAuth2 RFC 8628 Device Authorization flow."""
        provider = self.get_provider(provider_id)
        if provider.endpoints.device_authorization is None:
            raise FrontendAuthError(
                f"Provider '{provider.provider_id}' does not define 'endpoints.device_authorization'.",
                status_code=400,
                error_code="missing_endpoint",
                provider_id=provider.provider_id,
            )
        eff_scope = (
            " ".join(scope)
            if isinstance(scope, list)
            else (scope or provider.scope_string)
        )
        payload: Dict[str, Any] = {}
        if provider.resolved_client_id:
            payload["client_id"] = provider.resolved_client_id
        if eff_scope:
            payload["scope"] = eff_scope
        return await self._send_endpoint_request(
            provider,
            provider.endpoints.device_authorization,
            payload=payload,
        )

    async def poll_oauth_device_token(
        self,
        device_code: str,
        *,
        provider_id: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> AuthSession:
        """Exchanges a `device_code` at `endpoints.token` once user authorization completes."""
        provider = self.get_provider(provider_id)
        if provider.endpoints.token is None:
            raise FrontendAuthError(
                f"Provider '{provider.provider_id}' does not define 'endpoints.token'.",
                status_code=400,
                error_code="missing_endpoint",
                provider_id=provider.provider_id,
            )
        payload: Dict[str, Any] = {
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": device_code,
        }
        if provider.resolved_client_id:
            payload["client_id"] = provider.resolved_client_id
        raw_resp = await self._send_endpoint_request(
            provider, provider.endpoints.token, payload=payload
        )
        self._auth_count += 1
        access_token, refresh_token, expires_in, token_type, user_id = (
            self._extract_tokens_from_response(
                provider, raw_resp, fallback_user_id="device_user"
            )
        )
        sess = AuthSession(
            session_id=session_id or f"sess_{secrets.token_hex(12)}",
            provider_id=provider.provider_id,
            method=FrontendAuthMethod.OAUTH2.value,
            user_id=user_id,
            access_token=access_token,
            refresh_token=refresh_token,
            token_type=token_type,
            expires_at=time.time() + expires_in,
            scopes=list(provider.scopes),
            workflow_trace=["oauth_device_code", "extract_tokens"],
        )
        return self._store_session(sess)

    async def refresh_session(
        self,
        session_or_refresh_token: Union[AuthSession, str],
        *,
        provider_id: Optional[str] = None,
    ) -> AuthSession:
        """Refreshes an `AuthSession` (or raw `refresh_token`) via `endpoints.refresh` / `token`."""
        existing_session: Optional[AuthSession] = None
        if isinstance(session_or_refresh_token, AuthSession):
            existing_session = session_or_refresh_token
            refresh_tok = existing_session.refresh_token
            eff_provider_id = provider_id or existing_session.provider_id
        else:
            refresh_tok = str(session_or_refresh_token).strip()
            eff_provider_id = provider_id

        provider = self.get_provider(eff_provider_id)
        if not refresh_tok:
            raise FrontendAuthenticationFailedError(
                "Cannot refresh session: no 'refresh_token' is available.",
                provider_id=provider.provider_id,
            )

        refresh_ep = provider.endpoints.get_endpoint("refresh")
        async with self._lock:
            self._auth_count += 1
            if provider.mock_mode:
                new_access = f"mock_fe_refreshed_v{self._auth_count}_{secrets.token_hex(8)}"
                if existing_session is not None:
                    self._sessions_by_token.pop(existing_session.access_token, None)
                    existing_session.access_token = new_access
                    existing_session.expires_at = time.time() + provider.workflow.session_ttl_seconds
                    existing_session.workflow_trace.append("refresh_token")
                    return self._store_session(existing_session)
                sess = AuthSession(
                    session_id=f"sess_{secrets.token_hex(12)}",
                    provider_id=provider.provider_id,
                    method=FrontendAuthMethod.OAUTH2.value,
                    user_id="refreshed_user",
                    access_token=new_access,
                    refresh_token=refresh_tok,
                    expires_at=time.time() + provider.workflow.session_ttl_seconds,
                    workflow_trace=["refresh_token"],
                )
                return self._store_session(sess)

            if refresh_ep is None:
                raise FrontendAuthError(
                    f"Provider '{provider.provider_id}' has no 'refresh' or 'token' endpoint.",
                    status_code=400,
                    error_code="missing_endpoint",
                    provider_id=provider.provider_id,
                )

            raw_resp = await self._send_endpoint_request(
                provider,
                refresh_ep,
                payload={"grant_type": "refresh_token", "refresh_token": refresh_tok},
            )
            access_token, new_refresh, expires_in, token_type, user_id = (
                self._extract_tokens_from_response(
                    provider,
                    raw_resp,
                    fallback_user_id=(
                        existing_session.user_id if existing_session else "refreshed_user"
                    ),
                )
            )
            if existing_session is not None:
                self._sessions_by_token.pop(existing_session.access_token, None)
                existing_session.access_token = access_token
                existing_session.refresh_token = new_refresh or existing_session.refresh_token
                existing_session.token_type = token_type
                existing_session.expires_at = time.time() + expires_in
                existing_session.workflow_trace.append("refresh_token")
                self._store_session(existing_session)
                self._emit_event(
                    "refreshed",
                    {
                        "provider_id": provider.provider_id,
                        "session_id": existing_session.session_id,
                        "user_id": existing_session.user_id,
                    },
                )
                return existing_session

            sess = AuthSession(
                session_id=f"sess_{secrets.token_hex(12)}",
                provider_id=provider.provider_id,
                method=FrontendAuthMethod.OAUTH2.value,
                user_id=user_id,
                access_token=access_token,
                refresh_token=new_refresh or refresh_tok,
                token_type=token_type,
                expires_at=time.time() + expires_in,
                scopes=list(provider.scopes),
                workflow_trace=["refresh_token", "extract_tokens"],
            )
            return self._store_session(sess)

    # ------------------------------------------------------------------
    # 3. Bearer Token Verification & Session Revocation
    # ------------------------------------------------------------------

    async def _verify_remote_token(
        self,
        provider: ProviderAuthConfig,
        access_token: str,
        *,
        strategy: TokenVerificationStrategy,
        session: Optional[AuthSession] = None,
    ) -> Tuple[str, Dict[str, Any], float]:
        """Verifies `access_token` remotely via `userinfo` or `introspect`."""
        ttl = float(provider.workflow.session_ttl_seconds)

        if strategy == TokenVerificationStrategy.INTROSPECT:
            if provider.endpoints.introspect is None:
                raise FrontendAuthError(
                    f"Provider '{provider.provider_id}' requires token introspection "
                    "but does not define 'endpoints.introspect'.",
                    status_code=500,
                    error_code="missing_endpoint",
                    provider_id=provider.provider_id,
                )
            data = await self._send_endpoint_request(
                provider,
                provider.endpoints.introspect,
                payload={"token": access_token},
            )
            if not data.get("active", False):
                raise FrontendAuthenticationFailedError(
                    "Bearer token is inactive or revoked according to provider introspection.",
                    provider_id=provider.provider_id,
                )
            uid = str(
                data.get("sub")
                or data.get("username")
                or data.get("user_id")
                or data.get("client_id")
                or (session.user_id if session else "verified_user")
            )
            if isinstance(data.get("exp"), (int, float)):
                ttl = max(1.0, float(data["exp"]) - time.time())
            return uid, data, ttl

        if strategy == TokenVerificationStrategy.USERINFO:
            if provider.endpoints.userinfo is None:
                raise FrontendAuthError(
                    f"Provider '{provider.provider_id}' requires userinfo verification "
                    "but does not define 'endpoints.userinfo'.",
                    status_code=500,
                    error_code="missing_endpoint",
                    provider_id=provider.provider_id,
                )
            profile = await self._send_endpoint_request(
                provider,
                provider.endpoints.userinfo,
                bearer_token=access_token,
            )
            uid = str(
                profile.get("sub")
                or profile.get("user_id")
                or profile.get("id")
                or profile.get("email")
                or (session.user_id if session else "verified_user")
            )
            return uid, profile, ttl

        return (session.user_id if session else "verified_user"), {}, ttl

    async def verify_token(
        self,
        access_token: str,
        *,
        provider_id: Optional[str] = None,
        strategy: Optional[Union[str, TokenVerificationStrategy]] = None,
    ) -> AuthSession:
        """
        Verifies a Bearer `access_token` (reusing/auto-refreshing cached sessions or
        verifying external tokens via `introspect` / `userinfo`).
        """
        tok = (access_token or "").strip()
        if not tok:
            raise FrontendAuthenticationFailedError(
                "Missing Bearer access token.",
                provider_id=provider_id,
            )

        cached = self._sessions_by_token.get(tok)
        if cached is not None:
            provider = self.get_provider(provider_id or cached.provider_id)
            if not cached.is_expired(provider.workflow.token_buffer_seconds):
                return cached
            if cached.refresh_token and provider.workflow.auto_refresh:
                return await self.refresh_session(cached, provider_id=provider.provider_id)
            raise FrontendAuthenticationFailedError(
                "Session access token has expired.",
                provider_id=provider.provider_id,
            )

        provider = self.get_provider(provider_id)
        eff_strategy = (
            normalize_token_verification(strategy)
            if strategy is not None
            else provider.workflow.token_verification
        )

        if provider.mock_mode or eff_strategy == TokenVerificationStrategy.NONE:
            sess = AuthSession(
                session_id=f"sess_{secrets.token_hex(12)}",
                provider_id=provider.provider_id,
                method=FrontendAuthMethod.BEARER_TOKEN.value,
                user_id="token_user",
                access_token=tok,
                expires_at=time.time() + provider.workflow.session_ttl_seconds,
                workflow_trace=["verify_token"],
            )
            return self._store_session(sess)

        if eff_strategy == TokenVerificationStrategy.CACHE_ONLY:
            raise FrontendAuthenticationFailedError(
                "Unrecognized or expired access token (not found in active session cache).",
                provider_id=provider.provider_id,
            )

        uid, info, ttl = await self._verify_remote_token(
            provider, tok, strategy=eff_strategy
        )
        sess = AuthSession(
            session_id=f"sess_{secrets.token_hex(12)}",
            provider_id=provider.provider_id,
            method=FrontendAuthMethod.BEARER_TOKEN.value,
            user_id=uid,
            access_token=tok,
            user_info=info,
            expires_at=time.time() + ttl,
            workflow_trace=["verify_token"],
        )
        return self._store_session(sess)

    async def revoke(
        self,
        *,
        session_id: Optional[str] = None,
        access_token: Optional[str] = None,
        provider_id: Optional[str] = None,
    ) -> bool:
        """Revokes an active session locally and at `endpoints.revoke` when configured."""
        sess: Optional[AuthSession] = None
        if session_id and session_id in self._sessions_by_id:
            sess = self._sessions_by_id.pop(session_id, None)
        elif access_token and access_token in self._sessions_by_token:
            sess = self._sessions_by_token.pop(access_token, None)
            if sess:
                self._sessions_by_id.pop(sess.session_id, None)

        token_to_revoke = access_token or (sess.access_token if sess else None)
        if sess is not None:
            self._sessions_by_token.pop(sess.access_token, None)
            stale_keys = [
                k for k, v in self._credential_cache.items() if v == sess.session_id
            ]
            for k in stale_keys:
                self._credential_cache.pop(k, None)

        eff_pid = provider_id or (sess.provider_id if sess else self.config_manager.default_provider)
        if eff_pid and token_to_revoke:
            provider = self.get_provider(eff_pid)
            if provider.endpoints.revoke is not None and not provider.mock_mode:
                try:
                    await self._send_endpoint_request(
                        provider,
                        provider.endpoints.revoke,
                        payload={"token": token_to_revoke},
                    )
                except FrontendAuthError as exc:
                    logger.warning("Remote token revocation warning: %s", exc)
        self._emit_event(
            "revoked",
            {"session_id": session_id or (sess.session_id if sess else None)},
        )
        return sess is not None or bool(token_to_revoke)

    logout = revoke

    # ------------------------------------------------------------------
    # 4. Unified Facade Entrypoints (`authenticate` & `authenticate_tool_call`)
    # ------------------------------------------------------------------

    async def authenticate(
        self,
        auth_input: Optional[Dict[str, Any]] = None,
        *,
        provider_id: Optional[str] = None,
        method: Optional[str] = None,
        force_refresh: bool = False,
    ) -> AuthSession:
        """
        Unified authentication facade dispatching to `id_password`, `oauth2`, or
        `bearer_token` workflows based on `auth_input` or provider defaults.
        """
        inp = dict(auth_input or {})
        eff_provider_id = (
            provider_id
            or inp.get("provider")
            or inp.get("provider_id")
        )
        provider = self.get_provider(eff_provider_id)

        # 1. Existing session_id reuse (+ auto-refresh if expired)
        sid = inp.get("session_id")
        if sid and not force_refresh and not any(
            k in inp for k in ("id", "username", "password", "code", "access_token", "token")
        ):
            cached = self._sessions_by_id.get(str(sid))
            if cached is None:
                raise FrontendAuthenticationFailedError(
                    f"Unknown or expired session_id '{sid}'.",
                    provider_id=provider.provider_id,
                )
            if not cached.is_expired(provider.workflow.token_buffer_seconds):
                return cached
            if cached.refresh_token and provider.workflow.auto_refresh:
                return await self.refresh_session(cached, provider_id=cached.provider_id)
            raise FrontendAuthenticationFailedError(
                f"Session '{sid}' has expired.",
                provider_id=cached.provider_id,
            )

        # Merge provider `default_credentials` if `inp` didn't provide explicit credentials
        if not any(
            k in inp
            for k in (
                "id",
                "username",
                "email",
                "phone",
                "password",
                "code",
                "access_token",
                "token",
                "refresh_token",
                "client_id",
            )
        ):
            inp = {**provider.resolve_default_credentials(), **inp}

        raw_method = method or inp.get("method")
        if raw_method:
            eff_method = normalize_auth_method(raw_method)
        elif inp.get("access_token") or inp.get("token"):
            eff_method = FrontendAuthMethod.BEARER_TOKEN
        elif inp.get("code") or inp.get("refresh_token") or inp.get("grant_type") or inp.get("client_id"):
            eff_method = FrontendAuthMethod.OAUTH2
        elif (
            any(k in inp for k in ("id", "username", "email", "phone"))
            or "password" in inp
        ):
            eff_method = FrontendAuthMethod.ID_PASSWORD
        else:
            eff_method = provider.workflow.default_method

        if eff_method == FrontendAuthMethod.BEARER_TOKEN:
            tok = str(inp.get("access_token") or inp.get("token") or "")
            return await self.verify_token(tok, provider_id=provider.provider_id)

        if eff_method == FrontendAuthMethod.ID_PASSWORD:
            identifier_val = (
                inp.get("id")
                if "id" in inp
                else (
                    inp.get("email")
                    if "email" in inp
                    else (inp.get("phone") if "phone" in inp else inp.get("username", ""))
                )
            )
            inferred_id_type = inp.get("id_type") or (
                "email" if "email" in inp and "id" not in inp else (
                    "phone" if "phone" in inp and "id" not in inp else None
                )
            )
            return await self.authenticate_with_id_password(
                str(identifier_val or ""),
                str(inp.get("password") or ""),
                id_type=inferred_id_type,
                provider_id=provider.provider_id,
                session_id=inp.get("session_id"),
                mfa_code=inp.get("mfa_code"),
                extra_fields=inp.get("extra_fields"),
                force_refresh=force_refresh,
            )

        # OAuth2 dispatch
        if inp.get("refresh_token"):
            return await self.refresh_session(
                str(inp["refresh_token"]),
                provider_id=provider.provider_id,
            )
        if inp.get("code"):
            return await self.exchange_oauth_code(
                str(inp["code"]),
                state=inp.get("state"),
                redirect_uri=inp.get("redirect_uri"),
                code_verifier=inp.get("code_verifier"),
                provider_id=provider.provider_id,
                session_id=inp.get("session_id"),
            )
        if inp.get("device_code"):
            return await self.poll_oauth_device_token(
                str(inp["device_code"]),
                provider_id=provider.provider_id,
                session_id=inp.get("session_id"),
            )

        grant_raw = inp.get("grant_type") or provider.workflow.oauth_grant_type
        grant = normalize_grant_type(grant_raw)
        if grant == OAuthGrantType.PASSWORD or (
            any(k in inp for k in ("id", "username")) and "password" in inp
        ):
            return await self.authenticate_with_id_password(
                str(inp.get("id") or inp.get("username") or ""),
                str(inp.get("password") or ""),
                id_type=inp.get("id_type"),
                provider_id=provider.provider_id,
                session_id=inp.get("session_id"),
                force_refresh=force_refresh,
            )
        if (
            grant == OAuthGrantType.CLIENT_CREDENTIALS
            or inp.get("client_id")
            or provider.resolved_client_id
            or provider.mock_mode
        ):
            return await self.authenticate_oauth_client_credentials(
                client_id=inp.get("client_id"),
                client_secret=inp.get("client_secret"),
                scope=inp.get("scope"),
                provider_id=provider.provider_id,
                session_id=inp.get("session_id"),
                force_refresh=force_refresh,
            )

        auth_url_info = self.create_oauth_authorization_url(provider_id=provider.provider_id)
        raise FrontendAuthenticationFailedError(
            f"OAuth2 authorization is required for provider '{provider.provider_id}'.",
            provider_id=provider.provider_id,
            details=auth_url_info,
        )

    async def authenticate_tool_call(
        self,
        tool_name: str,
        *,
        frontend_auth: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        gateway_context: Optional[Dict[str, Any]] = None,
    ) -> Optional[AuthSession]:
        """
        Authenticates an incoming MCP tool invocation against the configured third-party
        provider(s). Inspects `frontend_auth`, `gateway_context`, HTTP transport headers,
        and provider `default_credentials`.
        """
        gw_ctx = gateway_context if isinstance(gateway_context, dict) else {}
        runtime_hdrs = _extract_incoming_mcp_auth_headers()
        call_hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        # Incoming MCP transport headers take priority for client auth, with explicit headers fallback
        merged_hdrs = {**call_hdrs, **runtime_hdrs}

        eff_auth_payload: Dict[str, Any] = {}
        if isinstance(gw_ctx.get("frontend_auth"), dict):
            eff_auth_payload.update(gw_ctx["frontend_auth"])
        if isinstance(frontend_auth, dict):
            eff_auth_payload.update(frontend_auth)

        requested_provider_id = (
            eff_auth_payload.get("provider")
            or eff_auth_payload.get("provider_id")
            or merged_hdrs.get("x-auth-provider")
            or merged_hdrs.get("x-frontend-auth-provider")
        )
        provider = self.get_provider(requested_provider_id)

        # Check transport headers if `eff_auth_payload` didn't explicitly supply credentials
        if not eff_auth_payload:
            auth_hdr = (
                merged_hdrs.get("x-frontend-authorization")
                or runtime_hdrs.get("authorization")
            )
            if auth_hdr:
                if auth_hdr.lower().startswith("bearer "):
                    eff_auth_payload["access_token"] = auth_hdr[7:].strip()
                elif auth_hdr.lower().startswith("basic "):
                    try:
                        decoded = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8")
                        uid_part, pw_part = decoded.split(":", 1)
                        eff_auth_payload["method"] = "id_password"
                        eff_auth_payload["id"] = uid_part
                        eff_auth_payload["password"] = pw_part
                    except Exception as exc:
                        raise FrontendAuthenticationFailedError(
                            "Malformed HTTP Basic Authorization header.",
                            provider_id=provider.provider_id,
                        ) from exc
            elif merged_hdrs.get("x-frontend-auth-token") or merged_hdrs.get("x-auth-token"):
                eff_auth_payload["access_token"] = (
                    merged_hdrs.get("x-frontend-auth-token") or merged_hdrs["x-auth-token"]
                )
            elif merged_hdrs.get("x-auth-id") and merged_hdrs.get("x-auth-password"):
                eff_auth_payload["method"] = "id_password"
                eff_auth_payload["id"] = merged_hdrs["x-auth-id"]
                eff_auth_payload["password"] = merged_hdrs["x-auth-password"]
                if merged_hdrs.get("x-auth-id-type"):
                    eff_auth_payload["id_type"] = merged_hdrs["x-auth-id-type"]

        # Check if an already-authenticated session_id was supplied in gateway_context or headers
        if not eff_auth_payload:
            candidate_sid = (
                gw_ctx.get("session_id")
                or merged_hdrs.get("x-auth-session-id")
                or merged_hdrs.get("x-session-id")
                or merged_hdrs.get("mcp-session-id")
            )
            if candidate_sid and str(candidate_sid) in self._sessions_by_id:
                eff_auth_payload["session_id"] = str(candidate_sid)

        # Check if provider has default_credentials configured for automatic connection
        if not eff_auth_payload:
            default_creds = provider.resolve_default_credentials()
            if default_creds:
                eff_auth_payload.update(default_creds)
            elif (
                provider.workflow.default_method == FrontendAuthMethod.OAUTH2
                and provider.workflow.oauth_grant_type == OAuthGrantType.CLIENT_CREDENTIALS
                and (provider.resolved_client_id and provider.resolved_client_secret)
            ):
                eff_auth_payload["method"] = "oauth2"
                eff_auth_payload["grant_type"] = "client_credentials"

        if eff_auth_payload:
            return await self.authenticate(
                eff_auth_payload,
                provider_id=provider.provider_id,
            )

        if provider.requires_auth_for_tool(tool_name):
            details: Dict[str, Any] = {
                "provider_id": provider.provider_id,
                "supported_methods": [m.value for m in provider.methods],
                "default_method": provider.workflow.default_method.value,
            }
            if provider.supports_method(FrontendAuthMethod.ID_PASSWORD):
                details["validated_id_types"] = list(provider.id_validation.types)
            if (
                provider.supports_method(FrontendAuthMethod.OAUTH2)
                and provider.endpoints.authorize is not None
            ):
                details["authorize_endpoint"] = provider.endpoints.resolve_endpoint_url("authorize")
            raise FrontendAuthenticationFailedError(
                f"Authentication with provider '{provider.provider_id}' is required to call tool '{tool_name}'.",
                provider_id=provider.provider_id,
                details=details,
            )

        return None

    # ------------------------------------------------------------------
    # 5. Client Helpers & Synchronous Wrappers
    # ------------------------------------------------------------------

    async def get_mcp_auth_headers(
        self,
        auth_input: Optional[Dict[str, Any]] = None,
        *,
        provider_id: Optional[str] = None,
    ) -> Dict[str, str]:
        """
        Authenticates with the chosen third-party provider and returns HTTP headers
        (`Authorization: Bearer <token>`, `X-Auth-Provider`, `X-Session-Id`) ready
        for calling an MCP server over Streamable HTTP or SSE.
        """
        session = await self.authenticate(auth_input, provider_id=provider_id)
        return {
            "Authorization": f"Bearer {session.access_token}",
            "X-Auth-Provider": session.provider_id,
            "X-Session-Id": session.session_id,
        }

    def authenticate_sync(
        self,
        auth_input: Optional[Dict[str, Any]] = None,
        *,
        provider_id: Optional[str] = None,
        method: Optional[str] = None,
        force_refresh: bool = False,
    ) -> AuthSession:
        """Synchronous convenience wrapper around `authenticate`."""
        return asyncio.run(
            self.authenticate(
                auth_input,
                provider_id=provider_id,
                method=method,
                force_refresh=force_refresh,
            )
        )

    def authenticate_with_id_password_sync(
        self,
        identifier: str,
        password: str,
        *,
        id_type: Optional[str] = None,
        provider_id: Optional[str] = None,
    ) -> AuthSession:
        """Synchronous convenience wrapper around `authenticate_with_id_password`."""
        return asyncio.run(
            self.authenticate_with_id_password(
                identifier,
                password,
                id_type=id_type,
                provider_id=provider_id,
            )
        )
