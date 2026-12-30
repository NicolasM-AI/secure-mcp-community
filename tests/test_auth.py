"""
Comprehensive unit and MCP integration test suite for:
- `backend_auth.py` (`OAuth2TokenManager` / `BackendAuthManager`)
- `frontend_auth_config.py` (`FrontendAuthConfigManager`, JSON config parsing,
  validated ID types, password policy, workflow steps, multi-provider selection)
- `frontend_auth.py` (`FrontendAuthFacade`: OAuth2 Authorization Code + PKCE,
  Client Credentials, Refresh Token, ID + Password login, MFA, Introspection,
  UserInfo verification, and revocation)
- `server.py` integration over Streamable HTTP and stdio when making MCP tool calls.
"""

from __future__ import annotations

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional
import unittest
from urllib.parse import parse_qs, urlparse

from fastmcp import Client
from fastmcp.client.transports import StdioTransport, StreamableHttpTransport
import httpx

CURRENT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = CURRENT_DIR if (CURRENT_DIR / "server.py").exists() or (CURRENT_DIR / "src" / "server.py").exists() else CURRENT_DIR.parent
for _extra_p in (
    PROJECT_ROOT / "src",
    PROJECT_ROOT,
    PROJECT_ROOT.parent / "secure-mcp-client" / "src",
    PROJECT_ROOT.parent / "secure-mcp-client",
):
    if _extra_p.exists() and str(_extra_p) not in sys.path:
        sys.path.insert(0, str(_extra_p))
SERVER_SCRIPT = (PROJECT_ROOT / "src" / "server.py") if (PROJECT_ROOT / "src" / "server.py").exists() else (PROJECT_ROOT / "server.py")
DEFAULT_FRONTEND_AUTH_JSON = (
    PROJECT_ROOT / "frontend_auth_config.json"
    if (PROJECT_ROOT / "frontend_auth_config.json").exists()
    else (PROJECT_ROOT.parent / "secure-mcp" / "frontend_auth_config.json")
)

from backend_auth import BackendAuthManager, OAuth2TokenManager
from frontend_auth import (
    FrontendAuthError,
    FrontendAuthFacade,
    FrontendAuthValidationError,
    FrontendAuthenticationFailedError,
)
from frontend_auth_config import (
    FrontendAuthConfigManager,
    FrontendAuthMethod,
    OAuthGrantType,
    TokenVerificationStrategy,
    load_frontend_auth_config,
)
from server import create_universal_mcp_server, parse_arguments


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_port(host: str, port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"Timed out waiting for server at {host}:{port}")


def _unwrap_mcp(result: Any) -> Dict[str, Any]:
    if isinstance(result, dict):
        return result
    for block in getattr(result, "content", None) or []:
        text = getattr(block, "text", None)
        if text:
            return json.loads(text)
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict):
        if list(structured.keys()) == ["result"] and isinstance(structured["result"], dict):
            return structured["result"]
        return structured
    raise AssertionError(f"Could not unwrap MCP tool result: {result!r}")


class _MockCompanyAuthAndBackendServer:
    """
    Local HTTP server acting as:
    1. A third-party company authentication server (`/oauth2/*` + `/api/v1/auth/login` + `/api/v1/auth/mfa`)
    2. A separate backend OAuth2 + REST API (`/backend/oauth/token` + `/backend/v1/accounts`)
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.login_calls: List[Dict[str, Any]] = []
        self.oauth_token_calls: List[Dict[str, Any]] = []
        self.userinfo_calls: int = 0
        self.introspect_calls: int = 0
        self.revoked_tokens: set[str] = set()
        self.issued_tokens: Dict[str, Dict[str, Any]] = {}
        self.auth_codes: Dict[str, Dict[str, Any]] = {}
        self.backend_token_count = 0
        self.backend_api_calls: List[Dict[str, Any]] = []

        valid_users = {
            "alice@company.com": "Str0ng!Pass1",
            "+33612345678": "Ph0ne#Secret99",
            "mfa.user@company.com": "Mfa$Passw0rd1",
        }

        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length", "0") or "0")
                return self.rfile.read(length) if length > 0 else b""

            def _send_json(self, status: int, data: Dict[str, Any]) -> None:
                encoded = json.dumps(data).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def _issue(self, sub: str, scope: str = "openid profile mcp:tools") -> Dict[str, Any]:
                with parent._lock:
                    idx = len(parent.issued_tokens) + 1
                    acc = f"company_tok_{idx}"
                    ref = f"company_ref_{idx}"
                    parent.issued_tokens[acc] = {
                        "sub": sub,
                        "email": sub if "@" in sub else f"{sub}@phone.company.com",
                        "scope": scope,
                        "refresh_token": ref,
                    }
                return {
                    "access_token": acc,
                    "refresh_token": ref,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "sub": sub,
                }

            def _handle(self, method: str) -> None:
                parsed = urlparse(self.path)
                raw_body = self._read_body()
                hdrs = {k.lower(): v for k, v in self.headers.items()}

                # 1. Third-party ID + Password Login endpoint
                if method == "POST" and parsed.path == "/api/v1/auth/login":
                    payload = json.loads(raw_body.decode("utf-8"))
                    with parent._lock:
                        parent.login_calls.append(payload)
                    uid = payload.get("id") or payload.get("email") or payload.get("phone")
                    pw = payload.get("password")
                    if valid_users.get(uid) != pw:
                        self._send_json(401, {"error": "invalid_credentials"})
                        return
                    if uid == "mfa.user@company.com":
                        self._send_json(
                            200,
                            {"mfa_required": True, "challenge_id": "chal_123"},
                        )
                        return
                    self._send_json(200, self._issue(str(uid)))
                    return

                # 2. Third-party MFA verification endpoint
                if method == "POST" and parsed.path == "/api/v1/auth/mfa":
                    payload = json.loads(raw_body.decode("utf-8"))
                    if payload.get("code") == "654321" and payload.get("challenge_id") == "chal_123":
                        self._send_json(200, self._issue(str(payload.get("id", "mfa_user"))))
                    else:
                        self._send_json(401, {"error": "invalid_mfa_code"})
                    return

                # 3. Third-party OAuth2 Token endpoint
                if method == "POST" and parsed.path == "/oauth2/token":
                    form = {
                        k: v[0] if len(v) == 1 else v
                        for k, v in parse_qs(raw_body.decode("utf-8")).items()
                    }
                    with parent._lock:
                        parent.oauth_token_calls.append(form)

                    gt = form.get("grant_type")
                    if gt == "authorization_code":
                        code = str(form.get("code", ""))
                        code_rec = parent.auth_codes.pop(code, None)
                        if not code_rec:
                            self._send_json(400, {"error": "invalid_grant"})
                            return
                        expected_challenge = code_rec.get("code_challenge")
                        if expected_challenge:
                            verifier = str(form.get("code_verifier", ""))
                            computed = (
                                base64.urlsafe_b64encode(
                                    hashlib.sha256(verifier.encode("ascii")).digest()
                                )
                                .rstrip(b"=")
                                .decode("ascii")
                            )
                            if computed != expected_challenge:
                                self._send_json(400, {"error": "pkce_verification_failed"})
                                return
                        self._send_json(200, self._issue(code_rec["sub"]))
                        return

                    if gt == "client_credentials":
                        if (
                            form.get("client_id") == "fe_client"
                            and form.get("client_secret") == "fe_secret"
                        ):
                            self._send_json(200, self._issue("service_fe_client"))
                        else:
                            self._send_json(401, {"error": "invalid_client"})
                        return

                    if gt == "refresh_token":
                        ref_tok = str(form.get("refresh_token", ""))
                        matched_sub = next(
                            (
                                meta["sub"]
                                for meta in parent.issued_tokens.values()
                                if meta.get("refresh_token") == ref_tok
                            ),
                            None,
                        )
                        if not matched_sub:
                            self._send_json(401, {"error": "invalid_refresh_token"})
                            return
                        self._send_json(200, self._issue(matched_sub))
                        return

                    if gt == "password":
                        uid = str(form.get("username", ""))
                        pw = str(form.get("password", ""))
                        if valid_users.get(uid) == pw:
                            self._send_json(200, self._issue(uid))
                        else:
                            self._send_json(401, {"error": "invalid_grant"})
                        return

                    self._send_json(400, {"error": "unsupported_grant_type"})
                    return

                # 4. Third-party UserInfo endpoint
                if method == "GET" and parsed.path == "/oauth2/userinfo":
                    with parent._lock:
                        parent.userinfo_calls += 1
                    auth_h = hdrs.get("authorization", "")
                    tok = auth_h[7:].strip() if auth_h.lower().startswith("bearer ") else ""
                    if tok in parent.issued_tokens and tok not in parent.revoked_tokens:
                        meta = parent.issued_tokens[tok]
                        self._send_json(
                            200,
                            {"sub": meta["sub"], "email": meta["email"], "verified": True},
                        )
                    else:
                        self._send_json(401, {"error": "invalid_token"})
                    return

                # 5. Third-party Introspect endpoint
                if method == "POST" and parsed.path == "/oauth2/introspect":
                    with parent._lock:
                        parent.introspect_calls += 1
                    form = {
                        k: v[0] if len(v) == 1 else v
                        for k, v in parse_qs(raw_body.decode("utf-8")).items()
                    }
                    tok = str(form.get("token", ""))
                    if tok in parent.issued_tokens and tok not in parent.revoked_tokens:
                        meta = parent.issued_tokens[tok]
                        self._send_json(
                            200,
                            {"active": True, "sub": meta["sub"], "scope": meta["scope"]},
                        )
                    else:
                        self._send_json(200, {"active": False})
                    return

                # 6. Third-party Revoke endpoint
                if method == "POST" and parsed.path == "/oauth2/revoke":
                    form = {
                        k: v[0] if len(v) == 1 else v
                        for k, v in parse_qs(raw_body.decode("utf-8")).items()
                    }
                    tok = str(form.get("token", ""))
                    with parent._lock:
                        parent.revoked_tokens.add(tok)
                    self._send_json(200, {"revoked": True})
                    return

                # 7. Backend Server-Side OAuth2 Token endpoint
                if method == "POST" and parsed.path == "/backend/oauth/token":
                    form = {
                        k: v[0] if len(v) == 1 else v
                        for k, v in parse_qs(raw_body.decode("utf-8")).items()
                    }
                    if (
                        form.get("client_id") == "backend_srv_id"
                        and form.get("client_secret") == "backend_srv_secret"
                    ):
                        with parent._lock:
                            parent.backend_token_count += 1
                            btok = f"backend_srv_token_{parent.backend_token_count}"
                        self._send_json(
                            200,
                            {"access_token": btok, "token_type": "Bearer", "expires_in": 3600},
                        )
                    else:
                        self._send_json(401, {"error": "invalid_backend_client"})
                    return

                # 8. Backend Protected REST API endpoint
                if parsed.path.startswith("/backend/v1/"):
                    auth_h = hdrs.get("authorization", "")
                    with parent._lock:
                        parent.backend_api_calls.append(
                            {"method": method, "path": parsed.path, "authorization": auth_h}
                        )
                    if not auth_h.startswith("Bearer backend_srv_token_"):
                        self._send_json(401, {"error": "missing_backend_token"})
                        return
                    self._send_json(
                        200,
                        {"ok": True, "path": parsed.path, "backend_auth_header": auth_h},
                    )
                    return

                self._send_json(404, {"error": "not_found"})

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> "_MockCompanyAuthAndBackendServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()

    def register_authorization_code(
        self, code: str, sub: str, code_challenge: Optional[str] = None
    ) -> None:
        with self._lock:
            self.auth_codes[code] = {"sub": sub, "code_challenge": code_challenge}


class TestBackendAndFrontendAuthUnit(unittest.IsolatedAsyncioTestCase):
    """Unit & live local HTTP tests for `backend_auth.py`, `frontend_auth_config.py`, and `frontend_auth.py`."""

    mock_srv: _MockCompanyAuthAndBackendServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.mock_srv = _MockCompanyAuthAndBackendServer().start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.mock_srv.stop()

    async def test_01_backend_auth_module_and_token_lifecycle(self) -> None:
        self.assertFalse((PROJECT_ROOT / "auth.py").exists() or (PROJECT_ROOT / "src" / "auth.py").exists(), "auth.py should be moved to backend_auth.py")
        self.assertTrue((PROJECT_ROOT / "backend_auth.py").exists() or (PROJECT_ROOT / "src" / "backend_auth.py").exists())
        self.assertIs(BackendAuthManager, OAuth2TokenManager)

        events: List[tuple[str, dict]] = []
        mgr = BackendAuthManager(
            client_id="backend_srv_id",
            client_secret="backend_srv_secret",
            token_url=f"{self.mock_srv.base_url}/backend/oauth/token",
            scope="api:all",
            on_token_event=lambda ev, data: events.append((ev, data)),
        )
        t1 = await mgr.get_access_token()
        t2 = await mgr.get_access_token()
        self.assertEqual(t1, t2)
        self.assertEqual(mgr.token_generation_count, 1)
        self.assertTrue(mgr.is_cached_token_valid)

        mgr.invalidate()
        self.assertFalse(mgr.is_cached_token_valid)
        t3 = await mgr.get_access_token()
        self.assertNotEqual(t1, t3)
        self.assertEqual(mgr.token_generation_count, 2)
        self.assertEqual([e[0] for e in events], ["generated", "reused", "invalidated", "generated"])

    def test_02_frontend_auth_config_json_id_validation_and_password_policy(self) -> None:
        # 1. Verify bundled `frontend_auth_config.json` loads cleanly
        if DEFAULT_FRONTEND_AUTH_JSON.exists():
            default_mgr = load_frontend_auth_config(DEFAULT_FRONTEND_AUTH_JSON)
        else:
            default_mgr = load_frontend_auth_config({
                "default_provider": "company_auth",
                "providers": {
                    "company_auth": {
                        "name": "Company Authentication Server",
                        "methods": ["oauth2", "id_password"],
                        "endpoints": {
                            "base_url": "https://auth.company.example.com",
                            "login": "https://auth.company.example.com/login",
                            "token": "https://auth.company.example.com/oauth/token",
                        },
                        "id_validation": {"types": ["email", "phone"]},
                    }
                }
            })
        self.assertEqual(default_mgr.default_provider, "company_auth")
        corp = default_mgr.get_provider("company_auth")
        self.assertIn(FrontendAuthMethod.OAUTH2, corp.methods)
        self.assertIn(FrontendAuthMethod.ID_PASSWORD, corp.methods)
        self.assertEqual(corp.id_validation.types, ["email", "phone"])

        # 2. Test ID validation: email, phone, and custom employee_id pattern
        custom_cfg = {
            "provider_id": "custom_idp",
            "methods": ["id_password", "oauth2"],
            "endpoints": {
                "base_url": self.mock_srv.base_url,
                "login": "/api/v1/auth/login",
                "token": "/oauth2/token",
            },
            "workflow": {
                "default_method": "id_password",
                "steps": [
                    "validate_id",
                    "validate_password",
                    "authenticate_credentials",
                    "extract_tokens",
                ],
            },
            "validated_id_types": {
                "types": ["email", "phone", {"type": "badge", "pattern": "^EMP-[0-9]{4}$"}],
                "normalize_strip_phone_separators": True,
            },
            "password_policy": {
                "length": {"min": 10, "max": 32},
                "capital": 2,
                "lowercase": 1,
                "numbers": 2,
                "special_caracters": 1,
                "forbid_whitespace": True,
                "disallow_id_in_password": True,
            },
        }
        mgr = FrontendAuthConfigManager(custom_cfg)

        # Valid IDs
        res_email = mgr.validate_id("Alice.Smith@Company.com")
        self.assertTrue(res_email.valid)
        self.assertEqual(res_email.matched_type, "email")
        self.assertEqual(res_email.normalized_id, "alice.smith@company.com")

        res_phone = mgr.validate_id("+33 (6) 12-34-56-78")
        self.assertTrue(res_phone.valid)
        self.assertEqual(res_phone.matched_type, "phone")
        self.assertEqual(res_phone.normalized_id, "+33612345678")

        res_badge = mgr.validate_id("EMP-4821")
        self.assertTrue(res_badge.valid)
        self.assertEqual(res_badge.matched_type, "badge")

        # Invalid IDs
        self.assertFalse(mgr.validate_id("not-an-email-or-phone").valid)
        self.assertFalse(mgr.validate_id("+123").valid)  # too few digits
        self.assertFalse(mgr.validate_id("alice@company.com", id_type="username").valid)  # disallowed type

        # Password policy checks
        good_pw = mgr.validate_password("ABcd12!xyz", identifier="alice@company.com")
        self.assertTrue(good_pw.valid, good_pw.violations)

        short_pw = mgr.validate_password("ABc12!")
        self.assertFalse(short_pw.valid)
        self.assertTrue(any("at least 10" in v for v in short_pw.violations))

        missing_caps = mgr.validate_password("Abcdef12!xyz")  # only 1 capital, needs 2
        self.assertFalse(missing_caps.valid)
        self.assertTrue(any("capital/uppercase" in v for v in missing_caps.violations))

        missing_num = mgr.validate_password("ABcdefg1!xyz")  # only 1 digit, needs 2
        self.assertFalse(missing_num.valid)
        self.assertTrue(any("number" in v for v in missing_num.violations))

        missing_special = mgr.validate_password("ABcdefg123xyz")
        self.assertFalse(missing_special.valid)
        self.assertTrue(any("special" in v for v in missing_special.violations))

        has_space = mgr.validate_password("ABcd 12!xyz")
        self.assertFalse(has_space.valid)
        self.assertTrue(any("whitespace" in v for v in has_space.violations))

        contains_id = mgr.validate_password("ABalice12!xyz", identifier="alice@company.com")
        self.assertFalse(contains_id.valid)
        self.assertTrue(any("identifier" in v for v in contains_id.violations))

    async def test_03_frontend_facade_id_password_oauth_pkce_refresh_and_introspect(self) -> None:
        cfg = {
            "default_provider": "corp_sso",
            "providers": {
                "corp_sso": {
                    "name": "Corp SSO",
                    "methods": ["oauth2", "id_password", "bearer_token"],
                    "endpoints": {
                        "base_url": self.mock_srv.base_url,
                        "authorize": "/oauth2/authorize",
                        "token": "/oauth2/token",
                        "login": {
                            "url": "/api/v1/auth/login",
                            "method": "POST",
                            "content_type": "application/json",
                            "id_field": "id",
                            "password_field": "password",
                            "id_type_field": "id_type",
                        },
                        "mfa_verify": "/api/v1/auth/mfa",
                        "userinfo": "/oauth2/userinfo",
                        "introspect": "/oauth2/introspect",
                        "revoke": "/oauth2/revoke",
                    },
                    "workflow": {
                        "default_method": "id_password",
                        "oauth_grant_type": "authorization_code_pkce",
                        "use_pkce": True,
                        "steps": {
                            "id_password": [
                                "validate_id",
                                "validate_password",
                                "authenticate_credentials",
                                "extract_tokens",
                                "fetch_userinfo",
                            ],
                            "oauth2": [
                                "oauth_authorize",
                                "oauth_exchange_code",
                                "extract_tokens",
                                "fetch_userinfo",
                            ],
                        },
                        "token_verification": "introspect",
                        "auto_refresh": True,
                    },
                    "validated_id_types": ["email", "phone"],
                    "password_policy": {
                        "min_length": 10,
                        "capital": 1,
                        "lowercase": 1,
                        "numbers": 1,
                        "special_characters": 1,
                    },
                    "oauth": {
                        "client_id": "fe_client",
                        "client_secret": "fe_secret",
                        "scope": ["openid", "profile", "mcp:tools"],
                        "redirect_uri": "http://127.0.0.1:8000/auth/oauth/callback",
                    },
                }
            },
        }

        facade = FrontendAuthFacade(cfg)
        try:
            # A. Policy violation rejected locally without calling login endpoint
            before_logins = len(self.mock_srv.login_calls)
            with self.assertRaises(FrontendAuthValidationError) as ctx_err:
                await facade.authenticate_with_id_password("alice@company.com", "weakpass")
            self.assertEqual(len(self.mock_srv.login_calls), before_logins)
            self.assertFalse(ctx_err.exception.password_validation.valid)

            # B. Valid email + password login + session caching
            s_email = await facade.authenticate_with_id_password("alice@company.com", "Str0ng!Pass1")
            self.assertEqual(s_email.user_id, "alice@company.com")
            self.assertEqual(s_email.id_type, "email")
            self.assertEqual(
                s_email.workflow_trace,
                [
                    "validate_id",
                    "validate_password",
                    "authenticate_credentials",
                    "extract_tokens",
                    "fetch_userinfo",
                ],
            )
            self.assertTrue(s_email.user_info.get("verified"))

            # Repeated call reuses cached session without hitting `/api/v1/auth/login` again
            calls_after_first = len(self.mock_srv.login_calls)
            s_email_cached = await facade.authenticate_with_id_password(
                "alice@company.com", "Str0ng!Pass1"
            )
            self.assertEqual(s_email.session_id, s_email_cached.session_id)
            self.assertEqual(len(self.mock_srv.login_calls), calls_after_first)

            # C. Valid phone + password login
            s_phone = await facade.authenticate_with_id_password("+33612345678", "Ph0ne#Secret99")
            self.assertEqual(s_phone.id_type, "phone")
            self.assertEqual(s_phone.user_id, "+33612345678")

            # D. MFA step support
            with self.assertRaises(FrontendAuthenticationFailedError):
                await facade.authenticate_with_id_password("mfa.user@company.com", "Mfa$Passw0rd1")
            s_mfa = await facade.authenticate_with_id_password(
                "mfa.user@company.com",
                "Mfa$Passw0rd1",
                mfa_code="654321",
                force_refresh=True,
            )
            self.assertIn("mfa_challenge", s_mfa.workflow_trace)

            # E. OAuth2 Authorization Code + PKCE S256
            auth_req = facade.create_oauth_authorization_url()
            self.assertIn("code_challenge=", auth_req["authorization_url"])
            self.assertEqual(auth_req["code_challenge_method"], "S256")
            self.mock_srv.register_authorization_code(
                "auth_code_pkce_1",
                sub="oauth.user@company.com",
                code_challenge=auth_req["code_challenge"],
            )
            s_oauth = await facade.exchange_oauth_code(
                "auth_code_pkce_1",
                state=auth_req["state"],
            )
            self.assertEqual(s_oauth.user_id, "oauth.user@company.com")
            self.assertIn("oauth_authorize", s_oauth.workflow_trace)
            self.assertIn("oauth_exchange_code", s_oauth.workflow_trace)

            # F. Automatic refresh when session expires
            old_tok = s_oauth.access_token
            s_oauth.expires_at = time.time() - 10
            refreshed = await facade.verify_token(old_tok)
            self.assertNotEqual(refreshed.access_token, old_tok)
            self.assertIn("refresh_token", refreshed.workflow_trace)

            # G. Remote RFC 7662 introspection of an uncached external token + revocation
            ext_facade = FrontendAuthFacade(cfg)
            try:
                verified_ext = await ext_facade.verify_token(refreshed.access_token)
                self.assertEqual(verified_ext.user_id, "oauth.user@company.com")

                await facade.revoke(session_id=refreshed.session_id)
                ext_facade2 = FrontendAuthFacade(cfg)
                try:
                    with self.assertRaises(FrontendAuthenticationFailedError):
                        await ext_facade2.verify_token(refreshed.access_token)
                finally:
                    await ext_facade2.close()
            finally:
                await ext_facade.close()
        finally:
            await facade.close()


class TestMCPServerFrontendAndBackendAuthIntegration(unittest.IsolatedAsyncioTestCase):
    """End-to-end tests of `server.py` combining `frontend_auth` + `backend_auth` + `MCPGateway`."""

    mock_srv: _MockCompanyAuthAndBackendServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.mock_srv = _MockCompanyAuthAndBackendServer().start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.mock_srv.stop()

    async def test_streamable_http_and_stdio_mcp_tool_calls_with_frontend_and_backend_auth(
        self,
    ) -> None:
        tools_payload = {
            "tools": [
                {
                    "identity": {
                        "name": "get_company_accounts",
                        "description": "List accounts from protected backend service",
                        "version": "1.0.0",
                    },
                    "connection": {
                        "method": "GET",
                        "url": f"{self.mock_srv.base_url}/backend/v1/accounts",
                        "auth_mechanism": "token",
                    },
                    "data": {"input": {}, "output": {"ok": "boolean"}},
                    "rate_limiting": {
                        "algorithm": "sliding_window",
                        "behavior": "429",
                        "scopes": {
                            "endpoint*user_id": {"limit": 2, "window_seconds": 60},
                        },
                    },
                }
            ]
        }

        frontend_auth_payload = {
            "default_provider": "company_auth",
            "providers": {
                "company_auth": {
                    "name": "Company Auth Server",
                    "methods": ["oauth2", "id_password", "bearer_token"],
                    "endpoints": {
                        "base_url": self.mock_srv.base_url,
                        "authorize": "/oauth2/authorize",
                        "token": "/oauth2/token",
                        "login": "/api/v1/auth/login",
                        "userinfo": "/oauth2/userinfo",
                        "introspect": "/oauth2/introspect",
                        "revoke": "/oauth2/revoke",
                    },
                    "workflow": {
                        "default_method": "id_password",
                        "use_pkce": True,
                        "token_verification": "userinfo",
                        "require_auth_for_tool_calls": True,
                        "protect_discovery_tools": False,
                        "propagate_user_to_gateway": True,
                        "propagate_token_to_backend": False,
                    },
                    "validated_id_types": ["email", "phone"],
                    "password_policy": {
                        "min_length": 10,
                        "capital": True,
                        "lowercase": True,
                        "numbers": True,
                        "special_characters": True,
                    },
                    "oauth": {
                        "client_id": "fe_client",
                        "client_secret": "fe_secret",
                        "scope": ["openid", "profile", "mcp:tools"],
                    },
                }
            },
        }

        with (
            tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", encoding="utf-8", delete=False
            ) as tools_f,
            tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", encoding="utf-8", delete=False
            ) as fe_f,
        ):
            json.dump(tools_payload, tools_f)
            tools_path = tools_f.name
            json.dump(frontend_auth_payload, fe_f)
            fe_cfg_path = fe_f.name

        port = _find_free_port()
        mcp_url = f"http://127.0.0.1:{port}/mcp"
        proc = subprocess.Popen(
            [
                sys.executable,
                str(SERVER_SCRIPT),
                "--transport",
                "streamable-http",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--tools-path",
                tools_path,
                "--frontend-auth-config",
                fe_cfg_path,
                "--api-base-url",
                self.mock_srv.base_url,
                "--token-url",
                f"{self.mock_srv.base_url}/backend/oauth/token",
                "--client-id",
                "backend_srv_id",
                "--client-secret",
                "backend_srv_secret",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        try:
            try:
                _wait_for_port("127.0.0.1", port)
            except TimeoutError:
                out = proc.stdout.read() if proc.stdout else ""
                err = proc.stderr.read() if proc.stderr else ""
                raise TimeoutError(f"Timed out waiting for server at 127.0.0.1:{port}.\nSTDOUT: {out}\nSTDERR: {err}")

            # 1. Verify `/readyz` & `/auth/providers` HTTP endpoints
            async with httpx.AsyncClient() as http_cli:
                ready_resp = await http_cli.get(f"http://127.0.0.1:{port}/readyz")
                self.assertEqual(ready_resp.status_code, 200)
                self.assertTrue(ready_resp.json()["frontend_auth_enabled"])

                prov_resp = await http_cli.get(f"http://127.0.0.1:{port}/auth/providers")
                self.assertEqual(prov_resp.status_code, 200)
                self.assertEqual(
                    prov_resp.json()["providers"]["company_auth"]["oauth"]["client_secret"],
                    "***REDACTED***",
                )

            # 2. Unauthenticated MCP client: discovery works, tool execution requires frontend auth
            async with Client(StreamableHttpTransport(url=mcp_url)) as unauth_cli:
                exposed = {t.name for t in await unauth_cli.list_tools()}
                self.assertEqual(
                    exposed,
                    {
                        "list_tools",
                        "filter_tools",
                        "search_tools",
                        "call_api",
                        "call_from_config",
                        "call_from_tool_id",
                    },
                )

                listed = _unwrap_mcp(await unauth_cli.call_tool("list_tools", {}))
                self.assertEqual(listed["total"], 1)

                denied = _unwrap_mcp(
                    await unauth_cli.call_tool(
                        "call_from_config",
                        {"tool_name": "get_company_accounts"},
                    )
                )
                self.assertEqual(denied["status_code"], 401)
                self.assertFalse(denied["success"])

                # Invalid password policy rejected with 400 before hitting third-party auth server
                bad_pw = _unwrap_mcp(
                    await unauth_cli.call_tool(
                        "call_from_config",
                        {
                            "tool_name": "get_company_accounts",
                            "frontend_auth": {
                                "method": "id_password",
                                "id": "alice@company.com",
                                "password": "short",
                            },
                        },
                    )
                )
                self.assertEqual(bad_pw["status_code"], 400)
                self.assertEqual(bad_pw["error_code"], "invalid_credentials_format")

                # Valid inline `id_password` authenticates via company_auth AND uses backend_auth for upstream API!
                ok1 = _unwrap_mcp(
                    await unauth_cli.call_tool(
                        "call_from_config",
                        {
                            "tool_name": "get_company_accounts",
                            "frontend_auth": {
                                "method": "id_password",
                                "id": "alice@company.com",
                                "password": "Str0ng!Pass1",
                            },
                        },
                    )
                )
                self.assertEqual(ok1["status_code"], 200)
                self.assertTrue(
                    ok1["data"]["backend_auth_header"].startswith("Bearer backend_srv_token_")
                )

                # Verify authenticated user_id (`alice@company.com`) propagated to MCPGateway rate limiter (limit=2)!
                ok2 = _unwrap_mcp(
                    await unauth_cli.call_tool(
                        "call_from_config",
                        {
                            "tool_name": "get_company_accounts",
                            "frontend_auth": {
                                "method": "id_password",
                                "id": "alice@company.com",
                                "password": "Str0ng!Pass1",
                            },
                        },
                    )
                )
                rate_limited = _unwrap_mcp(
                    await unauth_cli.call_tool(
                        "call_from_config",
                        {
                            "tool_name": "get_company_accounts",
                            "frontend_auth": {
                                "method": "id_password",
                                "id": "alice@company.com",
                                "password": "Str0ng!Pass1",
                            },
                        },
                    )
                )
                self.assertEqual(ok2["status_code"], 200)
                self.assertEqual(rate_limited["status_code"], 429)

            # 3. Client using `FrontendAuthFacade(fe_cfg_path)` to connect with phone + password
            #    and pass `Authorization: Bearer <token>` over Streamable HTTP transport headers
            client_facade = FrontendAuthFacade(fe_cfg_path)
            try:
                mcp_headers = await client_facade.get_mcp_auth_headers(
                    {
                        "method": "id_password",
                        "id": "+33612345678",
                        "password": "Ph0ne#Secret99",
                    }
                )
                async with Client(
                    StreamableHttpTransport(url=mcp_url, headers=mcp_headers)
                ) as phone_cli:
                    api_res = _unwrap_mcp(
                        await phone_cli.call_tool(
                            "call_api",
                            {"method": "GET", "url": "/backend/v1/accounts"},
                        )
                    )
                    self.assertEqual(api_res["status_code"], 200)
                    self.assertTrue(api_res["data"]["ok"])
            finally:
                await client_facade.close()

            # 4. Verify CLI argument parsing & programmatic `create_universal_mcp_server`
            parsed_args = parse_arguments(["--frontend-auth-config", fe_cfg_path])
            self.assertEqual(parsed_args.frontend_auth_config, fe_cfg_path)
            srv_obj = create_universal_mcp_server(
                mock_mode=True, frontend_auth_config=fe_cfg_path
            )
            self.assertIsNotNone(srv_obj.frontend_auth)
            self.assertIsNotNone(srv_obj.backend_auth)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
            for tmp_path in (tools_path, fe_cfg_path):
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
