"""
End-to-end and integration test suite for the Secure MCP Server (`server.py`),
using tool definitions from `/home/nicolas_meric_0/test_tool_library`.

Supports testing against:
1. An already-running Streamable-HTTP MCP server (via `MCP_SERVER_URL`, default
   `http://127.0.0.1:8000/mcp`) or an automatically launched subprocess server.
2. A subprocess MCP server over `stdio` transport with a live local mock OAuth2
   token server and upstream REST API (verifying token caching and 401 retry).
"""

import copy
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

from fastmcp import Client
from fastmcp.client.transports import StdioTransport, StreamableHttpTransport

CURRENT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = CURRENT_DIR if (CURRENT_DIR / "server.py").exists() or (CURRENT_DIR / "src" / "server.py").exists() else CURRENT_DIR.parent
for _extra_p in (
    PROJECT_ROOT / "src",
    PROJECT_ROOT,
    CURRENT_DIR,
    PROJECT_ROOT.parent / "secure-mcp-client" / "src",
    PROJECT_ROOT.parent / "secure-mcp-client",
):
    if _extra_p.exists() and str(_extra_p) not in sys.path:
        sys.path.insert(0, str(_extra_p))
SERVER_SCRIPT = (PROJECT_ROOT / "src" / "server.py") if (PROJECT_ROOT / "src" / "server.py").exists() else (PROJECT_ROOT / "server.py")


def resolve_test_tool_library() -> Optional[Path]:
    """Resolves the `test_tool_library` directory containing JSON tool definitions."""
    candidates = [
        os.getenv("TOOLS_PATH"),
        str(PROJECT_ROOT.parent / "test_tool_library"),
        str(Path.home() / "test_tool_library"),
    ]
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            return Path(candidate).resolve()
    return None


TOOLS_LIBRARY_PATH = resolve_test_tool_library()


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _is_tcp_port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _wait_for_port(host: str, port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _is_tcp_port_open(host, port, timeout=0.25):
            return
        time.sleep(0.1)
    raise TimeoutError(f"Timed out waiting for server at {host}:{port}")


def _unwrap_tool_result(result: Any) -> Dict[str, Any]:
    """Extracts the JSON dictionary returned by a FastMCP `call_tool` invocation."""
    if isinstance(result, dict):
        return result
    content = getattr(result, "content", None) or []
    for block in content:
        text = getattr(block, "text", None)
        if text:
            return json.loads(text)
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict):
        if list(structured.keys()) == ["result"] and isinstance(structured["result"], dict):
            return structured["result"]
        return structured
    data = getattr(result, "data", None)
    if isinstance(data, dict):
        return data
    raise AssertionError(f"Unable to unwrap MCP tool result: {result!r}")


class _MockUpstreamServer:
    """Local mock OAuth2 + REST API server so tests never hit live banking APIs."""

    def __init__(self) -> None:
        self.token_counter = 0
        self.token_requests: list[Dict[str, Any]] = []
        self.api_requests: list[Dict[str, Any]] = []
        self._lock = threading.Lock()

        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass  # Keep test output clean

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length", "0") or "0")
                return self.rfile.read(length) if length > 0 else b""

            def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _handle_all(self, method: str) -> None:
                parsed = urlparse(self.path)
                raw_body = self._read_body()
                headers_lower = {k.lower(): v for k, v in self.headers.items()}

                if method == "POST" and parsed.path == "/oauth2/token":
                    form = {
                        k: v[0] if len(v) == 1 else v
                        for k, v in parse_qs(raw_body.decode("utf-8")).items()
                    }
                    with parent._lock:
                        parent.token_counter += 1
                        token = f"test_oauth_token_{parent.token_counter}"
                        parent.token_requests.append(form)
                    if form.get("client_id") != "test_client" or form.get("client_secret") != "test_secret":
                        self._send_json(401, {"error": "invalid_client"})
                        return
                    self._send_json(
                        200,
                        {
                            "access_token": token,
                            "token_type": "Bearer",
                            "expires_in": 3600,
                        },
                    )
                    return

                json_body: Any = None
                if raw_body:
                    try:
                        json_body = json.loads(raw_body.decode("utf-8"))
                    except json.JSONDecodeError:
                        json_body = raw_body.decode("utf-8", errors="replace")

                query = {
                    k: v[0] if len(v) == 1 else v
                    for k, v in parse_qs(parsed.query).items()
                }
                record = {
                    "method": method,
                    "path": parsed.path,
                    "query": query,
                    "headers": headers_lower,
                    "json": json_body,
                }
                with parent._lock:
                    parent.api_requests.append(record)

                # Endpoint that rejects the first OAuth2 token to test 401 auto-refresh
                if parsed.path == "/v1/protected-401-once":
                    auth_header = headers_lower.get("authorization", "")
                    if auth_header == "Bearer test_oauth_token_1":
                        self._send_json(401, {"error": "token_expired"})
                        return
                    if not auth_header.startswith("Bearer test_oauth_token_"):
                        self._send_json(401, {"error": "missing_token"})
                        return

                self._send_json(
                    200,
                    {
                        "ok": True,
                        "echo": record,
                    },
                )

            def do_GET(self) -> None:
                self._handle_all("GET")

            def do_POST(self) -> None:
                self._handle_all("POST")

            def do_PUT(self) -> None:
                self._handle_all("PUT")

            def do_PATCH(self) -> None:
                self._handle_all("PATCH")

            def do_DELETE(self) -> None:
                self._handle_all("DELETE")

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> "_MockUpstreamServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5.0)


@unittest.skipUnless(
    TOOLS_LIBRARY_PATH and TOOLS_LIBRARY_PATH.is_dir(),
    "test_tool_library directory is required for live server integration tests",
)
class TestLiveStreamableHttpMCPServer(unittest.IsolatedAsyncioTestCase):
    """Tests the MCP server over Streamable HTTP loaded with `test_tool_library`."""

    upstream: _MockUpstreamServer
    server_proc: Optional[subprocess.Popen] = None
    mcp_url: str = ""

    @classmethod
    def setUpClass(cls) -> None:
        cls.upstream = _MockUpstreamServer().start()
        explicit_url = os.getenv("MCP_SERVER_URL")
        if explicit_url:
            parsed = urlparse(explicit_url)
            host = parsed.hostname or "127.0.0.1"
            port = parsed.port or 8000
            if _is_tcp_port_open(host, port):
                cls.mcp_url = explicit_url
                cls.server_proc = None
                return

        # Auto-launch an isolated MCP server subprocess on an ephemeral port
        free_port = _find_free_port()
        cls.mcp_url = f"http://127.0.0.1:{free_port}/mcp"
        cls.server_proc = subprocess.Popen(
            [
                sys.executable,
                str(SERVER_SCRIPT),
                "--transport",
                "streamable-http",
                "--host",
                "127.0.0.1",
                "--port",
                str(free_port),
                "--tools-path",
                str(TOOLS_LIBRARY_PATH),
                "--api-base-url",
                cls.upstream.base_url,
                "--mock-mode",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        _wait_for_port("127.0.0.1", free_port)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.server_proc is not None:
            cls.server_proc.terminate()
            try:
                cls.server_proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                cls.server_proc.kill()
            if cls.server_proc.stdout:
                cls.server_proc.stdout.close()
            if cls.server_proc.stderr:
                cls.server_proc.stderr.close()
        cls.upstream.stop()

    def _client(self) -> Client:
        return Client(StreamableHttpTransport(self.mcp_url))

    async def test_01_ping_and_exposed_mcp_tools(self) -> None:
        async with self._client() as client:
            try:
                await client.ping()
            except Exception as exc:
                if "Method not found" not in str(exc) and getattr(exc, "code", None) != -32601:
                    raise
            exposed_tools = await client.list_tools()
            names = {t.name for t in exposed_tools}
            self.assertEqual(
                names,
                {
                    "list_tools",
                    "filter_tools",
                    "search_tools",
                    "call_api",
                    "call_from_config",
                    "call_from_tool_id",
                },
            )

    async def test_02_list_tools_from_test_tool_library(self) -> None:
        async with self._client() as client:
            full = _unwrap_tool_result(await client.call_tool("list_tools", {}))
            self.assertEqual(full["total"], 21)
            self.assertEqual(full["offset"], 0)
            self.assertEqual(len(full["tools"]), 21)

            tool_names = {t["name"] for t in full["tools"]}
            for expected in (
                "get_accounting",
                "get_exchange_rate",
                "get_identity",
                "list_identities",
                "update_identity",
                "delete_document",
                "initiate_natural_person_onboarding",
            ):
                self.assertIn(expected, tool_names)

            # Verify secret safety and normalized metadata
            by_name = {t["name"]: t for t in full["tools"]}
            for tool in full["tools"]:
                self.assertNotIn("api_key", tool)
                self.assertNotIn("api_secret", tool)
                self.assertIn("annotations", tool)
                self.assertIn("readOnlyHint", tool["annotations"])
                self.assertIn("requireHITLHint", tool["annotations"])

            self.assertEqual(by_name["get_identity"]["auth_method"], "token")
            self.assertEqual(by_name["get_identity"]["auth_id"], "tagpay_auth")
            self.assertTrue(by_name["get_identity"]["annotations"]["readOnlyHint"])
            self.assertTrue(by_name["get_identity"]["annotations"]["requireHITLHint"])

            self.assertEqual(by_name["get_exchange_rate"]["auth_method"], "none")
            self.assertFalse(by_name["delete_document"]["annotations"]["readOnlyHint"])
            self.assertTrue(by_name["delete_document"]["annotations"]["requireHITLHint"])

            # Verify pagination
            page1 = _unwrap_tool_result(
                await client.call_tool("list_tools", {"limit": 5, "offset": 0})
            )
            page2 = _unwrap_tool_result(
                await client.call_tool("list_tools", {"limit": 5, "offset": 5})
            )
            self.assertEqual(page1["total"], 21)
            self.assertEqual(len(page1["tools"]), 5)
            self.assertEqual(len(page2["tools"]), 5)
            self.assertTrue(
                {t["name"] for t in page1["tools"]}.isdisjoint(
                    {t["name"] for t in page2["tools"]}
                )
            )

    async def test_03_filter_tools(self) -> None:
        async with self._client() as client:
            # Filter by name substring
            identity_tools = _unwrap_tool_result(
                await client.call_tool("filter_tools", {"name": "identit"})
            )
            self.assertEqual(
                {t["name"] for t in identity_tools["tools"]},
                {
                    "create_identity",
                    "get_identity",
                    "get_identity_available_statuses",
                    "list_identities",
                    "update_identity",
                    "identities_request_complementary_information",
                },
            )

            # Filter by annotations (e.g. readOnlyHint, requireHITLHint, title)
            ro = _unwrap_tool_result(
                await client.call_tool(
                    "filter_tools", {"annotations": {"readOnlyHint": True}}
                )
            )
            wo = _unwrap_tool_result(
                await client.call_tool(
                    "filter_tools", {"annotations": {"readOnlyHint": False}}
                )
            )
            hitl = _unwrap_tool_result(
                await client.call_tool(
                    "filter_tools", {"annotations": {"requireHITLHint": True}}
                )
            )
            by_title = _unwrap_tool_result(
                await client.call_tool(
                    "filter_tools",
                    {"annotations": {"title": "get_identity", "readOnlyHint": True}},
                )
            )
            non_matching = _unwrap_tool_result(
                await client.call_tool(
                    "filter_tools", {"annotations": {"unknownHint": True}}
                )
            )
            self.assertEqual(ro["total"], 9)
            self.assertEqual(wo["total"], 12)
            self.assertEqual(hitl["total"], 21)
            self.assertEqual([t["name"] for t in by_title["tools"]], ["get_identity"])
            self.assertEqual(non_matching["total"], 0)
            self.assertTrue(all(t["method"] == "GET" for t in ro["tools"]))
            self.assertTrue(all(t["method"] != "GET" for t in wo["tools"]))

            # Filter by required input parameters
            with_identity_id = _unwrap_tool_result(
                await client.call_tool("filter_tools", {"params": ["identityId"]})
            )
            self.assertEqual(with_identity_id["total"], 5)
            for tool in with_identity_id["tools"]:
                self.assertIn("identityId", tool["input"])

    async def test_04_search_tools(self) -> None:
        async with self._client() as client:
            fx = _unwrap_tool_result(
                await client.call_tool("search_tools", {"query": "currency"})
            )
            self.assertEqual([t["name"] for t in fx["tools"]], ["get_exchange_rate"])

            acc = _unwrap_tool_result(
                await client.call_tool("search_tools", {"query": "accounting"})
            )
            self.assertEqual([t["name"] for t in acc["tools"]], ["get_accounting"])

            onb = _unwrap_tool_result(
                await client.call_tool("search_tools", {"query": "onboarding"})
            )
            self.assertEqual(
                {t["name"] for t in onb["tools"]},
                {
                    "initiate_natural_person_onboarding",
                    "send_document_to_signing_process",
                },
            )

            limited = _unwrap_tool_result(
                await client.call_tool("search_tools", {"query": "document", "limit": 2})
            )
            self.assertEqual(len(limited["tools"]), 2)

    async def test_05_call_api_and_auth_modes(self) -> None:
        async with self._client() as client:
            # Managed mock OAuth2 token injection
            resp_bearer = _unwrap_tool_result(
                await client.call_tool(
                    "call_api",
                    {
                        "method": "GET",
                        "url": f"{self.upstream.base_url}/v1/identities",
                        "params": {"limit": 3},
                    },
                )
            )
            self.assertTrue(resp_bearer["success"])
            self.assertEqual(resp_bearer["status_code"], 200)
            echo_headers = resp_bearer["data"]["echo"]["headers"]
            self.assertTrue(
                echo_headers.get("authorization", "").startswith("Bearer mock_jwt_v")
            )
            self.assertEqual(resp_bearer["data"]["echo"]["query"], {"limit": "3"})

            # Explicit custom X-API-Key / X-API-Secret authentication
            resp_custom = _unwrap_tool_result(
                await client.call_tool(
                    "call_api",
                    {
                        "method": "POST",
                        "url": f"{self.upstream.base_url}/v1/events",
                        "body": {"event": "ping"},
                        "auth_config": {
                            "type": "custom",
                            "key": "custom-key-123",
                            "secret": "custom-secret-456",
                        },
                    },
                )
            )
            self.assertTrue(resp_custom["success"])
            custom_headers = resp_custom["data"]["echo"]["headers"]
            self.assertEqual(custom_headers.get("x-api-key"), "custom-key-123")
            self.assertEqual(custom_headers.get("x-api-secret"), "custom-secret-456")
            self.assertEqual(resp_custom["data"]["echo"]["json"], {"event": "ping"})

    async def test_06_call_from_config_with_library_definitions(self) -> None:
        async with self._client() as client:
            # 1. Server-side registry lookup + missing path parameter validation
            missing_param = _unwrap_tool_result(
                await client.call_tool(
                    "call_from_config",
                    {"tool_name": "get_identity", "inputs": {}},
                )
            )
            self.assertFalse(missing_param["success"])
            self.assertEqual(missing_param["status_code"], 400)
            self.assertIn("identityId", missing_param["error"])

            # 2. Execute `get_identity` from `test_tool_library/get_identity.json`
            #    pointing at our local mock upstream server
            with open(TOOLS_LIBRARY_PATH / "get_identity.json", "r", encoding="utf-8") as f:
                get_identity_cfg = json.load(f)
            get_identity_cfg["tools"][0]["connection"]["url"] = (
                f"{self.upstream.base_url}/api/service-domain/v1/identities/{{identityId}}"
            )
            res_identity = _unwrap_tool_result(
                await client.call_tool(
                    "call_from_config",
                    {
                        "config": get_identity_cfg,
                        "tool_name": "get_identity",
                        "inputs": {"identityId": "ident_42"},
                    },
                )
            )
            self.assertTrue(res_identity["success"])
            self.assertEqual(
                res_identity["data"]["echo"]["path"],
                "/api/service-domain/v1/identities/ident_42",
            )
            self.assertTrue(
                res_identity["data"]["echo"]["headers"]
                .get("authorization", "")
                .startswith("Bearer mock_jwt_v")
            )

            # 3. Execute `get_exchange_rate` from `currency_convertor.json`
            #    verifying `{{currency_date}}` double-brace interpolation & query params
            with open(TOOLS_LIBRARY_PATH / "currency_convertor.json", "r", encoding="utf-8") as f:
                fx_cfg = json.load(f)
            fx_cfg["tools"][0]["connection"]["url"] = (
                f"{self.upstream.base_url}/fx/{{{{currency_date}}}}"
            )
            res_fx = _unwrap_tool_result(
                await client.call_tool(
                    "call_from_config",
                    {
                        "config": fx_cfg,
                        "tool_name": "get_exchange_rate",
                        "inputs": {
                            "currency_date": "2026-11-24",
                            "from": "EUR",
                            "to": "USD",
                        },
                    },
                )
            )
            self.assertTrue(res_fx["success"])
            self.assertEqual(res_fx["data"]["echo"]["path"], "/fx/2026-11-24")
            self.assertEqual(
                res_fx["data"]["echo"]["query"], {"from": "EUR", "to": "USD"}
            )

            # 4. Execute `update_identity` from `identities.json`
            #    verifying PATCH body and `Skaleet_Resource_Version -> Skaleet-Resource-Version` mapping
            with open(TOOLS_LIBRARY_PATH / "identities.json", "r", encoding="utf-8") as f:
                identities_cfg = copy.deepcopy(json.load(f))
            for tool in identities_cfg["tools"]:
                if tool["identity"]["name"] == "update_identity":
                    tool["connection"]["url"] = (
                        f"{self.upstream.base_url}/api/service-domain/v1/identities/{{identityId}}"
                    )
            res_patch = _unwrap_tool_result(
                await client.call_tool(
                    "call_from_config",
                    {
                        "config": identities_cfg,
                        "tool_name": "update_identity",
                        "inputs": {
                            "identityId": "ident_99",
                            "Skaleet_Resource_Version": "v7",
                            "externalId": "ext_99",
                        },
                    },
                )
            )
            self.assertTrue(res_patch["success"])
            self.assertEqual(res_patch["data"]["echo"]["method"], "PATCH")
            self.assertEqual(
                res_patch["data"]["echo"]["path"],
                "/api/service-domain/v1/identities/ident_99",
            )
            self.assertEqual(
                res_patch["data"]["echo"]["json"],
                {"Skaleet-Resource-Version": "v7", "externalId": "ext_99"},
            )

    async def test_07_mcp_client_sdk_and_cli(self) -> None:
        from mcp_client import SecureMCPClient, _run_cli_async

        async with SecureMCPClient(self.mcp_url) as mcp_cli:
            self.assertTrue(await mcp_cli.ping())

            mcp_tools = await mcp_cli.list_mcp_tools()
            self.assertEqual(
                {t["name"] for t in mcp_tools},
                {
                    "list_tools",
                    "filter_tools",
                    "search_tools",
                    "call_api",
                    "call_from_config",
                    "call_from_tool_id",
                },
            )

            listed = await mcp_cli.list_tools(limit=3, offset=0)
            self.assertEqual(listed["total"], 21)
            self.assertEqual(len(listed["tools"]), 3)

            filtered = await mcp_cli.filter_tools(annotations={"readOnlyHint": True})
            self.assertEqual(filtered["total"], 9)

            searched = await mcp_cli.search_tools("currency")
            self.assertEqual([t["name"] for t in searched["tools"]], ["get_exchange_rate"])

            api_res = await mcp_cli.call_api(
                "POST",
                f"{self.upstream.base_url}/v1/from-mcp-client",
                body={"hello": "world"},
            )
            self.assertTrue(api_res["success"])
            self.assertEqual(api_res["data"]["echo"]["json"], {"hello": "world"})

            cfg_err = await mcp_cli.call_from_config(tool_name="get_identity", inputs={})
            self.assertEqual(cfg_err["status_code"], 400)

            generic_res = await mcp_cli.call_tool("search_tools", {"query": "accounting"})
            self.assertEqual([t["name"] for t in generic_res["tools"]], ["get_accounting"])

        # Also verify the CLI runner (`python3 mcp_client.py --url ... call-api ...`)
        cli_filter_res = await _run_cli_async(
            [
                "--url",
                self.mcp_url,
                "filter-tools",
                "--annotations",
                '{"readOnlyHint": true}',
            ]
        )
        self.assertEqual(cli_filter_res["total"], 9)

        cli_api_res = await _run_cli_async(
            [
                "--url",
                self.mcp_url,
                "call-api",
                "GET",
                "/v1/cli-check",
                "--params",
                '{"page": 2}',
            ]
        )
        self.assertTrue(cli_api_res["success"])
        self.assertEqual(cli_api_res["data"]["echo"]["path"], "/v1/cli-check")
        self.assertEqual(cli_api_res["data"]["echo"]["query"], {"page": "2"})


@unittest.skipUnless(
    TOOLS_LIBRARY_PATH and TOOLS_LIBRARY_PATH.is_dir(),
    "test_tool_library directory is required for live server integration tests",
)
class TestStdioTransportAndOAuth2Renewal(unittest.IsolatedAsyncioTestCase):
    """Tests `stdio` transport and automatic OAuth2 token acquisition + 401 refresh."""

    upstream: _MockUpstreamServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.upstream = _MockUpstreamServer().start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.upstream.stop()

    async def test_stdio_transport_and_401_oauth2_token_refresh(self) -> None:
        transport = StdioTransport(
            command=sys.executable,
            args=[
                str(SERVER_SCRIPT),
                "--transport",
                "stdio",
                "--tools-path",
                str(TOOLS_LIBRARY_PATH),
                "--client-id",
                "test_client",
                "--client-secret",
                "test_secret",
                "--token-url",
                f"{self.upstream.base_url}/oauth2/token",
                "--api-base-url",
                self.upstream.base_url,
                "--scope",
                "identities:read identities:write",
            ],
            keep_alive=False,
        )
        async with Client(transport) as client:
            # Verify `test_tool_library` loaded over stdio
            listed = _unwrap_tool_result(await client.call_tool("list_tools", {}))
            self.assertEqual(listed["total"], 21)

            # First call fetches `test_oauth_token_1`, receives 401 from
            # `/v1/protected-401-once`, automatically refreshes to `test_oauth_token_2`,
            # retries, and succeeds with 200 OK!
            protected_resp = _unwrap_tool_result(
                await client.call_tool(
                    "call_api",
                    {
                        "method": "GET",
                        "url": "/v1/protected-401-once",
                    },
                )
            )
            self.assertTrue(protected_resp["success"])
            self.assertEqual(protected_resp["status_code"], 200)
            self.assertEqual(
                protected_resp["data"]["echo"]["headers"].get("authorization"),
                "Bearer test_oauth_token_2",
            )
            self.assertEqual(self.upstream.token_counter, 2)

            # Subsequent call reuses cached `test_oauth_token_2` without extra token fetch
            cached_resp = _unwrap_tool_result(
                await client.call_tool(
                    "call_api",
                    {
                        "method": "GET",
                        "url": "/v1/accounting-check",
                    },
                )
            )
            self.assertTrue(cached_resp["success"])
            self.assertEqual(self.upstream.token_counter, 2)
            self.assertEqual(
                cached_resp["data"]["echo"]["headers"].get("authorization"),
                "Bearer test_oauth_token_2",
            )

    async def test_server_config_json_file_and_cli_overrides(self) -> None:
        from server import create_universal_mcp_server, parse_arguments

        cfg_payload = {
            "client_id": "test_client",
            "client_secret": "test_secret",
            "token_url": f"{self.upstream.base_url}/oauth2/token",
            "api_base_url": self.upstream.base_url,
            "scope": ["identities:read", "identities:write"],
            "mock_mode": True,
            "registry_source": "json",
            "tools_path": str(TOOLS_LIBRARY_PATH),
            "transport": "stdio",
            "host": "0.0.0.0",
            "port": 9090,
        }
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False
        ) as tmp:
            json.dump(cfg_payload, tmp)
            cfg_path = tmp.name

        try:
            # 1. Verify `parse_arguments` reads all options from `--server-config`
            parsed = parse_arguments(["--server-config", cfg_path])
            self.assertEqual(parsed.client_id, "test_client")
            self.assertEqual(parsed.client_secret, "test_secret")
            self.assertEqual(parsed.scope, "identities:read identities:write")
            self.assertTrue(parsed.mock_mode)
            self.assertEqual(parsed.registry_source, "json")
            self.assertEqual(parsed.tools_path, str(TOOLS_LIBRARY_PATH))
            self.assertEqual(parsed.transport, "stdio")
            self.assertEqual(parsed.host, "0.0.0.0")
            self.assertEqual(parsed.port, 9090)

            # 2. Verify explicit CLI flags override values from `server_config`
            overridden = parse_arguments(
                ["-f", cfg_path, "--port", "9191", "--no-mock-mode", "--host", "127.0.0.1"]
            )
            self.assertEqual(overridden.port, 9191)
            self.assertFalse(overridden.mock_mode)
            self.assertEqual(overridden.host, "127.0.0.1")

            # 3. Verify programmatic `create_universal_mcp_server(server_config=...)`
            srv = create_universal_mcp_server(server_config=cfg_path)
            self.assertEqual(len(srv.registry.tools), 21)

            # 4. Launch `server.py` passing ONLY `--server-config <cfg_path>`
            transport = StdioTransport(
                command=sys.executable,
                args=[str(SERVER_SCRIPT), "--server-config", cfg_path],
                keep_alive=False,
            )
            async with Client(transport) as client:
                listed = _unwrap_tool_result(await client.call_tool("list_tools", {}))
                self.assertEqual(listed["total"], 21)

                resp = _unwrap_tool_result(
                    await client.call_tool(
                        "call_api",
                        {"method": "GET", "url": "/v1/from-server-config"},
                    )
                )
                self.assertTrue(resp["success"])
                self.assertTrue(
                    resp["data"]["echo"]["headers"]
                    .get("authorization", "")
                    .startswith("Bearer mock_jwt_v")
                )
        finally:
            if os.path.exists(cfg_path):
                os.remove(cfg_path)


class _MockVaultServer:
    """In-memory HashiCorp Vault KV v2 + KV v1 + AppRole HTTP server for testing."""

    def __init__(self) -> None:
        self.kv2_versions: Dict[str, list[Optional[Dict[str, Any]]]] = {}
        self.kv2_metadata: Dict[str, Dict[str, str]] = {}
        self.kv1_store: Dict[str, Dict[str, Any]] = {}
        self.valid_tokens = {"root-test-token", "approle-issued-token"}
        self.seen_namespaces: list[str] = []
        self._lock = threading.Lock()

        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def _read_json(self) -> Dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length <= 0:
                    return {}
                return json.loads(self.rfile.read(length).decode("utf-8"))

            def _send(self, status: int, payload: Optional[Dict[str, Any]] = None) -> None:
                raw = json.dumps(payload).encode("utf-8") if payload is not None else b""
                self.send_response(status)
                if raw:
                    self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                if raw:
                    self.wfile.write(raw)

            def _check_auth(self) -> bool:
                ns = self.headers.get("X-Vault-Namespace")
                if ns:
                    parent.seen_namespaces.append(ns)
                tok = self.headers.get("X-Vault-Token", "")
                if tok not in parent.valid_tokens:
                    self._send(403, {"errors": ["permission denied"]})
                    return False
                return True

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                body = self._read_json()

                if parsed.path == "/v1/auth/approle/login":
                    if body.get("role_id") == "my-role" and body.get("secret_id") == "my-secret":
                        self._send(200, {"auth": {"client_token": "approle-issued-token"}})
                    else:
                        self._send(401, {"errors": ["invalid role or secret id"]})
                    return

                if not self._check_auth():
                    return

                if parsed.path.startswith("/v1/secret/data/"):
                    key = parsed.path[len("/v1/secret/data/"):]
                    with parent._lock:
                        vers = parent.kv2_versions.setdefault(key, [])
                        vers.append(dict(body.get("data") or {}))
                        ver_num = len(vers)
                    self._send(200, {"data": {"version": ver_num}})
                    return

                if parsed.path.startswith("/v1/secret/metadata/"):
                    key = parsed.path[len("/v1/secret/metadata/"):]
                    with parent._lock:
                        parent.kv2_metadata[key] = dict(body.get("custom_metadata") or {})
                    self._send(204)
                    return

                if parsed.path.startswith("/v1/secret/destroy/"):
                    key = parsed.path[len("/v1/secret/destroy/"):]
                    with parent._lock:
                        vers = parent.kv2_versions.get(key, [])
                        for v in body.get("versions") or []:
                            idx = int(v) - 1
                            if 0 <= idx < len(vers):
                                vers[idx] = None
                    self._send(204)
                    return

                if parsed.path.startswith("/v1/kv1/"):
                    key = parsed.path[len("/v1/kv1/"):]
                    with parent._lock:
                        parent.kv1_store[key] = dict(body)
                    self._send(204)
                    return

                self._send(404, {"errors": ["unsupported path"]})

            def do_GET(self) -> None:
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                query = parse_qs(parsed.query)

                if parsed.path.startswith("/v1/secret/data/"):
                    key = parsed.path[len("/v1/secret/data/"):]
                    with parent._lock:
                        vers = parent.kv2_versions.get(key)
                        if not vers:
                            self._send(404, {"errors": ["secret not found"]})
                            return
                        ver_param = (query.get("version") or [None])[0]
                        idx = (int(ver_param) - 1) if ver_param else (len(vers) - 1)
                        if idx < 0 or idx >= len(vers) or vers[idx] is None:
                            self._send(404, {"errors": ["secret version destroyed or missing"]})
                            return
                        data = vers[idx]
                    self._send(
                        200,
                        {"data": {"data": data, "metadata": {"version": idx + 1}}},
                    )
                    return

                if parsed.path.startswith("/v1/secret/metadata"):
                    sub = parsed.path[len("/v1/secret/metadata"):].strip("/")
                    if (query.get("list") or [None])[0] == "true":
                        prefix = f"{sub}/" if sub else ""
                        with parent._lock:
                            keys = sorted(
                                k[len(prefix):]
                                for k in parent.kv2_versions
                                if k.startswith(prefix)
                            )
                        if not keys:
                            self._send(404, {"errors": []})
                            return
                        self._send(200, {"data": {"keys": keys}})
                        return

                    with parent._lock:
                        if sub not in parent.kv2_versions and sub not in parent.kv2_metadata:
                            self._send(404, {"errors": []})
                            return
                        meta = parent.kv2_metadata.get(sub, {})
                    self._send(200, {"data": {"custom_metadata": meta}})
                    return

                if parsed.path.startswith("/v1/kv1/"):
                    key = parsed.path[len("/v1/kv1/"):]
                    with parent._lock:
                        if key not in parent.kv1_store:
                            self._send(404, {"errors": ["not found"]})
                            return
                        data = parent.kv1_store[key]
                    self._send(200, {"data": data})
                    return

                self._send(404, {"errors": []})

            def do_DELETE(self) -> None:
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                if parsed.path.startswith("/v1/secret/metadata/"):
                    key = parsed.path[len("/v1/secret/metadata/"):]
                    with parent._lock:
                        parent.kv2_versions.pop(key, None)
                        parent.kv2_metadata.pop(key, None)
                    self._send(204)
                    return
                self._send(404, {"errors": []})

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> "_MockVaultServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5.0)


class TestHashiCorpVaultSecretManager(unittest.TestCase):
    """Tests HashiCorp Vault support in `secret_manager.py` (KV v2, KV v1, AppRole, labels, versions)."""

    vault: _MockVaultServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.vault = _MockVaultServer().start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.vault.stop()

    def test_vault_kv_v2_lifecycle_versions_and_labels(self) -> None:
        import secret_manager as sm

        opts = {
            "provider": "vault",
            "vault_addr": self.vault.base_url,
            "vault_token": "root-test-token",
            "namespace": "banking/prod",
        }

        # Create v1 and v2 of a string secret under project prefix "skaleet"
        sm.create_secret("oauth_secret", "skaleet", "secret_v1", labels={"env": "dev"}, **opts)
        sm.create_secret("oauth_secret", "skaleet", "secret_v2", **opts)

        self.assertEqual(sm.get_secret("oauth_secret", "skaleet", **opts), "secret_v2")
        self.assertEqual(
            sm.get_secret("oauth_secret", "skaleet", version_id="1", **opts), "secret_v1"
        )
        self.assertEqual(sm.access_secret("skaleet", "oauth_secret", **opts), "secret_v2")
        self.assertIn("banking/prod", self.vault.seen_namespaces)

        # Structured dictionary secret + `secret_key` field lookup
        sm.create_secret(
            "api_creds",
            "skaleet",
            {"client_id": "cid_1", "client_secret": "csec_1"},
            **opts,
        )
        self.assertEqual(
            sm.get_secret("api_creds", "skaleet", secret_key="client_secret", **opts),
            "csec_1",
        )

        # List secrets and filter
        self.assertEqual(
            sm.list_secrets("skaleet", **opts), ["api_creds", "oauth_secret"]
        )
        self.assertEqual(
            sm.list_secrets("skaleet", filter_str="oauth", **opts), ["oauth_secret"]
        )

        # Update labels (KV v2 custom_metadata merge)
        updated_meta = sm.update_secret_labels(
            "oauth_secret", "skaleet", {"team": "core"}, **opts
        )
        self.assertEqual(
            updated_meta["custom_metadata"], {"env": "dev", "team": "core"}
        )

        # Destroy version 1 while version 2 remains accessible
        sm.delete_secret_version("oauth_secret", "skaleet", version_id="1", **opts)
        with self.assertRaises(sm.VaultError):
            sm.get_secret("oauth_secret", "skaleet", version_id="1", **opts)
        self.assertEqual(
            sm.get_secret("oauth_secret", "skaleet", version_id="2", **opts), "secret_v2"
        )

        # Delete entire secret
        sm.delete_secret("oauth_secret", "skaleet", **opts)
        with self.assertRaises(sm.VaultError):
            sm.get_secret("oauth_secret", "skaleet", **opts)

    def test_vault_approle_auth_env_provider_and_kv_v1(self) -> None:
        import secret_manager as sm

        # AppRole authentication + KV v1 engine via SecretManager class
        mgr_kv1 = sm.SecretManager(
            provider="hashicorp_vault",
            vault_addr=self.vault.base_url,
            mount_point="kv1",
            kv_version=1,
            role_id="my-role",
            secret_id="my-secret",
        )
        mgr_kv1.create_secret("legacy/token", payload="kv1_secret_value")
        self.assertEqual(mgr_kv1.get_secret("legacy/token"), "kv1_secret_value")

        # Environment variable selection (`SECRET_MANAGER_PROVIDER=vault`)
        old_env = {
            k: os.environ.get(k)
            for k in ("SECRET_MANAGER_PROVIDER", "VAULT_ADDR", "VAULT_TOKEN")
        }
        try:
            os.environ["SECRET_MANAGER_PROVIDER"] = "vault"
            os.environ["VAULT_ADDR"] = self.vault.base_url
            os.environ["VAULT_TOKEN"] = "root-test-token"
            sm.create_secret("env_configured_secret", payload="from_env_vault")
            self.assertEqual(sm.get_secret("env_configured_secret"), "from_env_vault")
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


@unittest.skipUnless(
    TOOLS_LIBRARY_PATH and TOOLS_LIBRARY_PATH.is_dir(),
    "test_tool_library directory is required for live server integration tests",
)
class TestServerSecretManagerCredentials(unittest.IsolatedAsyncioTestCase):
    """Tests resolving OAuth2 client_id and client_secret in `server.py` via Vault & Google Secret Manager."""

    upstream: _MockUpstreamServer
    vault: _MockVaultServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.upstream = _MockUpstreamServer().start()
        cls.vault = _MockVaultServer().start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.vault.stop()
        cls.upstream.stop()

    async def test_server_resolves_credentials_from_vault_using_env_key(self) -> None:
        import secret_manager as sm
        from server import create_universal_mcp_server

        # Seed OAuth2 client_id and client_secret into the local mock Vault
        sm.create_secret(
            "mcp_client_id",
            project_id="skaleet",
            payload="test_client",
            provider="vault",
            vault_addr=self.vault.base_url,
            vault_token="root-test-token",
        )
        sm.create_secret(
            "mcp_client_secret",
            project_id="skaleet",
            payload="test_secret",
            provider="vault",
            vault_addr=self.vault.base_url,
            vault_token="root-test-token",
        )

        # 1. Passing a clear-text Vault token directly in config (not an env var) must fail
        bad_cfg = {
            "secret_manager": {
                "provider": "vault",
                "vault_addr": self.vault.base_url,
                "key": "root-test-token",  # Not a set environment variable!
                "project_id": "skaleet",
                "client_id_secret": "mcp_client_id",
                "client_secret_secret": "mcp_client_secret",
            }
        }
        with self.assertRaises(ValueError):
            create_universal_mcp_server(server_config=bad_cfg)

        # 2. Passing the env var name (`CUSTOM_VAULT_ACCESS_KEY`) resolves secrets and authenticates OAuth2
        cfg = {
            "secret_manager": {
                "provider": "vault",
                "vault_addr": self.vault.base_url,
                "key": "CUSTOM_VAULT_ACCESS_KEY",
                "project_id": "skaleet",
                "client_id_secret": "mcp_client_id",
                "client_secret_secret": "mcp_client_secret",
            },
            "token_url": f"{self.upstream.base_url}/oauth2/token",
            "api_base_url": self.upstream.base_url,
            "tools_path": str(TOOLS_LIBRARY_PATH),
            "transport": "stdio",
        }
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False
        ) as tmp:
            json.dump(cfg, tmp)
            cfg_path = tmp.name

        try:
            env = dict(os.environ)
            env["CUSTOM_VAULT_ACCESS_KEY"] = "root-test-token"
            transport = StdioTransport(
                command=sys.executable,
                args=[str(SERVER_SCRIPT), "--server-config", cfg_path],
                env=env,
                keep_alive=False,
            )
            async with Client(transport) as client:
                resp = _unwrap_tool_result(
                    await client.call_tool(
                        "call_api",
                        {"method": "GET", "url": "/v1/vault-backed-oauth"},
                    )
                )
                self.assertTrue(resp["success"])
                self.assertEqual(resp["status_code"], 200)
                self.assertTrue(
                    resp["data"]["echo"]["headers"]
                    .get("authorization", "")
                    .startswith("Bearer test_oauth_token_")
                )
        finally:
            if os.path.exists(cfg_path):
                os.remove(cfg_path)

    def test_server_resolves_credentials_from_google_secret_manager(self) -> None:
        from server import create_universal_mcp_server

        fake_secrets = {
            "projects/demo-gcp-proj/secrets/gcp-cid/versions/latest": b"gcp_resolved_id",
            "projects/demo-gcp-proj/secrets/gcp-csec/versions/latest": b"gcp_resolved_secret",
        }

        def fake_access_secret_version(request: Dict[str, Any]) -> Any:
            resp = MagicMock()
            resp.payload.data = fake_secrets[request["name"]]
            return resp

        fake_client = MagicMock()
        fake_client.access_secret_version.side_effect = fake_access_secret_version
        fake_creds = object()

        old_val = os.environ.get("GCP_SA_KEY_PATH_ENV")
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False
        ) as sa_tmp:
            json.dump({"type": "service_account", "project_id": "demo-gcp-proj"}, sa_tmp)
            sa_path = sa_tmp.name

        try:
            os.environ["GCP_SA_KEY_PATH_ENV"] = sa_path
            with (
                patch(
                    "google.oauth2.service_account.Credentials.from_service_account_file",
                    return_value=fake_creds,
                ) as mock_sa,
                patch(
                    "secret_manager.secretmanager.SecretManagerServiceClient",
                    return_value=fake_client,
                ) as mock_sm_cls,
            ):
                srv = create_universal_mcp_server(
                    server_config={
                        "secret_manager": {
                            "provider": "google secret manager",
                            "project_id": "demo-gcp-proj",
                            "key": "GCP_SA_KEY_PATH_ENV",
                            "client_id_secret": "gcp-cid",
                            "client_secret_secret": "gcp-csec",
                        },
                        "tools_path": str(TOOLS_LIBRARY_PATH),
                    }
                )
                mock_sa.assert_called_once_with(sa_path)
                mock_sm_cls.assert_called_with(credentials=fake_creds)
                self.assertEqual(srv.token_manager.client_id, "gcp_resolved_id")
                self.assertEqual(srv.token_manager.client_secret, "gcp_resolved_secret")
        finally:
            if old_val is None:
                os.environ.pop("GCP_SA_KEY_PATH_ENV", None)
            else:
                os.environ["GCP_SA_KEY_PATH_ENV"] = old_val
            if os.path.exists(sa_path):
                os.remove(sa_path)


class TestToolRegistryFilterAnnotations(unittest.TestCase):
    """Unit tests for ToolRegistry.filter() with custom and default annotations."""

    def test_filter_by_annotations(self) -> None:
        from tool_registry import ToolRegistry

        reg = ToolRegistry(
            "memory",
            tools=[
                {
                    "identity": {"name": "read_users"},
                    "connection": {"method": "GET", "url": "https://api.example.com/users"},
                    "annotations": {"domain": "iam", "tier": 1},
                },
                {
                    "identity": {"name": "delete_user"},
                    "connection": {"method": "DELETE", "url": "https://api.example.com/users/{id}"},
                    "data": {"input": {"id": "string"}},
                    "annotations": {"destructiveHint": True, "domain": "iam", "tier": 2},
                },
                {
                    "identity": {"name": "list_invoices"},
                    "connection": {"method": "GET", "url": "https://api.example.com/invoices"},
                    "annotations": {"domain": "billing", "requireHITLHint": False},
                },
            ],
        )

        # Single boolean annotation
        ro = reg.filter(annotations={"readOnlyHint": True})
        self.assertEqual([t["identity"]["name"] for t in ro["tools"]], ["read_users", "list_invoices"])

        # Custom string/int annotations (all pairs must match)
        iam_t2 = reg.filter(annotations={"domain": "iam", "tier": 2})
        self.assertEqual([t["identity"]["name"] for t in iam_t2["tools"]], ["delete_user"])

        # Overridden default annotation
        no_hitl = reg.filter(annotations={"requireHITLHint": False})
        self.assertEqual([t["identity"]["name"] for t in no_hitl["tools"]], ["list_invoices"])

        # Strict bool vs int matching (tier=1 must not match tier=True, readOnlyHint=1 must not match True)
        self.assertEqual(reg.filter(annotations={"tier": True})["total"], 0)
        self.assertEqual(reg.filter(annotations={"readOnlyHint": 1})["total"], 0)

        # Combined with name/params filters
        combined = reg.filter(name="user", params=["id"], annotations={"destructiveHint": True})
        self.assertEqual([t["identity"]["name"] for t in combined["tools"]], ["delete_user"])


from test_gateway import (  # noqa: E402,F401
    TestGatewayServerMCPIntegration,
    TestGatewayUnitAndStrategies,
)


if __name__ == "__main__":
    if TOOLS_LIBRARY_PATH:
        print(f"Using tool definitions from: {TOOLS_LIBRARY_PATH}")
    unittest.main(verbosity=2)
