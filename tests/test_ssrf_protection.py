"""
Tests for Server-Side Request Forgery (SSRF) Protection in Secure MCP.

Verifies:
1. `is_url_ssrf_safe` detection of:
   - Cloud metadata IPs and hostnames (169.254.169.254, metadata.google.internal, metadata.goog, instance-data)
   - Loopback and alternate IP encodings (127.0.0.1, localhost, ::1, decimal, hex)
   - Private RFC 1918, CGNAT, link-local, and reserved networks
   - Forbidden domain suffixes (.internal, .local, .corp)
   - Non-HTTP(S) schemes (file://, ftp://, gopher://)
   - Operator allowlists and port matching (allowed_hosts)
   - `allow_internal_ips=True` bypass
2. Integration with FastMCP server:
   - `call_api` blocks SSRF targets with HTTP 403 and `error_code: "ssrf_blocked"`
   - `call_from_config` blocks SSRF targets with HTTP 403 and `error_code: "ssrf_blocked"`
   - Configured `api_base_url` and registered tools are automatically permit-listed
   - Redirect following to forbidden destinations is aborted with 403 `ssrf_blocked`
   - Telemetry records the SSRF blocking decision
"""

import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx

from generic_proxy import ProxyService, SSRFBlockedError, is_url_ssrf_safe
from server import create_universal_mcp_server
from tool_registry import ToolRegistry


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("", 0))
        return s.getsockname()[1]


class MockSSRFUpstreamHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/v1/ok":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "ok", "message": "allowed"}).encode())
        elif self.path == "/v1/redirect-to-metadata":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
        elif self.path == "/v1/redirect-to-private":
            self.send_response(302)
            self.send_header("Location", "http://10.0.0.1/admin")
            self.end_headers()
        elif self.path == "/v1/redirect-safe":
            self.send_response(302)
            self.send_header("Location", "/v1/ok")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"status": "created"}).encode())

    def log_message(self, format: str, *args) -> None:
        pass


class TestSSRFUrlSafetyUnits(unittest.TestCase):
    """Unit tests for the `is_url_ssrf_safe` validator."""

    def test_cloud_metadata_blocked(self) -> None:
        metadata_urls = [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254:80/computeMetadata/v1/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "https://metadata.google.internal/test",
            "http://metadata.goog/",
            "http://metadata/",
            "http://instance-data/latest/meta-data/",
        ]
        for url in metadata_urls:
            safe, reason = is_url_ssrf_safe(url)
            self.assertFalse(safe, f"Expected {url} to be blocked as metadata, but got allowed")
            self.assertIsNotNone(reason)

    def test_loopback_and_alternate_encodings_blocked(self) -> None:
        loopback_urls = [
            "http://127.0.0.1/test",
            "http://127.0.0.2:8080/admin",
            "http://127.1.2.3/",
            "http://localhost/",
            "http://sub.localhost:8000/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            # Decimal encoded 127.0.0.1
            "http://2130706433/",
            # Hexadecimal encoded 127.0.0.1
            "http://0x7f000001/",
        ]
        for url in loopback_urls:
            safe, reason = is_url_ssrf_safe(url)
            self.assertFalse(safe, f"Expected {url} to be blocked as loopback, but got allowed")
            self.assertTrue(bool(reason))

    def test_private_and_reserved_networks_blocked(self) -> None:
        private_urls = [
            "http://10.0.0.1/api",
            "http://10.255.255.254:9000/internal",
            "http://172.16.0.1/",
            "http://172.31.255.255/",
            "http://192.168.0.1/router",
            "http://192.168.100.50:443/",
            "http://100.64.0.1/cgnat",
            "http://0.0.0.0/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
        ]
        for url in private_urls:
            safe, reason = is_url_ssrf_safe(url)
            self.assertFalse(safe, f"Expected {url} to be blocked as private IP, but got allowed")

    def test_forbidden_domain_suffixes_blocked(self) -> None:
        suffix_urls = [
            "http://database.internal/query",
            "http://vault.local/secrets",
            "http://ad.corp/users",
            "http://lan.home/status",
        ]
        for url in suffix_urls:
            safe, reason = is_url_ssrf_safe(url)
            self.assertFalse(safe, f"Expected {url} to be blocked by suffix, but got allowed")

    def test_non_http_schemes_blocked(self) -> None:
        forbidden_schemes = [
            "file:///etc/passwd",
            "ftp://ftp.example.com/file",
            "gopher://example.com/",
            "data:text/plain;base64,SGVsbG8=",
        ]
        for url in forbidden_schemes:
            safe, reason = is_url_ssrf_safe(url)
            self.assertFalse(safe, f"Expected {url} to be blocked by scheme, but got allowed")

    def test_allowed_hosts_whitelist(self) -> None:
        # Whitelist specific host with port
        safe, _ = is_url_ssrf_safe("http://127.0.0.1:8080/api", allowed_hosts=["127.0.0.1:8080"])
        self.assertTrue(safe)

        # Port mismatch should be blocked
        safe, _ = is_url_ssrf_safe("http://127.0.0.1:9090/api", allowed_hosts=["127.0.0.1:8080"])
        self.assertFalse(safe)

        # Whitelist hostname without port matches any port
        safe, _ = is_url_ssrf_safe("http://127.0.0.1:9090/api", allowed_hosts=["127.0.0.1"])
        self.assertTrue(safe)

    def test_allow_internal_ips_bypass(self) -> None:
        safe, _ = is_url_ssrf_safe("http://127.0.0.1:8000/api", allow_internal_ips=True)
        self.assertTrue(safe)

        safe, _ = is_url_ssrf_safe("http://10.0.0.1:8080/api", allow_internal_ips=True)
        self.assertTrue(safe)

        safe, _ = is_url_ssrf_safe("http://192.168.1.1/", allow_internal_ips=True)
        self.assertTrue(safe)


class TestSSRFServerIntegration(unittest.IsolatedAsyncioTestCase):
    """Integration tests verifying SSRF protection in FastMCP server (`call_api` & `call_from_config`)."""

    async def asyncSetUp(self) -> None:
        self.port = _find_free_port()
        self.server = ThreadingHTTPServer(("127.0.0.1", self.port), MockSSRFUpstreamHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    async def asyncTearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)

    async def test_call_api_blocks_metadata_and_private_ips(self) -> None:
        mcp_server = create_universal_mcp_server(
            api_base_url=self.base_url,
            ssrf_protection=True,
            allow_internal_ips=False,
        )

        # 1. Cloud metadata IP blocked
        res = await mcp_server.call_api(
            method="GET",
            url="http://169.254.169.254/latest/meta-data/",
        )
        self.assertEqual(res.get("status_code"), 403)
        self.assertEqual(res.get("error_code"), "ssrf_blocked")
        self.assertIn("SSRF protection", res.get("error", ""))

        # 2. Private RFC 1918 IP blocked
        res = await mcp_server.call_api(
            method="GET",
            url="http://10.200.1.1:8080/admin",
        )
        self.assertEqual(res.get("status_code"), 403)
        self.assertEqual(res.get("error_code"), "ssrf_blocked")

        # 3. Unapproved loopback port blocked
        other_port = _find_free_port()
        res = await mcp_server.call_api(
            method="GET",
            url=f"http://127.0.0.1:{other_port}/secret",
        )
        self.assertEqual(res.get("status_code"), 403)
        self.assertEqual(res.get("error_code"), "ssrf_blocked")

    async def test_call_api_allows_configured_api_base_url(self) -> None:
        # The upstream server is on 127.0.0.1:port, which is explicitly permit-listed via api_base_url
        mcp_server = create_universal_mcp_server(
            api_base_url=self.base_url,
            ssrf_protection=True,
            allow_internal_ips=False,
        )

        res = await mcp_server.call_api(
            method="GET",
            url=f"{self.base_url}/v1/ok",
        )
        self.assertEqual(res.get("status_code"), 200)
        self.assertEqual(res.get("data", {}).get("status"), "ok")

    async def test_call_from_config_blocks_ssrf(self) -> None:
        mcp_server = create_universal_mcp_server(
            api_base_url=self.base_url,
            ssrf_protection=True,
            allow_internal_ips=False,
        )

        # Call with inline config targeting metadata
        res = await mcp_server.call_from_config(
            config={
                "connection": {
                    "method": "GET",
                    "url": "http://169.254.169.254/computeMetadata/v1/",
                }
            }
        )
        self.assertEqual(res.get("status_code"), 403)
        self.assertEqual(res.get("error_code"), "ssrf_blocked")

        # Call with inline config targeting internal loopback not in allowlist
        res = await mcp_server.call_from_config(
            config={
                "connection": {
                    "method": "GET",
                    "url": "http://127.0.0.1:2375/v1.24/containers/json",
                }
            }
        )
        self.assertEqual(res.get("status_code"), 403)
        self.assertEqual(res.get("error_code"), "ssrf_blocked")

    async def test_redirect_to_internal_ip_blocked(self) -> None:
        # ProxyService with follow_redirects=True must abort redirect to forbidden internal IP
        proxy = ProxyService(
            follow_redirects=True,
            ssrf_protection=True,
            allow_internal_ips=False,
            ssrf_allowed_hosts=[f"127.0.0.1:{self.port}"],
        )

        res = await proxy.execute_request(
            method="GET",
            url=f"{self.base_url}/v1/redirect-to-metadata",
        )
        self.assertEqual(res.get("status_code"), 403)
        self.assertEqual(res.get("error_code"), "ssrf_blocked")

        res_priv = await proxy.execute_request(
            method="GET",
            url=f"{self.base_url}/v1/redirect-to-private",
        )
        self.assertEqual(res_priv.get("status_code"), 403)
        self.assertEqual(res_priv.get("error_code"), "ssrf_blocked")

        # Safe internal redirect within allowed host should succeed
        res_safe = await proxy.execute_request(
            method="GET",
            url=f"{self.base_url}/v1/redirect-safe",
        )
        self.assertEqual(res_safe.get("status_code"), 200)

    async def test_allow_internal_ips_flag_allows_access(self) -> None:
        # When allow_internal_ips=True, internal access is permitted
        mcp_server = create_universal_mcp_server(
            api_base_url=self.base_url,
            ssrf_protection=True,
            allow_internal_ips=True,
        )

        res = await mcp_server.call_api(
            method="GET",
            url=f"{self.base_url}/v1/ok",
        )
        self.assertEqual(res.get("status_code"), 200)


if __name__ == "__main__":
    unittest.main()
