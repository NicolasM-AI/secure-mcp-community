"""
Comprehensive unit and end-to-end MCP integration test suite for:
- `AgentIdentity`, `AgentOnboardingPolicy`, and `AgentOnboarding` (`agent_onboarding.py`)
- `AgentPermissioning` (`AgentPermissionning`), `PermissionController`, and
  `PermissionRequestHandler` (`agent_permissioning.py`)
- Live `server.py` integration over Streamable HTTP (`/agents/onboard`,
  `/agents/permissions/request`, `/agents/{id}/permissions/*`, and MCP tool calls).
"""

from __future__ import annotations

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
from typing import Any, Dict, Optional
import unittest

from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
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

from agent_onboarding import (
    AgentIdentity,
    AgentOnboarding,
    AgentOnboardingPolicy,
    OnboardingStatus,
)
from agent_permissioning import (
    AgentPermissioning,
    AgentPermissionning,
    PermissionController,
    PermissionRequestHandler,
    PermissionRequestStatus,
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_port(host: str, port: int, timeout: float = 15.0, proc: Optional[subprocess.Popen] = None) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            stdout, stderr = proc.communicate(timeout=1.0)
            raise RuntimeError(
                f"Server process terminated prematurely with code {proc.returncode}.\n"
                f"STDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.1)
    if proc is not None and proc.poll() is not None:
        stdout, stderr = proc.communicate(timeout=1.0)
        raise RuntimeError(
            f"Server process terminated prematurely with code {proc.returncode}.\n"
            f"STDOUT:\n{stdout}\nSTDERR:\n{stderr}"
        )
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


class _MockBackendAPI:
    """Simple local backend REST server for end-to-end MCP tool call verification."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def _reply(self, method: str) -> None:
                parent.calls.append(f"{method} {self.path}")
                body = json.dumps({"ok": True, "method": method, "path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._reply("GET")

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length:
                    self.rfile.read(length)
                self._reply("POST")

            def do_DELETE(self) -> None:
                self._reply("DELETE")

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> "_MockBackendAPI":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def _sample_agent_payload(**overrides: Any) -> Dict[str, Any]:
    identity = {
        "agent_provider": "google-adk",
        "agent_author_organization": "AcmeCorp",
        "agent_role": "financial_analyst",
        "agent_client": "secure-mcp-client",
        "endpoints": ["get_fx_rates", "GET /v1/accounts/{account_id}"],
        "agent_ip_address": "127.0.0.1",
        "agent_primary_language": "en",
        "agent_llm": "gemini-2.5-pro",
        "agent_name": "TreasuryAnalystAgent",
    }
    identity.update(overrides)
    return {"agent_identity": identity}


class TestAgentOnboardingAndPermissioningUnit(unittest.TestCase):
    """Unit tests for `AgentOnboarding`, `AgentPermissioning`, `PermissionController`, and `PermissionRequestHandler`."""

    def test_01_onboarding_validation_and_policy_enforcement(self) -> None:
        self.assertIs(AgentPermissioning, AgentPermissionning)

        policy = AgentOnboardingPolicy.from_raw(
            {
                "allowed_providers": ["google-adk", "anthropic"],
                "allowed_organizations": ["AcmeCorp"],
                "blocked_roles": ["untrusted_scraper"],
                "allowed_ip_ranges": ["127.0.0.0/8", "10.10.0.0/16"],
                "disallowed_endpoints": ["DELETE /v1/admin/*"],
                "require_agent_token": True,
                "require_ip_match": True,
            }
        )
        onboarding = AgentOnboarding(policy=policy)

        # 1. Missing required fields -> 400
        bad_schema = onboarding.onboard_agent({"agent_identity": {"agent_name": "Incomplete"}})
        self.assertFalse(bad_schema.access_granted)
        self.assertEqual(bad_schema.status_code, 400)
        self.assertGreaterEqual(len(bad_schema.errors), 5)

        # 2. Invalid IP address -> 400
        bad_ip = onboarding.onboard_agent(_sample_agent_payload(agent_ip_address="999.999.1.1"))
        self.assertFalse(bad_ip.access_granted)
        self.assertEqual(bad_ip.status_code, 400)

        # 3. Outside allowed CIDR / blocked role / disallowed endpoint -> 403
        outside_cidr = onboarding.onboard_agent(
            _sample_agent_payload(agent_ip_address="192.168.1.50")
        )
        self.assertFalse(outside_cidr.access_granted)
        self.assertEqual(outside_cidr.status_code, 403)

        disallowed_ep = onboarding.onboard_agent(
            _sample_agent_payload(endpoints=["DELETE /v1/admin/users"])
        )
        self.assertFalse(disallowed_ep.access_granted)
        self.assertEqual(disallowed_ep.status_code, 403)

        # 4. Valid agent identity -> approved MCP access, permissions queued pending approval
        ok_res = onboarding.onboard_agent(_sample_agent_payload())
        self.assertTrue(ok_res.access_granted)
        self.assertEqual(ok_res.status, OnboardingStatus.APPROVED)
        self.assertIsNotNone(ok_res.agent_id)
        self.assertIsNotNone(ok_res.agent_token)
        self.assertEqual(ok_res.granted_permissions, [])
        self.assertEqual(
            ok_res.pending_permissions,
            ["get_fx_rates", "GET /v1/accounts/{account_id}"],
        )

    def test_02_permissioning_controller_and_request_handler_lifecycle(self) -> None:
        onboarding = AgentOnboarding(
            policy={"enforce_agent_permissions": True, "require_agent_token": True}
        )
        perm: AgentPermissioning = onboarding.permissioning
        ctrl: PermissionController = onboarding.permission_controller
        req_handler: PermissionRequestHandler = onboarding.permission_request_handler

        res = onboarding.onboard_agent(_sample_agent_payload())
        aid = res.agent_id
        atok = res.agent_token
        assert aid is not None and atok is not None

        # Pending permission is not yet active
        pending_chk = ctrl.check_request(
            aid, agent_token=atok, tool_name="get_fx_rates", method="GET", url="/v1/fx"
        )
        self.assertFalse(pending_chk.allowed)
        self.assertTrue(pending_chk.pending_approval)
        self.assertEqual(pending_chk.reason, "permission_pending_approval")

        # Invalid token is rejected with 401
        bad_tok_chk = ctrl.check_request(
            aid, agent_token="wrong_token", tool_name="get_fx_rates"
        )
        self.assertFalse(bad_tok_chk.allowed)
        self.assertEqual(bad_tok_chk.status_code, 401)

        # 1. Approve requested permissions
        perm.approve_permissions(aid)
        self.assertTrue(
            ctrl.check_request(aid, agent_token=atok, tool_name="get_fx_rates").allowed
        )
        self.assertTrue(
            ctrl.check_request(
                aid,
                agent_token=atok,
                method="GET",
                url="https://api.example.com/v1/accounts/acc_42",
            ).allowed
        )
        # POST on GET-only permission is denied
        self.assertFalse(
            ctrl.check_request(
                aid,
                agent_token=atok,
                method="POST",
                url="https://api.example.com/v1/accounts/acc_42",
            ).allowed
        )

        # 2. Agent requests new permissions via `PermissionRequestHandler` (partial approval)
        new_req = req_handler.submit_request(
            aid,
            ["POST /v1/transfers", "DELETE /v1/accounts/{account_id}"],
            reason="Need payment initiation",
            agent_token=atok,
        )
        self.assertEqual(new_req.status, PermissionRequestStatus.PENDING)

        resolved = req_handler.approve_request(
            new_req.request_id,
            permissions=["POST /v1/transfers"],
            approved_by="security_admin",
        )
        self.assertEqual(resolved.status, PermissionRequestStatus.PARTIALLY_APPROVED)
        self.assertTrue(
            ctrl.check_request(aid, agent_token=atok, method="POST", url="/v1/transfers").allowed
        )
        self.assertFalse(
            ctrl.check_request(
                aid, agent_token=atok, method="DELETE", url="/v1/accounts/acc_42"
            ).allowed
        )

        # 3. Add more permissions directly (`add_permissions`)
        perm.add_permissions(aid, ["audit_ledger"])
        self.assertTrue(
            ctrl.check_request(aid, agent_token=atok, tool_name="audit_ledger").allowed
        )

        # 4. Remove specific permissions (`remove_permissions`)
        perm.remove_permissions(aid, ["get_fx_rates"])
        self.assertFalse(
            ctrl.check_request(aid, agent_token=atok, tool_name="get_fx_rates").allowed
        )

        # 5. Add ALL permissions (`add_all_permissions`)
        perm.add_all_permissions(aid, available_endpoints=["tool_alpha", "DELETE /v1/anything"])
        self.assertTrue(
            ctrl.check_request(
                aid, agent_token=atok, method="DELETE", url="/v1/unlisted/resource"
            ).allowed
        )

        # 6. Remove ALL permissions (`remove_all_permissions`)
        perm.remove_all_permissions(aid)
        self.assertFalse(
            ctrl.check_request(aid, agent_token=atok, tool_name="audit_ledger").allowed
        )
        self.assertFalse(
            ctrl.check_request(
                aid, agent_token=atok, method="GET", url="/v1/accounts/acc_42"
            ).allowed
        )


class TestAgentOnboardingMCPServerEndToEnd(unittest.IsolatedAsyncioTestCase):
    """End-to-end integration test over Streamable HTTP against `server.py`."""

    backend: _MockBackendAPI

    @classmethod
    def setUpClass(cls) -> None:
        cls.backend = _MockBackendAPI().start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.backend.stop()

    async def test_live_onboarding_endpoint_permissioning_and_mcp_tool_calls(self) -> None:
        tools_cfg = {
            "tools": [
                {
                    "identity": {
                        "name": "get_fx_rates",
                        "description": "Read FX rates",
                        "version": "1.0.0",
                    },
                    "connection": {
                        "method": "GET",
                        "url": f"{self.backend.base_url}/v1/fx",
                    },
                    "data": {"input": {}, "output": {"ok": "boolean"}},
                },
                {
                    "identity": {
                        "name": "create_payment",
                        "description": "Submit a payment order",
                        "version": "1.0.0",
                    },
                    "connection": {
                        "method": "POST",
                        "url": f"{self.backend.base_url}/v1/payments",
                    },
                    "data": {"input": {"amount": "number"}, "output": {"ok": "boolean"}},
                },
            ]
        }
        onboarding_cfg = {
            "allowed_organizations": ["AcmeCorp"],
            "allowed_ip_ranges": ["127.0.0.0/8"],
            "enforce_agent_permissions": True,
            "require_agent_token": True,
            "auto_approve_permissions": False,
        }

        with (
            tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", encoding="utf-8", delete=False
            ) as tf,
            tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", encoding="utf-8", delete=False
            ) as of,
        ):
            json.dump(tools_cfg, tf)
            tools_path = tf.name
            json.dump(onboarding_cfg, of)
            onboard_cfg_path = of.name

        port = _find_free_port()
        base_http = f"http://127.0.0.1:{port}"
        mcp_url = f"{base_http}/mcp"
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
                "--agent-onboarding-config",
                onboard_cfg_path,
                "--api-base-url",
                self.backend.base_url,
                "--mock-mode",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        try:
            _wait_for_port("127.0.0.1", port, proc=proc)

            # 1. Un-onboarded MCP client cannot execute tools
            async with Client(StreamableHttpTransport(url=mcp_url)) as anon_cli:
                denied_anon = _unwrap_mcp(
                    await anon_cli.call_tool("call_from_config", {"tool_name": "get_fx_rates"})
                )
                self.assertEqual(denied_anon["status_code"], 401)
                self.assertEqual(denied_anon["reason"], "missing_agent_id")

            async with httpx.AsyncClient() as http_cli:
                # 2. Untrusted organization rejected at `/agents/onboard`
                rej = await http_cli.post(
                    f"{base_http}/agents/onboard",
                    json=_sample_agent_payload(agent_author_organization="ShadowOrg"),
                )
                self.assertEqual(rej.status_code, 403)
                self.assertFalse(rej.json()["access_granted"])

                # 3. Trusted agent connects to `/agents/onboard` asking for `get_fx_rates`
                onb = await http_cli.post(
                    f"{base_http}/agents/onboard",
                    json=_sample_agent_payload(endpoints=["get_fx_rates"]),
                )
                self.assertEqual(onb.status_code, 200)
                onb_data = onb.json()
                agent_id = onb_data["agent_id"]
                agent_token = onb_data["agent_token"]
                self.assertEqual(onb_data["pending_permissions"], ["get_fx_rates"])

                agent_headers = {
                    "X-Agent-Id": agent_id,
                    "X-Agent-Token": agent_token,
                }

                async with Client(
                    StreamableHttpTransport(url=mcp_url, headers=agent_headers)
                ) as agent_cli:
                    # 4. Before server approval -> 403 `permission_pending_approval`
                    pre_approve = _unwrap_mcp(
                        await agent_cli.call_tool(
                            "call_from_config", {"tool_name": "get_fx_rates"}
                        )
                    )
                    self.assertEqual(pre_approve["status_code"], 403)
                    self.assertEqual(pre_approve["reason"], "permission_pending_approval")

                    # 5. Server approves requested permission -> `get_fx_rates` succeeds, `create_payment` still denied
                    app_resp = await http_cli.post(
                        f"{base_http}/agents/{agent_id}/permissions/approve", json={}
                    )
                    self.assertEqual(app_resp.status_code, 200)

                    fx_ok = _unwrap_mcp(
                        await agent_cli.call_tool(
                            "call_from_config", {"tool_name": "get_fx_rates"}
                        )
                    )
                    self.assertEqual(fx_ok["status_code"], 200)

                    pay_denied = _unwrap_mcp(
                        await agent_cli.call_tool(
                            "call_from_config",
                            {"tool_name": "create_payment", "inputs": {"amount": 50}},
                        )
                    )
                    self.assertEqual(pay_denied["status_code"], 403)
                    self.assertEqual(pay_denied["reason"], "permission_denied")

                    # 6. Agent requests new permission (`create_payment`) via `/agents/permissions/request`
                    req_resp = await http_cli.post(
                        f"{base_http}/agents/permissions/request",
                        headers=agent_headers,
                        json={
                            "permissions": ["create_payment"],
                            "reason": "Execute approved invoice settlement",
                        },
                    )
                    self.assertEqual(req_resp.status_code, 200)
                    req_id = req_resp.json()["request_id"]

                    # Server approves via `/agents/permissions/requests/{request_id}/approve`
                    approve_ticket = await http_cli.post(
                        f"{base_http}/agents/permissions/requests/{req_id}/approve",
                        json={},
                    )
                    self.assertEqual(approve_ticket.status_code, 200)

                    pay_ok = _unwrap_mcp(
                        await agent_cli.call_tool(
                            "call_from_config",
                            {"tool_name": "create_payment", "inputs": {"amount": 50}},
                        )
                    )
                    self.assertEqual(pay_ok["status_code"], 200)

                    # 7. Test `add-all` and `remove-all` live endpoints
                    add_all_resp = await http_cli.post(
                        f"{base_http}/agents/{agent_id}/permissions/add-all", json={}
                    )
                    self.assertEqual(add_all_resp.status_code, 200)
                    arbitrary_ok = _unwrap_mcp(
                        await agent_cli.call_tool(
                            "call_api", {"method": "GET", "url": "/v1/custom-report"}
                        )
                    )
                    self.assertEqual(arbitrary_ok["status_code"], 200)

                    rem_all_resp = await http_cli.post(
                        f"{base_http}/agents/{agent_id}/permissions/remove-all", json={}
                    )
                    self.assertEqual(rem_all_resp.status_code, 200)
                    after_rem = _unwrap_mcp(
                        await agent_cli.call_tool(
                            "call_from_config", {"tool_name": "get_fx_rates"}
                        )
                    )
                    self.assertEqual(after_rem["status_code"], 403)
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
            for p in (tools_path, onboard_cfg_path):
                if os.path.exists(p):
                    os.unlink(p)


if __name__ == "__main__":
    unittest.main(verbosity=2)
