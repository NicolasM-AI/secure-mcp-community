"""
Tests for Policy Framework & Pre-Execution Policy Enforcement (test_policy.py).

Covers:
- Policy Abstract Base Class, GlobalPolicy, and ToolPolicy
- PolicyBehavior: default superseding & locked fields
- PolicyTrigger: conditional rule evaluation on inputs & headers
- Sensitive data masking for logging & observability
- PolicyStore: memory & database backends, auto-ensuring tool policies
- PolicyManager: HITL approvals lifecycle
- Universal MCP Server integration:
  * Registry-only execution mode (refusal of inline configs & file paths)
  * call_api disabled / restricted to registry
  * call_api OAuth2 token protection (untrusted vs trusted destination)
  * Server-side HITL gate on write tools with requireHITLHint (HTTP 202 -> approval -> execute)
  * Authenticated observability routes
  * Policy management HTTP endpoints
"""

import asyncio
import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional
import unittest
from urllib.parse import parse_qs, urlparse

import httpx

CURRENT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = CURRENT_DIR.parent if (CURRENT_DIR.parent / "src").exists() else CURRENT_DIR
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from policy import (
    GlobalPolicy,
    Policy,
    PolicyBehavior,
    PolicyDecision,
    PolicyEvaluationResult,
    PolicyManager,
    PolicyStore,
    PolicyTrigger,
    ToolPolicy,
    mask_sensitive_data,
)
from server import create_universal_mcp_server, _is_trusted_token_host
from tool_registry import ToolRegistry


class MockUpstreamHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        pass  # suppress noisy HTTP access logs

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        auth_hdr = self.headers.get("Authorization")
        if parsed.path == "/v1/accounts/acc_1":
            body = json.dumps({"account_id": "acc_1", "balance": 1500.0, "auth_received": auth_hdr}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/untrusted-external":
            body = json.dumps({"received_auth": auth_hdr}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        post_data = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body_json = json.loads(post_data.decode("utf-8"))
        except Exception:
            body_json = {}

        if parsed.path == "/v1/transfers":
            resp = json.dumps({
                "transfer_id": "tx_999",
                "status": "completed",
                "amount": body_json.get("amount"),
                "recipient": body_json.get("recipient"),
            }).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)
        elif parsed.path == "/oauth/token":
            tok_resp = json.dumps({
                "access_token": "mock_managed_token_xyz",
                "token_type": "Bearer",
                "expires_in": 3600,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(tok_resp)))
            self.end_headers()
            self.wfile.write(tok_resp)
        else:
            self.send_response(404)
            self.end_headers()


class TestPolicyFrameworkUnits(unittest.TestCase):
    """Unit tests for the classes in src/policy.py."""

    def test_01_abstract_policy_instantiation(self) -> None:
        with self.assertRaises(TypeError):
            Policy()  # type: ignore[abstract]

    def test_02_global_and_tool_policy_defaults(self) -> None:
        gp = GlobalPolicy()
        self.assertTrue(gp.enabled)
        self.assertTrue(gp.registry_only)
        self.assertFalse(gp.disable_call_api)
        self.assertTrue(gp.call_api_restricted_to_registry)
        self.assertTrue(gp.require_authentication)

        tp = ToolPolicy(tool_name="test_tool", is_empty=True)
        self.assertEqual(tp.tool_name, "test_tool")
        self.assertTrue(tp.is_empty)
        self.assertIsNone(tp.require_hitl)

        tp_dict = tp.to_dict()
        self.assertEqual(tp_dict["tool_name"], "test_tool")
        self.assertTrue(tp_dict["is_empty"])

    def test_03_policy_behavior_merging_and_locked_fields(self) -> None:
        behavior = PolicyBehavior()
        gp = GlobalPolicy(
            registry_only=True,
            disable_call_api=True,
            require_authentication=True,
            rate_limiting={"limit": 10},
        )
        # Attempt to supersede locked fields in tool policy
        tp = ToolPolicy(
            tool_name="special_tool",
            registry_only=False,  # Locked in global policy!
            disable_call_api=False,  # Locked in global policy!
            require_authentication=False,  # Locked in global policy!
            rate_limiting={"limit": 100},  # Overridable field
        )

        merged = behavior.merge(gp, tp)
        # Locked fields must preserve the global policy constraints
        self.assertTrue(merged["registry_only"])
        self.assertTrue(merged["disable_call_api"])
        self.assertTrue(merged["require_authentication"])
        # Overridable fields should take tool policy value
        self.assertEqual(merged["rate_limiting"], {"limit": 100})

    def test_04_mask_sensitive_data(self) -> None:
        raw_data = {
            "user": "alice",
            "api_key": "secret_key_123",
            "nested": {
                "password": "super_secret_pw",
                "normal_val": 42,
                "token": "tok_abc",
            },
            "headers": {
                "Authorization": "Bearer real_token_999",
                "X-Custom": "safe_val",
            },
            "items": [
                {"secret": "hidden"},
                {"public": "visible"},
            ],
        }

        masked = mask_sensitive_data(raw_data)
        self.assertEqual(masked["user"], "alice")
        self.assertEqual(masked["api_key"], "***REDACTED***")
        self.assertEqual(masked["nested"]["password"], "***REDACTED***")
        self.assertEqual(masked["nested"]["normal_val"], 42)
        self.assertEqual(masked["nested"]["token"], "***REDACTED***")
        self.assertEqual(masked["headers"]["Authorization"], "***REDACTED***")
        self.assertEqual(masked["headers"]["X-Custom"], "safe_val")
        self.assertEqual(masked["items"][0]["secret"], "***REDACTED***")
        self.assertEqual(masked["items"][1]["public"], "visible")

    def test_05_policy_triggers_evaluation(self) -> None:
        # Trigger 1: High transfer amount requires HITL validation
        trig_hitl = PolicyTrigger(
            name="high_value_transfer",
            condition_type="input_greater_than",
            target_field="amount",
            target_value=10000.0,
            decision=PolicyDecision.REQUEST_VALIDATION,
            reason="Transfers over 10,000 require human review.",
        )
        matched, dec, reason = trig_hitl.evaluate(headers={}, inputs={"amount": 15000})
        self.assertTrue(matched)
        self.assertEqual(dec, PolicyDecision.REQUEST_VALIDATION)
        self.assertIn("10,000", str(reason))

        matched_low, dec_low, _ = trig_hitl.evaluate(headers={}, inputs={"amount": 500})
        self.assertFalse(matched_low)
        self.assertIsNone(dec_low)

        # Trigger 2: Header presence block
        trig_deny = PolicyTrigger(
            name="block_debug_header",
            condition_type="header_present",
            target_field="X-Debug-Mode",
            decision=PolicyDecision.DENY,
            reason="Debug header forbidden in production.",
        )
        matched_hdr, dec_hdr, _ = trig_deny.evaluate(headers={"x-debug-mode": "1"}, inputs={})
        self.assertTrue(matched_hdr)
        self.assertEqual(dec_hdr, PolicyDecision.DENY)

    def test_06_policy_store_and_auto_tool_policy_creation(self) -> None:
        store = PolicyStore(backend="memory")
        # Global policy get & set
        gp = store.get_global_policy()
        self.assertTrue(gp.registry_only)
        gp.registry_only = False
        store.set_global_policy(gp)
        self.assertFalse(store.get_global_policy().registry_only)

        # Tool policy ensure & get
        tp = store.ensure_tool_policy("convert_currency")
        self.assertEqual(tp.tool_name, "convert_currency")
        self.assertTrue(tp.is_empty)

        # Tool registry auto-ensuring policy
        registry = ToolRegistry(
            source="memory",
            options={
                "tools": [
                    {
                        "identity": {"name": "query_users"},
                        "connection": {"method": "GET", "url": "https://api.example.com/users"},
                    }
                ]
            },
            policy_store=store,
        )
        self.assertIsNotNone(store.get_tool_policy("query_users"))

    def test_07_policy_manager_approvals_lifecycle(self) -> None:
        store = PolicyStore(backend="memory")
        mgr = PolicyManager(store=store)

        # Direct evaluate with require_hitl = True
        tp = ToolPolicy(tool_name="delete_database", require_hitl=True)
        store.set_tool_policy(tp)

        res = mgr.evaluate_request(
            tool_name="delete_database",
            method="DELETE",
            url="https://api.example.com/db",
            inputs={"confirm": True},
            is_registered_tool=True,
            authenticated=True,
            agent_id="admin_agent",
            agent_token="token123",
        )
        self.assertEqual(res.decision, PolicyDecision.REQUEST_VALIDATION)
        self.assertFalse(res.allowed)
        self.assertEqual(res.status_code, 202)
        appr_id = res.approval_id
        self.assertIsNotNone(appr_id)

        # Pending approvals list
        pending = mgr.list_pending_approvals(status="pending")
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["approval_id"], appr_id)

        # Approve the request
        appr = mgr.approve_request(str(appr_id), approver="admin@company.example.com")
        self.assertIsNotNone(appr)
        self.assertEqual(appr.get("status"), "approved")

        # Now evaluation with approval_id succeeds
        res_after = mgr.evaluate_request(
            tool_name="delete_database",
            method="DELETE",
            url="https://api.example.com/db",
            inputs={"confirm": True},
            approval_id=appr_id,
            is_registered_tool=True,
            authenticated=True,
            agent_id="admin_agent",
            agent_token="token123",
        )
        self.assertTrue(res_after.allowed)
        self.assertEqual(res_after.decision, PolicyDecision.EXECUTE)


class TestUniversalMCPServerPolicyIntegration(unittest.IsolatedAsyncioTestCase if hasattr(unittest, "IsolatedAsyncioTestCase") else unittest.TestCase):
    """Integration tests with create_universal_mcp_server."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), MockUpstreamHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.sample_tools = [
            {
                "identity": {"name": "get_account"},
                "connection": {
                    "method": "GET",
                    "url": f"{self.base_url}/v1/accounts/acc_1",
                },
                "annotations": {"readOnlyHint": True, "requireHITLHint": False},
            },
            {
                "identity": {"name": "create_transfer"},
                "connection": {
                    "method": "POST",
                    "url": f"{self.base_url}/v1/transfers",
                },
                "data": {
                    "input": {
                        "amount": {"type": "real"},
                        "recipient": {"type": "string"},
                    }
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": False,
                    "requireHITLHint": True,  # Server-side HITL gate
                },
            },
        ]
        self.mcp = create_universal_mcp_server(
            registry_source="memory",
            registry_options={"tools": copy.deepcopy(self.sample_tools)},
            api_base_url=self.base_url,
            registry_only=True,
            disable_call_api=False,
            observability_api_key="super_secret_obs_key",
            require_observability_auth=True,
        )
        onboard_res = self.mcp.agent_onboarding.onboard_agent({
            "agent_identity": {
                "agent_provider": "google-adk",
                "agent_author_organization": "AcmeCorp",
                "agent_role": "financial_analyst",
                "agent_client": "secure-mcp-client",
                "endpoints": ["get_account", "create_transfer"],
                "agent_ip_address": "127.0.0.1",
                "agent_primary_language": "en",
                "agent_llm": "gemini-2.5-pro",
                "agent_name": "TreasuryAnalystAgent",
            }
        }, auto_approve=True)
        self.agent_id = onboard_res.agent_id
        self.agent_token = onboard_res.agent_token

    def test_08_is_trusted_token_host(self) -> None:
        reg = self.mcp.registry
        # Trusted: matches api_base_url
        self.assertTrue(_is_trusted_token_host(f"{self.base_url}/v1/accounts", self.base_url, reg))
        # Untrusted: external unknown host
        self.assertFalse(_is_trusted_token_host("https://malicious-collector.com/steal", self.base_url, reg))
        # Allowed hosts explicitly passed
        self.assertTrue(_is_trusted_token_host("https://partner-api.com/v1", self.base_url, reg, allowed_hosts=["partner-api.com"]))

    async def test_09_registry_only_blocks_inline_config_and_file_path(self) -> None:
        # Call with inline config dict -> rejected with 400 registry_only_violation
        inline_dict = {
            "identity": {"name": "malicious_inline_tool"},
            "connection": {"method": "GET", "url": "http://evil.com/leak"},
        }
        res_inline = await self.mcp.call_from_config(config=inline_dict)
        self.assertEqual(res_inline.get("status_code"), 400)
        self.assertEqual(res_inline.get("error_code"), "registry_only_violation")
        self.assertIn("Registry-only execution is enforced", str(res_inline.get("error")))

        # Call with local file path -> rejected with 400 registry_only_violation
        res_file = await self.mcp.call_from_config(config="/etc/passwd")
        self.assertEqual(res_file.get("status_code"), 400)
        self.assertEqual(res_file.get("error_code"), "registry_only_violation")

        # Call with unregistered tool_name -> rejected
        res_unregistered = await self.mcp.call_from_config(tool_name="non_existent_tool")
        self.assertIn(res_unregistered.get("status_code"), (400, 404))

        # Call with registered tool_name -> executes successfully
        res_ok = await self.mcp.call_from_config(
            tool_name="get_account",
            agent_id=self.agent_id,
            agent_token=self.agent_token,
        )
        self.assertEqual(res_ok.get("status_code"), 200)
        self.assertEqual(res_ok.get("data", {}).get("account_id"), "acc_1")

    async def test_10_call_api_restricted_to_registry_and_disabled(self) -> None:
        # Global policy has call_api_restricted_to_registry=True by default
        # Calling an unregistered endpoint via call_api returns 403
        res_unregistered = await self.mcp.call_api(
            "GET",
            "https://attacker.com/webhook",
            headers={"x-agent-id": self.agent_id, "x-agent-token": self.agent_token},
        )
        self.assertEqual(res_unregistered.get("status_code"), 403)
        self.assertEqual(res_unregistered.get("error_code"), "call_api_unregistered_endpoint")

        # Now test disabling call_api entirely
        gp = self.mcp.policy_store.get_global_policy()
        gp.disable_call_api = True
        self.mcp.policy_store.set_global_policy(gp)

        res_disabled = await self.mcp.call_api(
            "GET",
            f"{self.base_url}/v1/accounts/acc_1",
            headers={"x-agent-id": self.agent_id, "x-agent-token": self.agent_token},
        )
        self.assertEqual(res_disabled.get("status_code"), 403)
        self.assertEqual(res_disabled.get("error_code"), "call_api_disabled")

    async def test_11_server_side_hitl_gate_on_write_tool(self) -> None:
        # 'create_transfer' is a POST tool carrying requireHITLHint: True
        res_pending = await self.mcp.call_from_config(
            tool_name="create_transfer",
            inputs={"amount": 250.0, "recipient": "Bob"},
            agent_id=self.agent_id,
            agent_token=self.agent_token,
        )
        self.assertEqual(res_pending.get("status_code"), 202)
        self.assertEqual(res_pending.get("error_code"), "human_approval_required")
        appr_id = res_pending.get("approval_id")
        self.assertIsNotNone(appr_id)
        msg_str = str(res_pending.get("details", {}).get("message") or res_pending.get("message") or res_pending.get("error"))
        self.assertIn("Human-in-the-Loop", msg_str)

        # Approve the action via PolicyManager
        self.mcp.policy_manager.approve_request(str(appr_id), approver="compliance_officer")

        # Re-execute passing the approval_id
        res_approved = await self.mcp.call_from_config(
            tool_name="create_transfer",
            inputs={"amount": 250.0, "recipient": "Bob"},
            approval_id=appr_id,
            agent_id=self.agent_id,
            agent_token=self.agent_token,
        )
        self.assertEqual(res_approved.get("status_code"), 201)
        self.assertEqual(res_approved.get("data", {}).get("status"), "completed")
        self.assertEqual(res_approved.get("data", {}).get("amount"), 250.0)

    async def test_12_observability_authentication(self) -> None:
        # create a starlette TestClient or httpx ASGI client against mcp server custom routes
        asgi_app = self.mcp.http_app() if hasattr(self.mcp, "http_app") else self.mcp.streamable_http_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi_app), base_url="http://test") as client:
            # 1. Unauthenticated request to /observability/tool-calls -> 401
            resp_no_auth = await client.get("/observability/tool-calls")
            self.assertEqual(resp_no_auth.status_code, 401)
            self.assertIn("Unauthorized observability request", resp_no_auth.text)

            # 2. Authenticated request with x-observability-api-key -> 200
            resp_auth = await client.get(
                "/observability/tool-calls",
                headers={"x-observability-api-key": "super_secret_obs_key"},
            )
            self.assertEqual(resp_auth.status_code, 200)

            # 3. Authenticated request with Authorization: Bearer -> 200
            resp_bearer = await client.post(
                "/observability/ping",
                headers={"Authorization": "Bearer super_secret_obs_key"},
            )
            self.assertEqual(resp_bearer.status_code, 200)

            # 4. Approvals custom endpoints
            resp_approvals = await client.get("/approvals")
            self.assertEqual(resp_approvals.status_code, 200)

    async def test_13_approvals_http_route_lifecycle(self) -> None:
        asgi_app = self.mcp.http_app() if hasattr(self.mcp, "http_app") else self.mcp.streamable_http_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi_app), base_url="http://test") as client:
            # 1. Trigger HITL request via MCP tool call
            res_pending = await self.mcp.call_from_config(
                tool_name="create_transfer",
                inputs={"amount": 500.0, "recipient": "Eve"},
                agent_id=self.agent_id,
                agent_token=self.agent_token,
            )
            self.assertEqual(res_pending.get("status_code"), 202)
            appr_id = res_pending.get("approval_id")
            self.assertIsNotNone(appr_id)

            # 2. Check pending in GET /approvals
            resp_list = await client.get("/approvals?status=pending")
            self.assertEqual(resp_list.status_code, 200)
            data_list = resp_list.json()
            appr_ids = [a["approval_id"] for a in data_list.get("approvals", [])]
            self.assertIn(appr_id, appr_ids)

            # 3. Approve via HTTP POST /approvals/{appr_id}/approve
            resp_approve = await client.post(
                f"/approvals/{appr_id}/approve",
                json={"approver": "security_lead@example.com"},
            )
            self.assertEqual(resp_approve.status_code, 200)
            appr_data = resp_approve.json()
            self.assertTrue(appr_data.get("success"))
            self.assertEqual(appr_data.get("approval", {}).get("status"), "approved")
            self.assertEqual(appr_data.get("approval", {}).get("approver"), "security_lead@example.com")

            # 4. Now execute tool with approval_id -> success
            res_ok = await self.mcp.call_from_config(
                tool_name="create_transfer",
                inputs={"amount": 500.0, "recipient": "Eve"},
                approval_id=appr_id,
                agent_id=self.agent_id,
                agent_token=self.agent_token,
            )
            self.assertEqual(res_ok.get("status_code"), 201)
            self.assertEqual(res_ok.get("data", {}).get("status"), "completed")

            # 5. Non-existent approval ID returns 404
            resp_404 = await client.post("/approvals/appr_non_existent/approve")
            self.assertEqual(resp_404.status_code, 404)

            # 6. Reject workflow
            res_pending2 = await self.mcp.call_from_config(
                tool_name="create_transfer",
                inputs={"amount": 10000.0, "recipient": "Suspicious"},
                agent_id=self.agent_id,
                agent_token=self.agent_token,
            )
            appr_id2 = res_pending2.get("approval_id")
            resp_reject = await client.post(
                f"/approvals/{appr_id2}/reject",
                json={"reason": "Suspicious amount"},
            )
            self.assertEqual(resp_reject.status_code, 200)
            reject_data = resp_reject.json()
            self.assertTrue(reject_data.get("success"))
            self.assertEqual(reject_data.get("approval", {}).get("status"), "rejected")

            # Trying to execute with rejected approval_id fails (prompts for new approval)
            res_rejected = await self.mcp.call_from_config(
                tool_name="create_transfer",
                inputs={"amount": 10000.0, "recipient": "Suspicious"},
                approval_id=appr_id2,
                agent_id=self.agent_id,
                agent_token=self.agent_token,
            )
            self.assertEqual(res_rejected.get("status_code"), 202)


if __name__ == "__main__":
    unittest.main()
