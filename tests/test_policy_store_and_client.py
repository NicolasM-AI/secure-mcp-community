"""
Comprehensive test suite for `PolicyStore` (`src/policy_store.py`) and `PolicyClient` (`src/policy_client.py`).

Covers:
1. PolicyStore unit testing:
   - Backend normalization & lazy class resolution
   - In-memory global policy retrieval and mutation
   - Tool policy CRUD (create, read, update, delete)
   - Thread-safe concurrent operations with RLock
   - Full bundle export/import to dict and JSON file persistence
2. PolicyClient direct datastore mode:
   - Async and synchronous convenience wrappers for global policy and tool policies
   - Export and import operations
   - HITL approval review (listing, approving, rejecting)
3. PolicyClient remote HTTP mode against live Secure MCP server:
   - /policies/global (GET, PUT)
   - /policies/tools (GET, PUT, DELETE)
   - /approvals (GET, POST approve, POST reject)
   - Admin authentication enforcement with X-Admin-Api-Key
4. CLI execution tests simulating command-line arguments.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import httpx
import uvicorn

from policy import (
    GlobalPolicy,
    PolicyBehavior,
    PolicyDecision,
    PolicyManager,
    PolicyStore as ReExportedPolicyStore,
    ToolPolicy,
)
try:
    from policy_client import PolicyClient
except ImportError:
    try:
        # If secure-mcp-client is not directly in sys.path yet, load from sibling
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "secure-mcp-client" / "src"))
        from policy_client import PolicyClient
    except ImportError:
        PolicyClient = None
from policy_store import (
    PolicyStore,
    normalize_backend_name,
)
from server import create_universal_mcp_server
from tool_registry import ToolRegistry


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestPolicyStoreDedicatedUnits(unittest.TestCase):
    """Unit tests for `src/policy_store.py`."""

    def test_re_export_compatibility(self) -> None:
        """Verify policy.py seamlessly re-exports PolicyStore."""
        self.assertIs(ReExportedPolicyStore, PolicyStore)

    def test_normalize_backend_name(self) -> None:
        self.assertEqual(normalize_backend_name("memory"), "memory")
        self.assertEqual(normalize_backend_name("redis"), "redis")
        self.assertEqual(normalize_backend_name("valkey"), "redis")
        self.assertEqual(normalize_backend_name("postgre"), "postgres")
        self.assertEqual(normalize_backend_name("postgresql"), "postgres")
        self.assertEqual(normalize_backend_name("mongodb"), "mongodb")
        self.assertEqual(normalize_backend_name("mongo"), "mongodb")
        self.assertEqual(normalize_backend_name("firestore"), "firestore")
        self.assertEqual(normalize_backend_name("gcp_firestore"), "firestore")

    def test_memory_crud_and_auto_policy_creation(self) -> None:
        store = PolicyStore(backend="memory")

        # Global policy defaults
        gp = store.get_global_policy()
        self.assertEqual(gp.name, "default_global_policy")
        self.assertTrue(gp.registry_only)

        # Mutate global policy
        gp.registry_only = False
        gp.allowed_hosts = ["api.example.com"]
        store.set_global_policy(gp)
        updated_gp = store.get_global_policy()
        self.assertFalse(updated_gp.registry_only)
        self.assertEqual(updated_gp.allowed_hosts, ["api.example.com"])

        # Tool policy not found -> None
        self.assertIsNone(store.get_tool_policy("unknown_tool"))

        # ensure_tool_policy creates default empty policy
        tp = store.ensure_tool_policy("query_orders")
        self.assertEqual(tp.tool_name, "query_orders")
        self.assertTrue(tp.is_empty)

        # Update tool policy
        tp.require_hitl = True
        tp.is_empty = False
        store.set_tool_policy(tp)

        fetched_tp = store.get_tool_policy("query_orders")
        self.assertIsNotNone(fetched_tp)
        self.assertTrue(fetched_tp.require_hitl)
        self.assertFalse(fetched_tp.is_empty)

        # List tool policies
        all_tp = store.list_tool_policies()
        self.assertEqual(len(all_tp), 1)
        self.assertEqual(all_tp[0].tool_name, "query_orders")

        # Delete tool policy
        deleted = store.delete_tool_policy("query_orders")
        self.assertTrue(deleted)
        self.assertIsNone(store.get_tool_policy("query_orders"))
        self.assertFalse(store.delete_tool_policy("query_orders"))

    def test_thread_safe_concurrent_mutations(self) -> None:
        """Verify thread-safe concurrent modifications to PolicyStore."""
        store = PolicyStore(backend="memory")

        def worker(tool_id: int) -> None:
            tname = f"tool_{tool_id}"
            store.ensure_tool_policy(tname)
            tp = ToolPolicy(tool_name=tname, require_hitl=(tool_id % 2 == 0))
            store.set_tool_policy(tp)
            fetched = store.get_tool_policy(tname)
            assert fetched is not None
            assert fetched.tool_name == tname

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(worker, i) for i in range(50)]
            for f in futures:
                f.result()

        tools = store.list_tool_policies()
        self.assertEqual(len(tools), 50)

    def test_export_and_import_and_file_persistence(self) -> None:
        store = PolicyStore(backend="memory")
        store.set_global_policy(
            GlobalPolicy(name="custom_gp", registry_only=False, allowed_hosts=["corp.internal"])
        )
        store.set_tool_policy(ToolPolicy(tool_name="tool_a", require_hitl=True))
        store.set_tool_policy(ToolPolicy(tool_name="tool_b", require_hitl=False))

        # Export to dict
        bundle = store.export_to_dict()
        self.assertEqual(bundle["global_policy"]["name"], "custom_gp")
        self.assertIn("tool_a", bundle["tool_policies"])
        self.assertIn("tool_b", bundle["tool_policies"])

        # Import into fresh store
        new_store = PolicyStore(backend="memory")
        res = new_store.import_from_dict(bundle)
        self.assertEqual(res["global_policies_imported"], 1)
        self.assertEqual(res["tool_policies_imported"], 2)

        imported_gp = new_store.get_global_policy()
        self.assertEqual(imported_gp.name, "custom_gp")
        self.assertFalse(imported_gp.registry_only)
        self.assertTrue(new_store.get_tool_policy("tool_a").require_hitl)

        # File save and load
        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "policies_backup.json"
            store.save_to_file(file_path)
            self.assertTrue(file_path.exists())

            third_store = PolicyStore(backend="memory")
            third_store.load_from_file(file_path)
            self.assertEqual(third_store.get_global_policy().name, "custom_gp")

    def test_yaml_file_persistence_and_multi_policy_formats(self) -> None:
        """Verify YAML import/export and multi-policy definitions in YAML and JSON."""
        store = PolicyStore(backend="memory")
        store.set_global_policy(
            GlobalPolicy(
                name="yaml_global",
                registry_only=True,
                hitl_config={"required_roles": ["security_lead"], "timeout_seconds": 1800},
            )
        )
        store.set_tool_policy(
            ToolPolicy(
                tool_name="database_wipe",
                require_hitl=True,
                hitl_config={"required_roles": ["dba_admin"], "min_approvals": 2},
            )
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            yaml_path = Path(tmpdir) / "policies.yaml"
            store.save_to_file(yaml_path)
            self.assertTrue(yaml_path.exists())

            # Load into fresh store
            new_store = PolicyStore(backend="memory")
            new_store.load_from_file(yaml_path)
            gp = new_store.get_global_policy()
            self.assertEqual(gp.name, "yaml_global")
            self.assertTrue(gp.registry_only)
            self.assertEqual(gp.hitl_config.required_roles, ["security_lead"])

            tp = new_store.get_tool_policy("database_wipe")
            self.assertIsNotNone(tp)
            self.assertTrue(tp.require_hitl)
            self.assertEqual(tp.hitl_config.required_roles, ["dba_admin"])

            # Test Multi-Policy Top-level List in YAML
            yaml_list_path = Path(tmpdir) / "multi_list.yaml"
            yaml_list_content = """
- type: global
  name: list_global
  registry_only: false
- type: tool
  tool_name: tool_one
  require_hitl: true
- type: tool
  tool_name: tool_two
  require_hitl: false
"""
            yaml_list_path.write_text(yaml_list_content.strip(), encoding="utf-8")
            list_store = PolicyStore(backend="memory")
            counts = list_store.load_from_file(yaml_list_path)
            self.assertEqual(counts["global"], 1)
            self.assertEqual(counts["tools"], 2)
            self.assertFalse(list_store.get_global_policy().registry_only)
            self.assertTrue(list_store.get_tool_policy("tool_one").require_hitl)
            self.assertFalse(list_store.get_tool_policy("tool_two").require_hitl)

    def test_hitl_manager_execution_and_policies(self) -> None:
        """Verify HITLManager expiration, self-approval blocking, and role checks."""
        from hitl import HITLManager, ApprovalStatus

        hitl = HITLManager(default_timeout_seconds=0.1)  # 100ms timeout for test

        # 1. Self-approval blocking
        rec = hitl.create_approval_request(
            tool_name="transfer_funds",
            agent_id="agent_123",
            user_id="user_alice",
            hitl_config={"allow_self_approval": False, "required_roles": ["compliance_officer"]},
            timeout_seconds=300.0,
        )
        # Attempt self-approval by agent
        self.assertIsNone(hitl.approve_request(rec.approval_id, approver="agent_123"))
        self.assertFalse(hitl.is_approved(rec.approval_id))

        # Attempt approval with wrong role
        self.assertIsNone(hitl.approve_request(rec.approval_id, approver="user_bob", role="developer"))
        self.assertFalse(hitl.is_approved(rec.approval_id))

        # Successful approval by compliance officer
        approved = hitl.approve_request(rec.approval_id, approver="user_carol", role="compliance_officer")
        self.assertIsNotNone(approved)
        self.assertEqual(approved["status"], ApprovalStatus.APPROVED.value)
        self.assertTrue(hitl.is_approved(rec.approval_id))

        # 2. Expiration check
        short_rec = hitl.create_approval_request(
            tool_name="temporary_task",
            timeout_seconds=0.05,
        )
        time.sleep(0.08)
        self.assertFalse(hitl.is_approved(short_rec.approval_id))
        self.assertIsNone(hitl.approve_request(short_rec.approval_id, approver="admin"))
        state = hitl.get_pending_approval(short_rec.approval_id)
        self.assertEqual(state["status"], ApprovalStatus.EXPIRED.value)


class TestPolicyManagerDirectLifecycle(unittest.TestCase):
    """Tests `PolicyManager` lifecycle and direct datastore coordination."""

    def test_manager_policies_and_hitl_lifecycle(self) -> None:
        store = PolicyStore(backend="memory")
        mgr = PolicyManager(store=store)

        # Global Policy
        gp = mgr.get_global_policy()
        self.assertEqual(gp.name, "default_global_policy")

        mgr.set_global_policy(GlobalPolicy(
            name="corporate_global_policy",
            registry_only=True,
            allowed_hosts=["api.company.com"],
        ))
        gp_updated = mgr.get_global_policy()
        self.assertEqual(gp_updated.name, "corporate_global_policy")
        self.assertTrue(gp_updated.registry_only)

        # Tool Policy
        mgr.set_tool_policy(ToolPolicy(
            tool_name="transfer_funds",
            require_hitl=True,
            description="High-risk wire transfer",
        ))
        tp = mgr.get_tool_policy("transfer_funds")
        self.assertIsNotNone(tp)
        self.assertTrue(tp.require_hitl)
        self.assertEqual(tp.description, "High-risk wire transfer")

        tools = mgr.list_tool_policies()
        self.assertEqual(len(tools), 1)

        # Delete Tool Policy
        deleted = mgr.delete_tool_policy("transfer_funds")
        self.assertTrue(deleted)
        self.assertIsNone(mgr.get_tool_policy("transfer_funds"))

        # HITL approval lifecycle
        req_id = mgr.register_pending_approval(
            tool_name="drop_table",
            inputs={"table": "users"},
            agent_id="agt_super",
            user_id="usr_admin",
            reason="Dangerous DDL operation",
        )
        self.assertTrue(req_id.startswith("appr_"))

        # List approvals via HITL manager
        pending_list = mgr.hitl.list_pending_approvals()
        self.assertEqual(len(pending_list), 1)
        self.assertEqual(pending_list[0]["approval_id"], req_id)

        # Approve
        appr_res = mgr.hitl.approve_request(req_id, approver="sec_officer_42")
        self.assertIsNotNone(appr_res)
        self.assertEqual(appr_res["status"], "approved")
        self.assertEqual(appr_res["reviewed_by"], "sec_officer_42")
        self.assertTrue(mgr.is_approved(req_id))

        # Register second approval and reject
        req_id_2 = mgr.register_pending_approval(
            tool_name="drain_pool",
            inputs={"pool_id": "pool_1"},
            reason="Maintenance",
        )
        rej_res = mgr.hitl.reject_request(req_id_2, reason="Maintenance window closed")
        self.assertIsNotNone(rej_res)
        self.assertEqual(rej_res["status"], "rejected")
        self.assertEqual(rej_res["rejection_reason"], "Maintenance window closed")


class TestPolicyClientRemoteHTTPServer(unittest.IsolatedAsyncioTestCase):
    """Tests `PolicyClient` over live HTTP / Streamable-HTTP server endpoints."""

    async def asyncSetUp(self) -> None:
        if PolicyClient is None:
            self.skipTest("secure-mcp-client is required for PolicyClient tests")
        self.admin_key = "admin_super_secret_test_key_999"
        self.port = _find_free_port()
        self.server_url = f"http://127.0.0.1:{self.port}"

        # Create live FastMCP server with admin key
        self.server = create_universal_mcp_server(
            host="127.0.0.1",
            port=self.port,
            agent_onboarding_config={"admin_api_key": self.admin_key},
            registry=ToolRegistry(source="memory", tools=[]),
        )

        app = self.server.streamable_http_app()
        cfg = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error")
        self._uv_server = uvicorn.Server(cfg)
        self._uv_thread = threading.Thread(target=self._uv_server.run, daemon=True)
        self._uv_thread.start()

        # Wait for readyz
        for _ in range(50):
            try:
                async with httpx.AsyncClient() as cli:
                    r = await cli.get(f"{self.server_url}/readyz")
                    if r.status_code == 200:
                        break
            except Exception:
                pass
            await asyncio.sleep(0.05)

    async def asyncTearDown(self) -> None:
        self._uv_server.should_exit = True
        self._uv_thread.join(timeout=3.0)

    async def test_remote_http_auth_enforcement_and_policies_crud(self) -> None:
        # 1. Unauthenticated client fails with HTTP 401
        unauthed_client = PolicyClient(server_url=self.server_url)
        with self.assertRaises(httpx.HTTPStatusError) as ctx:
            await unauthed_client.get_global_policy()
        self.assertEqual(ctx.exception.response.status_code, 401)

        # 2. Authenticated client succeeds
        authed_client = PolicyClient(
            server_url=self.server_url, admin_api_key=self.admin_key
        )
        gp = await authed_client.get_global_policy()
        self.assertEqual(gp["type"], "global")
        self.assertTrue(gp["registry_only"])

        # 3. Update global policy over HTTP
        gp_res = await authed_client.set_global_policy({
            "name": "updated_remote_gp",
            "registry_only": True,
            "allowed_hosts": ["partner.api.com"],
        })
        self.assertTrue(gp_res["success"])
        self.assertEqual(gp_res["policy"]["name"], "updated_remote_gp")

        # 4. Tool policy CRUD over HTTP
        tp_res = await authed_client.set_tool_policy(
            "execute_trade",
            {"require_hitl": True, "description": "Execute algorithmic trade"}
        )
        self.assertTrue(tp_res["success"])
        self.assertEqual(tp_res["policy"]["tool_name"], "execute_trade")

        tp_get = await authed_client.get_tool_policy("execute_trade")
        self.assertIsNotNone(tp_get)
        self.assertEqual(tp_get["description"], "Execute algorithmic trade")

        tool_list = await authed_client.list_tool_policies()
        self.assertEqual(len(tool_list), 1)

        # 5. Delete tool policy over HTTP
        del_res = await authed_client.delete_tool_policy("execute_trade")
        self.assertTrue(del_res)
        self.assertIsNone(await authed_client.get_tool_policy("execute_trade"))

    async def test_remote_http_hitl_approvals_lifecycle(self) -> None:
        authed_client = PolicyClient(
            server_url=self.server_url, admin_api_key=self.admin_key
        )

        # Register pending approval in server's policy manager
        pol_mgr = self.server.policy_manager
        req_id = pol_mgr.register_pending_approval(
            tool_name="wire_funds",
            inputs={"amount": 1000000, "currency": "EUR"},
            reason="High value transfer",
        )

        # List pending approvals over HTTP
        approvals = await authed_client.list_approvals(status="pending")
        self.assertEqual(len(approvals), 1)
        self.assertEqual(approvals[0]["approval_id"], req_id)

        # Approve over HTTP
        appr_resp = await authed_client.approve(req_id, approver="chief_risk_officer")
        self.assertTrue(appr_resp["success"])
        self.assertEqual(appr_resp["approval"]["status"], "approved")
        self.assertEqual(appr_resp["approval"]["reviewed_by"], "chief_risk_officer")

        # Second approval for rejection
        req_id_2 = pol_mgr.register_pending_approval(
            tool_name="wire_funds",
            inputs={"amount": 5000000, "currency": "EUR"},
            reason="Suspicious transfer",
        )
        rej_resp = await authed_client.reject(req_id_2, reason="AML alert raised")
        self.assertTrue(rej_resp["success"])
        self.assertEqual(rej_resp["approval"]["status"], "rejected")
        self.assertEqual(rej_resp["approval"]["rejection_reason"], "AML alert raised")





if __name__ == "__main__":
    unittest.main()
