"""
Comprehensive test suite verifying:
1. Flag to activate/deactivate agent registration prior to connecting to endpoints.
2. Configurable tool display to decide which parts of a tool config are displayed to the agent
   (at server level, tool level, and per-request level), with zero clear-text secret leakage.
3. Partial config execution in `call_from_config` when enabled, and rejection when disabled.
4. The `call_from_tool_id` function (and sync variant) alongside existing functions (`call_api`, `call_from_config`).
"""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import sys
import threading
import time
from typing import Any, Dict, List, Optional
import unittest

CURRENT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = CURRENT_DIR.parent
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from server import create_universal_mcp_server
from tool_registry import ToolRegistry


class MockEchoServer(ThreadingHTTPServer):
    pass


class MockEchoHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        body = json.dumps({"echo": "get_ok", "path": self.path}).encode("utf-8")
        self.wfile.write(body)

    def do_POST(self) -> None:
        content_len = int(self.headers.get("Content-Length", 0))
        req_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
        try:
            parsed = json.loads(req_body)
        except Exception:
            parsed = {"raw": req_body}
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        body = json.dumps({"echo": "post_ok", "path": self.path, "data": parsed}).encode("utf-8")
        self.wfile.write(body)


class TestAgentRegistrationAndPartialConfig(unittest.IsolatedAsyncioTestCase):
    mock_server: Optional[MockEchoServer] = None
    mock_thread: Optional[threading.Thread] = None
    mock_base_url: str = ""

    @classmethod
    def setUpClass(cls) -> None:
        cls.mock_server = MockEchoServer(("127.0.0.1", 0), MockEchoHandler)
        cls.mock_port = cls.mock_server.server_address[1]
        cls.mock_base_url = f"http://127.0.0.1:{cls.mock_port}"
        cls.mock_thread = threading.Thread(target=cls.mock_server.serve_forever, daemon=True)
        cls.mock_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.mock_server:
            cls.mock_server.shutdown()
            cls.mock_server.server_close()
        if cls.mock_thread:
            cls.mock_thread.join(timeout=2)

    def _get_sample_tools(self) -> List[Dict[str, Any]]:
        return [
            {
                "tool_id": "echo_user_tool",
                "identity": {
                    "name": "echo_user",
                    "description": "Echo user information from backend API",
                    "category": "users",
                    "tags": ["demo", "echo"],
                },
                "connection": {
                    "url": f"{self.mock_base_url}/v1/users",
                    "method": "POST",
                    "headers": {"X-Custom": "secure-mcp"},
                    "api_key": "SUPER_SECRET_KEY_123",
                    "api_secret": "SUPER_SECRET_SECRET_456",
                },
                "data": {
                    "inputs": {
                        "properties": {
                            "username": {"type": "string"},
                            "role": {"type": "string"},
                        },
                        "required": ["username"],
                    }
                },
            },
            {
                "tool_id": "get_status_tool",
                "display_fields": ["tool_id", "name", "description"],
                "identity": {
                    "name": "get_status",
                    "description": "Get server health status",
                    "category": "system",
                    "tags": ["health"],
                },
                "connection": {
                    "url": f"{self.mock_base_url}/v1/status",
                    "method": "GET",
                    "token": "BEARER_SECRET_TOKEN_789",
                },
                "data": {
                    "inputs": {
                        "properties": {},
                    }
                },
            },
        ]

    # ----------------------------------------------------------------------
    # 1. Agent Registration Activation / Deactivation
    # ----------------------------------------------------------------------
    async def test_01_agent_registration_flag_activation(self) -> None:
        """When agent_registration=True, anonymous calls are rejected prior to connecting to endpoints."""
        registry = ToolRegistry(source="memory", initial_tools=self._get_sample_tools())
        server = create_universal_mcp_server(
            registry=registry,
            agent_registration=True,
            mock_mode=True,
            policy_enabled=False,
            allow_internal_ips=True,
        )
        self.assertTrue(server.agent_registration)

        # Anonymous call to call_from_config must fail with 401 missing_agent_id prior to connecting
        res_call = await server.call_from_config(
            tool_name="echo_user",
            inputs={"username": "alice"},
        )
        self.assertEqual(res_call.get("status_code"), 401)
        self.assertEqual(res_call.get("error_code"), "missing_agent_id")

        # Anonymous call to call_from_tool_id must fail with 401 missing_agent_id prior to connecting
        res_tid = await server.call_from_tool_id(
            tool_id="echo_user_tool",
            inputs={"username": "alice"},
        )
        self.assertEqual(res_tid.get("status_code"), 401)
        self.assertEqual(res_tid.get("error_code"), "missing_agent_id")

        # Anonymous call to call_api must fail with 401 missing_agent_id prior to connecting
        res_api = await server.call_api(
            "POST",
            f"{self.mock_base_url}/v1/users",
            body={"username": "alice"},
        )
        self.assertEqual(res_api.get("status_code"), 401)
        self.assertEqual(res_api.get("error_code"), "missing_agent_id")

    async def test_02_agent_registration_flag_deactivation(self) -> None:
        """When agent_registration=False, anonymous calls are permitted without agent registration."""
        registry = ToolRegistry(source="memory", initial_tools=self._get_sample_tools())
        server = create_universal_mcp_server(
            registry=registry,
            agent_registration=False,
            mock_mode=True,
            policy_enabled=False,
            allow_internal_ips=True,
        )
        self.assertFalse(server.agent_registration)

        # Call to list_registry_tools should succeed
        res_list = await server.list_registry_tools()
        self.assertIn("tools", res_list)
        self.assertEqual(len(res_list["tools"]), 2)

        # Anonymous call to call_from_config should succeed
        res_call = await server.call_from_config(
            tool_name="echo_user",
            inputs={"username": "bob"},
        )
        self.assertEqual(res_call.get("status_code"), 200)
        self.assertTrue(res_call.get("success"))

        # Anonymous call to call_from_tool_id should succeed
        res_tid = await server.call_from_tool_id(
            tool_id="echo_user_tool",
            inputs={"username": "bob"},
        )
        self.assertEqual(res_tid.get("status_code"), 200)
        self.assertTrue(res_tid.get("success"))

    # ----------------------------------------------------------------------
    # 2. Configurable Tool Display & Zero Clear-Text Secrets
    # ----------------------------------------------------------------------
    async def test_03_server_level_tool_display_fields(self) -> None:
        """Server-level tool_display_fields controls which fields are visible to agents."""
        registry = ToolRegistry(source="memory", initial_tools=self._get_sample_tools())
        server = create_universal_mcp_server(
            registry=registry,
            agent_registration=False,
            tool_display_fields=["tool_id", "name", "description"],
            mock_mode=True,
            policy_enabled=False,
            allow_internal_ips=True,
        )
        self.assertEqual(server.tool_display_fields, ["tool_id", "name", "description"])

        res = await server.list_registry_tools()
        tools = res.get("tools", [])
        self.assertEqual(len(tools), 2)
        for t in tools:
            self.assertIn("tool_id", t)
            self.assertIn("name", t)
            self.assertIn("description", t)
            # method and url should be excluded because not in tool_display_fields
            self.assertNotIn("method", t)
            self.assertNotIn("url", t)
            self.assertNotIn("connection", t)
            self.assertNotIn("api_key", t)

    async def test_04_tool_level_and_request_level_display_fields(self) -> None:
        """Tool-level display_fields and request-level fields argument override/filter fields."""
        registry = ToolRegistry(source="memory", initial_tools=self._get_sample_tools())
        server = create_universal_mcp_server(
            registry=registry,
            agent_registration=False,
            mock_mode=True,
            policy_enabled=False,
            allow_internal_ips=True,
        )

        # get_status_tool has display_fields: ["tool_id", "name", "description"]
        res = await server.list_registry_tools()
        status_tool = next(t for t in res["tools"] if t.get("name") == "get_status")
        self.assertIn("tool_id", status_tool)
        self.assertIn("name", status_tool)
        self.assertIn("description", status_tool)
        self.assertNotIn("url", status_tool)

        # Request-level fields override
        res_fields = await server.list_registry_tools(fields=["tool_id", "name"])
        for t in res_fields["tools"]:
            self.assertIn("tool_id", t)
            self.assertIn("name", t)
            self.assertNotIn("description", t)

        # Filter tools with fields
        res_filter = await server.filter_registry_tools(name="echo", fields=["tool_id", "method"])
        self.assertEqual(len(res_filter["tools"]), 1)
        self.assertEqual(res_filter["tools"][0].get("tool_id"), "echo_user_tool")
        self.assertEqual(res_filter["tools"][0].get("method"), "POST")
        self.assertNotIn("description", res_filter["tools"][0])

    async def test_05_zero_clear_text_secrets_in_tool_display(self) -> None:
        """Sensitive credentials (api_key, api_secret, token, password) are never displayed even if requested."""
        registry = ToolRegistry(source="memory", initial_tools=self._get_sample_tools())
        server = create_universal_mcp_server(
            registry=registry,
            agent_registration=False,
            mock_mode=True,
            policy_enabled=False,
            allow_internal_ips=True,
        )

        # Explicitly request api_key and connection fields
        res = await server.list_registry_tools(fields=["tool_id", "api_key", "api_secret", "connection", "token"])
        for t in res["tools"]:
            self.assertNotIn("api_key", t)
            self.assertNotIn("api_secret", t)
            self.assertNotIn("token", t)
            if "connection" in t and isinstance(t["connection"], dict):
                self.assertNotIn("api_key", t["connection"])
                self.assertNotIn("api_secret", t["connection"])
                self.assertNotIn("token", t["connection"])

    # ----------------------------------------------------------------------
    # 3. Partial Config Execution in call_from_config
    # ----------------------------------------------------------------------
    async def test_06_call_from_config_partial_config_enabled(self) -> None:
        """When allow_partial_config=True, executing with partial config hydrates from ToolRegistry."""
        registry = ToolRegistry(source="memory", initial_tools=self._get_sample_tools())
        server = create_universal_mcp_server(
            registry=registry,
            agent_registration=False,
            allow_partial_config=True,
            mock_mode=True,
            policy_enabled=False,
            allow_internal_ips=True,
        )
        self.assertTrue(server.allow_partial_config)

        # Call with partial config specifying only tool_id
        res = await server.call_from_config(
            config={"tool_id": "echo_user_tool"},
            inputs={"username": "charlie"},
        )
        self.assertEqual(res.get("status_code"), 200)
        self.assertTrue(res.get("success"))
        self.assertEqual(res["data"]["data"]["username"], "charlie")

        # Call with partial config containing inputs in config
        res2 = await server.call_from_config(
            config={"tool_id": "echo_user_tool", "inputs": {"username": "dana", "role": "admin"}},
        )
        self.assertEqual(res2.get("status_code"), 200)
        self.assertEqual(res2["data"]["data"]["username"], "dana")
        self.assertEqual(res2["data"]["data"]["role"], "admin")

        # Call with partial config specifying identity name
        res3 = await server.call_from_config(
            config={"name": "echo_user"},
            inputs={"username": "elena"},
        )
        self.assertEqual(res3.get("status_code"), 200)
        self.assertEqual(res3["data"]["data"]["username"], "elena")

    async def test_07_call_from_config_partial_config_disabled(self) -> None:
        """When allow_partial_config=False, executing with partial config is rejected."""
        registry = ToolRegistry(source="memory", initial_tools=self._get_sample_tools())
        server = create_universal_mcp_server(
            registry=registry,
            agent_registration=False,
            allow_partial_config=False,
            mock_mode=True,
            policy_enabled=False,
            allow_internal_ips=True,
        )
        self.assertFalse(server.allow_partial_config)

        # Partial config should fail with partial_config_disabled
        res = await server.call_from_config(
            config={"tool_id": "echo_user_tool"},
            inputs={"username": "frank"},
        )
        self.assertEqual(res.get("status_code"), 400)
        self.assertEqual(res.get("error_code"), "partial_config_disabled")

        # Full config with connection.url should still work
        full_cfg = {
            "identity": {"name": "full_echo"},
            "connection": {"url": f"{self.mock_base_url}/v1/users", "method": "POST"},
        }
        res_full = await server.call_from_config(
            config=full_cfg,
            inputs={"username": "grace"},
        )
        self.assertEqual(res_full.get("status_code"), 200)
        self.assertTrue(res_full.get("success"))

    # ----------------------------------------------------------------------
    # 4. New call_from_tool_id Function & Coexistence with Existing Functions
    # ----------------------------------------------------------------------
    async def test_08_call_from_tool_id_execution(self) -> None:
        """call_from_tool_id executes registered tools by ID, with async and sync support."""
        registry = ToolRegistry(source="memory", initial_tools=self._get_sample_tools())
        server = create_universal_mcp_server(
            registry=registry,
            agent_registration=False,
            mock_mode=True,
            policy_enabled=False,
            allow_internal_ips=True,
        )

        # Async execution by tool_id
        res = await server.call_from_tool_id(
            tool_id="echo_user_tool",
            inputs={"username": "heidi"},
        )
        self.assertEqual(res.get("status_code"), 200)
        self.assertTrue(res.get("success"))
        self.assertEqual(res["data"]["data"]["username"], "heidi")

        # Execution by tool name
        res_name = await server.call_from_tool_id(
            tool_id="echo_user",
            inputs={"username": "ivan"},
        )
        self.assertEqual(res_name.get("status_code"), 200)
        self.assertEqual(res_name["data"]["data"]["username"], "ivan")

        # Sync execution helper
        res_sync = server.call_from_tool_id_sync(
            tool_id="get_status_tool",
        )
        self.assertEqual(res_sync.get("status_code"), 200)

        # Unknown tool ID returns 404 tool_not_found
        res_err = await server.call_from_tool_id(
            tool_id="nonexistent_tool_xyz",
        )
        self.assertEqual(res_err.get("status_code"), 404)
        self.assertEqual(res_err.get("error_code"), "tool_not_found")

    async def test_09_coexistence_of_all_tool_execution_methods(self) -> None:
        """call_api, call_from_config, and call_from_tool_id all coexist and are registered tools."""
        registry = ToolRegistry(source="memory", initial_tools=self._get_sample_tools())
        server = create_universal_mcp_server(
            registry=registry,
            agent_registration=False,
            mock_mode=True,
            policy_enabled=False,
            allow_internal_ips=True,
        )

        # 1. call_api
        self.assertTrue(hasattr(server, "call_api"))
        res_api = await server.call_api(
            "POST",
            f"{self.mock_base_url}/v1/users",
            body={"username": "judy"},
        )
        self.assertEqual(res_api.get("status_code"), 200)

        # 2. call_from_config
        self.assertTrue(hasattr(server, "call_from_config"))
        res_cfg = await server.call_from_config(
            tool_name="echo_user",
            inputs={"username": "karl"},
        )
        self.assertEqual(res_cfg.get("status_code"), 200)

        # 3. call_from_tool_id
        self.assertTrue(hasattr(server, "call_from_tool_id"))
        res_tid = await server.call_from_tool_id(
            tool_id="echo_user_tool",
            inputs={"username": "leo"},
        )
        self.assertEqual(res_tid.get("status_code"), 200)

        # Check that MCP tools list includes all expected tools
        # In fastmcp, tools are registered in the server's tool manager
        tool_names = [t.name for t in (getattr(server, "_tools", {}).values() or [])]
        if not tool_names and hasattr(server, "_tool_manager"):
            tool_names = list(server._tool_manager._tools.keys())
        self.assertIn("call_api", tool_names)
        self.assertIn("call_from_config", tool_names)
        self.assertIn("call_from_tool_id", tool_names)
        self.assertIn("list_tools", tool_names)
        self.assertIn("filter_tools", tool_names)
        self.assertIn("search_tools", tool_names)


if __name__ == "__main__":
    unittest.main()
