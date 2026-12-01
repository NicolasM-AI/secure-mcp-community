"""
Unit and end-to-end MCP server integration tests for URL placeholder handling:
1. `data.mapping` support (forward & reverse aliases, precedence, payload exclusion, error templates)
2. Cross-module placeholder consistency (`{p}`, `{{p}}`, `{{{p}}}`, hyphens `{action-code}`, dots `{user.id}`)
3. RFC 3986 URL percent-encoding (`urllib.parse.quote(..., safe="")`, regex-escape safety, query preservation)
4. `None` value handling (null placeholder rejection with & without SchemaController, null query omission)
"""

from __future__ import annotations

import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
from typing import Any, Dict, List
import unittest
from urllib.parse import parse_qs, urlsplit

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent_permissioning import normalize_permission, permission_matches_request
from fastmcp import Client
from gateway_config_manager import canonicalize_endpoint_id
from generic_proxy import (
    ProxyService,
    aggregate_tool_inputs,
    extract_url_placeholders,
    interpolate_url_placeholders,
)
from schema_controller import SchemaController
from server import create_universal_mcp_server
from tool_registry import ToolRegistry


class _EchoUpstreamServer:
    """Thread-safe local HTTP server recording raw request paths, queries, and JSON bodies."""

    def __init__(self) -> None:
        self.requests: List[Dict[str, Any]] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(length).decode("utf-8") if length else ""
                parsed_body = None
                if raw_body:
                    try:
                        parsed_body = json.loads(raw_body)
                    except json.JSONDecodeError:
                        parsed_body = raw_body

                split = urlsplit(self.path)
                rec = {
                    "method": method,
                    "raw_target": self.path,
                    "raw_path": split.path,
                    "raw_query": split.query,
                    "query": {
                        k: v[0] if len(v) == 1 else v
                        for k, v in parse_qs(split.query, keep_blank_values=True).items()
                    },
                    "json": parsed_body,
                }
                parent.requests.append(rec)

                if split.path.endswith("/force-404"):
                    status = 404
                    resp_obj: Dict[str, Any] = {"message": "resource missing"}
                else:
                    status = 200
                    resp_obj = {"echo": rec}

                payload = json.dumps(resp_obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def do_PUT(self) -> None:
                self._handle("PUT")

            def do_PATCH(self) -> None:
                self._handle("PATCH")

            def do_DELETE(self) -> None:
                self._handle("DELETE")

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> "_EchoUpstreamServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class TestURLPlaceholdersUnitAndIntegration(unittest.IsolatedAsyncioTestCase):
    upstream: _EchoUpstreamServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.upstream = _EchoUpstreamServer().start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.upstream.stop()

    def setUp(self) -> None:
        self.upstream.requests.clear()

    async def test_01_data_mapping_on_hyphenated_and_aliased_url_placeholders(self) -> None:
        """Verifies `data.mapping` resolves URL placeholders without leaking into body/query."""
        tool_cfg = {
            "tools": [
                {
                    "identity": {
                        "name": "initiate_customer_action",
                        "description": "Initiate customer action",
                    },
                    "connection": {
                        "method": "PUT",
                        "url": f"{self.upstream.base_url}/v1/customer-actions/initiate-action/{{action-code}}",
                    },
                    "data": {
                        "input": {
                            "action-code": {"type": "text", "length_min": 3},
                            "targetPartyId": "string",
                        },
                        "mapping": {
                            "action_code": "action-code",
                        },
                    },
                    "errors": {
                        "404": "Customer action '{action-code}' was not found.",
                    },
                    "schema_control": {
                        "enabled": True,
                        "allow_unknown_fields": False,
                    },
                }
            ]
        }

        proxy_svc = ProxyService()
        try:
            # 1. Pass Pythonic mapped key `action_code`
            res = await proxy_svc.execute_from_config(
                tool_cfg,
                inputs={"action_code": "BLOCK_CARD", "targetPartyId": "party_99"},
            )
            self.assertTrue(res["success"], res)
            self.assertEqual(
                res["data"]["echo"]["raw_path"],
                "/v1/customer-actions/initiate-action/BLOCK_CARD",
            )
            # Neither `action_code` nor `action-code` may leak into the PUT JSON body
            self.assertEqual(res["data"]["echo"]["json"], {"targetPartyId": "party_99"})

            # 2. Pass canonical hyphenated key `action-code` directly
            res_direct = await proxy_svc.execute_from_config(
                tool_cfg,
                inputs={"action-code": "RESET_PIN", "targetPartyId": "party_100"},
            )
            self.assertTrue(res_direct["success"], res_direct)
            self.assertEqual(
                res_direct["data"]["echo"]["raw_path"],
                "/v1/customer-actions/initiate-action/RESET_PIN",
            )
            self.assertEqual(res_direct["data"]["echo"]["json"], {"targetPartyId": "party_100"})

            # 3. Schema validation still enforces `length_min: 3` via mapped alias
            res_invalid = await proxy_svc.execute_from_config(
                tool_cfg,
                inputs={"action_code": "AB", "targetPartyId": "party_99"},
            )
            self.assertFalse(res_invalid["success"])
            self.assertEqual(res_invalid["status_code"], 400)
            self.assertEqual(res_invalid["error_code"], "schema_validation_failed")

            # 4. Upstream 404 interpolates `{action-code}` in error description even when `action_code` was passed
            tool_404 = copy.deepcopy(tool_cfg)
            tool_404["tools"][0]["connection"]["url"] = (
                f"{self.upstream.base_url}/v1/customer-actions/{{action-code}}/force-404"
            )
            res_404 = await proxy_svc.execute_from_config(
                tool_404,
                inputs={"action_code": "ACT_MISSING", "targetPartyId": "party_99"},
            )
            self.assertFalse(res_404["success"])
            self.assertEqual(res_404["status_code"], 404)
            self.assertEqual(
                res_404["error_description"],
                "Customer action 'ACT_MISSING' was not found.",
            )
        finally:
            await proxy_svc.close()

    async def test_02_mapping_precedence_and_reverse_alias_definitions(self) -> None:
        """Verifies override precedence across aliases and schema declared on source alias."""
        tool_cfg = {
            "identity": {"name": "get_user_by_dot_placeholder"},
            "connection": {
                "method": "GET",
                "url": f"{self.upstream.base_url}/v1/orgs/{{{{org.id}}}}/users/{{user-id}}",
            },
            "data": {
                "input": {
                    # Declared using Pythonic source alias rather than `{user-id}`
                    "user_id": {"type": "text", "regex": "^usr_[0-9]+$"},
                    "org_id": "string",
                },
                "input_values": {
                    "org.id": "org_default",
                    "user-id": "usr_0",
                },
                "mapping": {
                    "org_id": "org.id",
                    "user_id": "user-id",
                },
            },
            "schema_control": {"enabled": True, "allow_unknown_fields": False},
        }

        self.assertEqual(
            extract_url_placeholders(tool_cfg["connection"]["url"]),
            ["org.id", "user-id"],
        )

        proxy_svc = ProxyService()
        try:
            # Call-time `org_id` and `user_id` override `data.input_values` defaults on `org.id` / `user-id`
            res = await proxy_svc.execute_from_config(
                tool_cfg,
                inputs={"org_id": "org_override", "user_id": "usr_42"},
            )
            self.assertTrue(res["success"], res)
            self.assertEqual(
                res["data"]["echo"]["raw_path"],
                "/v1/orgs/org_override/users/usr_42",
            )
            self.assertEqual(res["data"]["echo"]["raw_query"], "")

            # Passing invalid `user-id` directly is STILL caught by `user_id` regex rule!
            bad = await proxy_svc.execute_from_config(
                tool_cfg,
                inputs={"user-id": "invalid_user"},
            )
            self.assertFalse(bad["success"])
            self.assertEqual(bad["error_code"], "schema_validation_failed")
        finally:
            await proxy_svc.close()

    async def test_03_url_encoding_special_characters_and_query_preservation(self) -> None:
        """Verifies RFC 3986 percent-encoding, regex backslash safety, and query merging."""
        tool_cfg = {
            "identity": {"name": "lookup_resource"},
            "connection": {
                "method": "GET",
                "url": f"{self.upstream.base_url}/v1/items/{{item_id}}?env={{{{env_name}}}}",
            },
            "data": {
                "input": {
                    "item_id": "string",
                    "env_name": "string",
                    "limit": "int",
                },
            },
        }

        proxy_svc = ProxyService()
        try:
            # Path traversal / reserved chars / spaces / regex backrefs must be percent-encoded
            tricky_id = r"../admin/report 1?debug=true&x=2#top\1\g<0>"
            res = await proxy_svc.execute_from_config(
                tool_cfg,
                inputs={
                    "item_id": tricky_id,
                    "env_name": "stage east/1",
                    "limit": 25,
                },
            )
            self.assertTrue(res["success"], res)
            echo = res["data"]["echo"]
            self.assertEqual(
                echo["raw_path"],
                "/v1/items/..%2Fadmin%2Freport%201%3Fdebug%3Dtrue%26x%3D2%23top%5C1%5Cg%3C0%3E",
            )
            # Both the templated URL query (`env=...`) AND payload query (`limit=25`) are preserved
            self.assertEqual(echo["query"], {"env": "stage east/1", "limit": "25"})
        finally:
            await proxy_svc.close()

        # Verify `SchemaController.validate_call_api` URL-decodes percent-encoded path segments
        sc = SchemaController(
            enabled=True,
            tools=[
                {
                    "identity": {"name": "get_contact"},
                    "connection": {"method": "GET", "url": "/v1/contacts/{email}"},
                    "data": {"input": {"email": {"type": "text", "is_email": True}}},
                }
            ],
        )
        ok_encoded = sc.validate_call_api("GET", "/v1/contacts/ops%40acme.com")
        self.assertTrue(ok_encoded.valid, ok_encoded.violations)
        bad_encoded = sc.validate_call_api("GET", "/v1/contacts/not-an-email%2Fbad")
        self.assertFalse(bad_encoded.valid)

    async def test_04_none_values_rejected_in_placeholders_and_omitted_from_query(self) -> None:
        """Verifies `None` never becomes `'None'` in URLs and is omitted from GET query strings."""
        tool_cfg = {
            "identity": {"name": "search_account_tx"},
            "connection": {
                "method": "GET",
                "url": f"{self.upstream.base_url}/v1/accounts/{{account-id}}/tx",
            },
            "data": {
                "input": {
                    "account-id": "string",
                    "status": {"type": "text", "nullable": True},
                    "cursor": {"type": "text", "nullable": True},
                },
                "input_values": {
                    "account-id": "acc_default",
                },
                "mapping": {
                    "account_id": "account-id",
                },
            },
        }

        proxy_svc = ProxyService()
        try:
            before = len(self.upstream.requests)

            # 1. With SchemaController enabled: explicit `None` on mapped placeholder rejected (400)
            res_sc_null = await proxy_svc.execute_from_config(
                tool_cfg,
                inputs={"account_id": None, "status": "SETTLED"},
            )
            self.assertFalse(res_sc_null["success"])
            self.assertEqual(res_sc_null["status_code"], 400)
            self.assertEqual(res_sc_null["error_code"], "schema_validation_failed")
            self.assertEqual(len(self.upstream.requests), before)

            # 2. With SchemaController bypassed (`schema_control=False`): `None` STILL rejected (400)
            res_bypass_null = await proxy_svc.execute_from_config(
                tool_cfg,
                inputs={"account_id": None, "status": "SETTLED"},
                schema_control=False,
            )
            self.assertFalse(res_bypass_null["success"])
            self.assertEqual(res_bypass_null["status_code"], 400)
            self.assertEqual(res_bypass_null["error_code"], "null_parameter")
            self.assertIn("cannot be null", res_bypass_null["error"])
            self.assertEqual(len(self.upstream.requests), before)

            # 3. Null template default in `data.input_values` overridden by non-null call input succeeds,
            #    while `None` optional query parameter (`cursor=None`) is omitted from query string
            tool_null_default = copy.deepcopy(tool_cfg)
            tool_null_default["data"]["input_values"] = {"account-id": None}
            res_ok = await proxy_svc.execute_from_config(
                tool_null_default,
                inputs={"account_id": "acc_live_1", "status": "SETTLED", "cursor": None},
            )
            self.assertTrue(res_ok["success"], res_ok)
            self.assertEqual(res_ok["data"]["echo"]["raw_path"], "/v1/accounts/acc_live_1/tx")
            self.assertEqual(res_ok["data"]["echo"]["query"], {"status": "SETTLED"})
            self.assertNotIn("cursor", res_ok["data"]["echo"]["raw_query"])
        finally:
            await proxy_svc.close()

    async def test_05_end_to_end_mcp_server_consistency_double_braces_mapping_and_observability(self) -> None:
        """Verifies `server.py`, `PermissionController`, `MCPGateway`, and `ObservabilityManager` align."""
        # Unit consistency checks on permissioning and gateway canonicalization
        self.assertEqual(
            normalize_permission("PUT https://api.example.com/v1/actions/{{action-code}}"),
            "PUT /v1/actions/{action-code}",
        )
        self.assertTrue(
            permission_matches_request(
                "PUT /v1/actions/{action-code}",
                tool_name="initiate_customer_action",
                method="PUT",
                url=f"{self.upstream.base_url}/v1/actions/BLOCK%2FCARD",
            )
        )
        self.assertEqual(
            canonicalize_endpoint_id(
                "GET",
                f"{self.upstream.base_url}/fx/{{{{currency.date}}}}",
            ),
            f"GET {self.upstream.base_url}/fx/{{currency.date}}",
        )

        tools = [
            {
                "identity": {
                    "name": "initiate_customer_action",
                    "description": "Initiate customer action",
                },
                "connection": {
                    "method": "PUT",
                    "url": f"{self.upstream.base_url}/v1/actions/{{{{action-code}}}}",
                },
                "data": {
                    "input": {
                        "action-code": "string",
                        "targetPartyId": "string",
                    },
                    "mapping": {
                        "action_code": "action-code",
                    },
                },
            }
        ]
        reg = ToolRegistry("memory", tools=tools)
        mcp_srv = create_universal_mcp_server(mock_mode=True, registry=reg)

        async with Client(mcp_srv) as cli:
            raw = await cli.call_tool(
                "call_from_config",
                {
                    "tool_name": "initiate_customer_action",
                    "inputs": {
                        "action_code": "LOCK/ACCOUNT",
                        "targetPartyId": "p_77",
                    },
                },
            )
            res = json.loads(raw.content[0].text)
            self.assertTrue(res["success"], res)
            self.assertEqual(res["data"]["echo"]["raw_path"], "/v1/actions/LOCK%2FACCOUNT")
            self.assertEqual(res["data"]["echo"]["json"], {"targetPartyId": "p_77"})

            # Confirm Observability recorded the clean interpolated URL without outer `{...}` braces
            recorded = [
                r
                for r in mcp_srv.observability_db.query_tool_calls()
                if r.get("tool_name") == "initiate_customer_action"
            ]
            self.assertEqual(len(recorded), 1)
            self.assertEqual(
                recorded[0]["http_request"]["url"],
                f"{self.upstream.base_url}/v1/actions/LOCK%2FACCOUNT",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
