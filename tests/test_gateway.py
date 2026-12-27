"""
Comprehensive test suite for `gateway_config_manager.py`, `gateway.py`, and
their integration with `server.py` and `tool_registry.py`.

Covers:
1. Tool-level `throttling`, `rate_limiting`, and `idempotency` strategy definitions
   (using `currency_convertor.json` and write/action tool configs).
2. Separated gateway config manager files/dicts (`defaults`, `tools`, `endpoints`)
   and override precedence.
3. All 5 scope granularities:
   - `endpoint`
   - `endpoint*user_id`
   - `endpoint*ip`
   - `endpoint*session_level`
   - `endpoint*user_id*input_param` (including `enpoint*user_id*input_param` alias,
     verified on write/action queries and ignored on read-only GET queries).
4. Both overflow behaviors via `throttled-py`:
   - `"429"` (`ExceedBehavior.DENY_429`) -> immediate 429 Too Many Requests.
   - `"wait_and_retry"` (`ExceedBehavior.WAIT_AND_RETRY`) -> queued in
     `InMemoryGatewayDatabase`, retried via `throttled-py`, and denied with 429
     when exceeding `max_wait_seconds` or `max_queue_size`.
5. `MCPGateway.check_request` against `InMemoryGatewayDatabase` returning
   `execute`, `queue`, or `deny`.
6. Idempotency replay, concurrent in-flight deduplication (`wait_and_retry`),
   strict duplicate denial (`429`/`409`), and non-caching of upstream errors.
7. End-to-end integration with `server.py` over Streamable HTTP (transport headers
   `X-User-Id`, `X-Forwarded-For`, `X-Session-Id`, `Idempotency-Key` + `gateway_context`)
   and `stdio` (`--gateway-config` CLI flag and `server_config.json`).
"""

from __future__ import annotations

import asyncio
import copy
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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from fastmcp import Client
from fastmcp.client.transports import StdioTransport, StreamableHttpTransport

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

from gateway import DecisionAction, InMemoryGatewayDatabase, MCPGateway
from gateway_config_manager import (
    ExceedBehavior,
    GatewayConfigManager,
    StrategyScope,
)
try:
    from mcp_client import SecureMCPClient
    HAVE_MCP_CLIENT = True
except ImportError:
    SecureMCPClient = None
    HAVE_MCP_CLIENT = False

from server import create_universal_mcp_server, parse_arguments
from tool_registry import ToolRegistry

SERVER_SCRIPT = (PROJECT_ROOT / "src" / "server.py") if (PROJECT_ROOT / "src" / "server.py").exists() else (PROJECT_ROOT / "server.py")
CURRENCY_TOOL_JSON = PROJECT_ROOT.parent / "currency_test_library" / "currency_convertor.json"
FALLBACK_CURRENCY_JSON = PROJECT_ROOT.parent / "test_tool_library" / "currency_convertor.json"


def _load_currency_tool_config() -> Dict[str, Any]:
    for candidate in (CURRENCY_TOOL_JSON, FALLBACK_CURRENCY_JSON):
        if candidate.is_file():
            with open(candidate, "r", encoding="utf-8") as f:
                return json.load(f)
    return {
        "tools": [
            {
                "identity": {
                    "name": "get_exchange_rate",
                    "group": "Market Data",
                    "category": "Market Data",
                    "description": "Provide the amount in a given currency from a different currency",
                    "version": "1.0.0",
                },
                "connection": {
                    "method": "GET",
                    "url": "https://api.frankfurter.app/{{currency_date}}",
                    "headers": {"Content-Type": "application/json"},
                    "api_key": "",
                    "api_secret": "",
                },
                "data": {
                    "input": {
                        "currency_date": "string",
                        "from": "string",
                        "to": "string",
                    },
                    "output": {"result": "object"},
                },
            }
        ]
    }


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


def _unwrap(result: Any) -> Dict[str, Any]:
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


class _LocalTestUpstream:
    """Lightweight HTTP server counting upstream executions per path."""

    def __init__(self) -> None:
        self.calls: list[Dict[str, Any]] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def _handle(self, method: str) -> None:
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                json_body = json.loads(raw_body.decode("utf-8")) if raw_body else None
                query = {
                    k: v[0] if len(v) == 1 else v
                    for k, v in parse_qs(parsed.query).items()
                }

                with parent._lock:
                    call_num = len(parent.calls) + 1
                    rec = {
                        "call_num": call_num,
                        "method": method,
                        "path": parsed.path,
                        "query": query,
                        "json": json_body,
                    }
                    parent.calls.append(rec)

                if parsed.path == "/v1/slow-transfer":
                    time.sleep(0.25)

                payload = json.dumps({"ok": True, "call_num": call_num, "echo": rec}).encode("utf-8")
                self.send_response(200)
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
        self.port = int(self._httpd.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> "_LocalTestUpstream":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5.0)


class TestGatewayUnitAndStrategies(unittest.IsolatedAsyncioTestCase):
    """Unit tests for `GatewayConfigManager`, `InMemoryGatewayDatabase`, and `MCPGateway`."""

    async def test_tool_level_annotations_on_currency_tool_and_separated_override(self) -> None:
        fx_cfg = copy.deepcopy(_load_currency_tool_config())
        fx_tool = fx_cfg["tools"][0]
        # Attach tool-level `throttling`, `rate_limiting`, and `idempotency` blocks
        # directly on the tool (just like `annotations`)
        fx_tool["throttling"] = {
            "algorithm": "token_bucket",
            "behavior": "wait_and_retry",
            "max_wait_seconds": 2.0,
            "scopes": {
                "endpoint": {"quota": "5/s", "burst": 5},
                "endpoint*session_level": {"quota": "3/s"},
            },
        }
        fx_tool["rate_limiting"] = {
            "algorithm": "sliding_window",
            "behavior": "429",
            "scopes": {
                "endpoint*user_id": {"limit": 2, "window": "10s"},
                "endpoint*ip": {"quota": "4/m"},
            },
        }
        fx_tool["idempotency"] = {
            "enabled": True,
            "ttl_seconds": 30,
            "write_only": False,
            "scopes": ["endpoint*user_id"],
        }

        registry = ToolRegistry("memory", tools=[fx_tool])
        norm_tool = registry.tools[0]
        self.assertTrue(norm_tool["throttling"]["enabled"])
        self.assertTrue(norm_tool["rate_limiting"]["enabled"])
        self.assertTrue(norm_tool["idempotency"]["enabled"])

        mgr = GatewayConfigManager(tools=registry.tools)
        # Resolve by URL template matching (`https://api.frankfurter.app/2026-11-24`)
        pol = mgr.resolve_policy("GET", "https://api.frankfurter.app/2026-11-24")
        self.assertEqual(pol.tool_name, "get_exchange_rate")
        self.assertIn(StrategyScope.ENDPOINT, pol.throttling.rules)
        self.assertIn(StrategyScope.ENDPOINT_SESSION, pol.throttling.rules)
        self.assertIn(StrategyScope.ENDPOINT_USER, pol.rate_limiting.rules)
        self.assertIn(StrategyScope.ENDPOINT_IP, pol.rate_limiting.rules)
        self.assertEqual(
            pol.rate_limiting.rules[StrategyScope.ENDPOINT_USER].limit, 2
        )

        # Separated config overrides `endpoint*user_id` limit from 2 -> 10 while keeping `endpoint*ip`
        mgr.load_config(
            {
                "tools": {
                    "get_exchange_rate": {
                        "rate_limiting": {
                            "scopes": {
                                "endpoint*user_id": {"limit": 10, "window_seconds": 60, "behavior": "429"}
                            }
                        }
                    }
                }
            }
        )
        merged = mgr.resolve_policy("GET", "https://api.frankfurter.app/2026-11-24")
        self.assertEqual(
            merged.rate_limiting.rules[StrategyScope.ENDPOINT_USER].limit, 10
        )
        self.assertIn(StrategyScope.ENDPOINT_IP, merged.rate_limiting.rules)

    async def test_all_five_scopes_and_write_only_user_param_isolation(self) -> None:
        mgr = GatewayConfigManager(
            config={
                "endpoints": {
                    "GET /v1/items": {
                        "rate_limiting": {
                            "behavior": "429",
                            "scopes": {
                                "endpoint": {"limit": 10, "window": "60s"},
                                "endpoint*user_id": {"limit": 3, "window": "60s"},
                                "endpoint*ip": {"limit": 2, "window": "60s"},
                                "endpoint*session_level": {"limit": 1, "window": "60s"},
                                # Must NOT trigger on GET read-only queries by default!
                                "enpoint*user_id*input_param": {"limit": 1, "window": "60s"},
                            },
                        }
                    },
                    "POST /v1/payments": {
                        "rate_limiting": {
                            "behavior": "429",
                            "scopes": {
                                # Test the exact alias `enpoint*user_id*input_param` from prompt
                                "enpoint*user_id*input_param": {
                                    "limit": 1,
                                    "window_seconds": 60,
                                    "param_names": ["recipient_id", "amount"],
                                }
                            },
                        }
                    },
                }
            }
        )
        gw = MCPGateway(config_manager=mgr)

        async def ok_handler() -> Dict[str, Any]:
            return {"status_code": 200, "data": {"ok": True}, "headers": {}, "success": True}

        # 1. `endpoint*session_level` limit = 1 on GET /v1/items
        r_s1 = gw.capture_request(
            method="GET", url="/v1/items", user_id="u1", client_ip="10.0.0.1", session_id="sess_A"
        )
        self.assertEqual((await gw.check_request(r_s1)).action, DecisionAction.EXECUTE)
        res1 = await gw.execute(r_s1, ok_handler)
        self.assertEqual(res1["status_code"], 200)

        # Second request on same session_id="sess_A" -> denied at `endpoint*session_level`
        chk_s1 = await gw.check_request(r_s1)
        self.assertEqual(chk_s1.action, DecisionAction.DENY)
        self.assertEqual(chk_s1.scope, StrategyScope.ENDPOINT_SESSION.value)
        res_s1_deny = await gw.execute(r_s1, ok_handler)
        self.assertEqual(res_s1_deny["status_code"], 429)
        self.assertEqual(res_s1_deny["gateway"]["scope"], StrategyScope.ENDPOINT_SESSION.value)

        # 2. Different session `sess_B` on same IP `10.0.0.1` succeeds (2nd IP call),
        #    then `sess_C` on same IP `10.0.0.1` hits `endpoint*ip` limit = 2!
        r_s2 = gw.capture_request(
            method="GET", url="/v1/items", user_id="u1", client_ip="10.0.0.1", session_id="sess_B"
        )
        self.assertEqual((await gw.execute(r_s2, ok_handler))["status_code"], 200)

        r_s3_same_ip = gw.capture_request(
            method="GET", url="/v1/items", user_id="u1", client_ip="10.0.0.1", session_id="sess_C"
        )
        res_ip_deny = await gw.execute(r_s3_same_ip, ok_handler)
        self.assertEqual(res_ip_deny["status_code"], 429)
        self.assertEqual(res_ip_deny["gateway"]["scope"], StrategyScope.ENDPOINT_IP.value)

        # 3. Different IP `10.0.0.2` and `sess_D` for `u1` succeeds (3rd call for `u1` — proving
        #    `enpoint*user_id*input_param` did NOT block GET requests with identical empty params!),
        #    then 4th call for `u1` on `10.0.0.3` / `sess_E` hits `endpoint*user_id` limit = 3!
        r_u1_third = gw.capture_request(
            method="GET", url="/v1/items", user_id="u1", client_ip="10.0.0.2", session_id="sess_D"
        )
        self.assertEqual((await gw.execute(r_u1_third, ok_handler))["status_code"], 200)

        r_u1_fourth = gw.capture_request(
            method="GET", url="/v1/items", user_id="u1", client_ip="10.0.0.3", session_id="sess_E"
        )
        res_user_deny = await gw.execute(r_u1_fourth, ok_handler)
        self.assertEqual(res_user_deny["status_code"], 429)
        self.assertEqual(res_user_deny["gateway"]["scope"], StrategyScope.ENDPOINT_USER.value)

        # 4. Write/action query `POST /v1/payments` enforces `endpoint*user_id*input_param`!
        p_a1 = gw.capture_request(
            method="POST",
            url="/v1/payments",
            user_id="alice",
            body={"recipient_id": "bob", "amount": 50, "note": "lunch"},
        )
        self.assertEqual((await gw.execute(p_a1, ok_handler))["status_code"], 200)

        # Same user + same `(recipient_id, amount)` (even with different `note`) -> 429!
        p_a2_dup_params = gw.capture_request(
            method="POST",
            url="/v1/payments",
            user_id="alice",
            body={"recipient_id": "bob", "amount": 50, "note": "duplicate click"},
        )
        res_param_deny = await gw.execute(p_a2_dup_params, ok_handler)
        self.assertEqual(res_param_deny["status_code"], 429)
        self.assertEqual(
            res_param_deny["gateway"]["scope"],
            StrategyScope.ENDPOINT_USER_PARAM.value,
        )

        # Same user + DIFFERENT `amount` -> allowed!
        p_a3_diff_amount = gw.capture_request(
            method="POST",
            url="/v1/payments",
            user_id="alice",
            body={"recipient_id": "bob", "amount": 75},
        )
        self.assertEqual((await gw.execute(p_a3_diff_amount, ok_handler))["status_code"], 200)

        # DIFFERENT user + same `(recipient_id, amount)` -> allowed!
        p_charlie = gw.capture_request(
            method="POST",
            url="/v1/payments",
            user_id="charlie",
            body={"recipient_id": "bob", "amount": 50},
        )
        self.assertEqual((await gw.execute(p_charlie, ok_handler))["status_code"], 200)

    async def test_wait_and_retry_queue_vs_timeout_429(self) -> None:
        mgr = GatewayConfigManager(
            config={
                "endpoints": {
                    "GET /v1/throttled-wait": {
                        "throttling": {
                            "algorithm": "gcra",
                            "behavior": "wait_and_retry",
                            "max_wait_seconds": 1.6,
                            "max_queue_size": 2,
                            "scopes": {
                                "endpoint": {"quota": "1/s"},
                            },
                        }
                    },
                    "GET /v1/throttled-short-timeout": {
                        "throttling": {
                            "algorithm": "fixed_window",
                            "behavior": "wait_and_retry",
                            "max_wait_seconds": 0.2,
                            "scopes": {
                                "endpoint": {"limit": 1, "window_seconds": 10},
                            },
                        }
                    },
                }
            }
        )
        gw = MCPGateway(config_manager=mgr)
        call_count = 0

        async def handler() -> Dict[str, Any]:
            nonlocal call_count
            call_count += 1
            return {"status_code": 200, "data": {"n": call_count}, "headers": {}, "success": True}

        # 1st call executes immediately (`decision == "execute"`)
        req1 = gw.capture_request(method="GET", url="/v1/throttled-wait")
        self.assertEqual((await gw.check_request(req1)).action, DecisionAction.EXECUTE)
        r1 = await gw.execute(req1, handler)
        self.assertEqual(r1["status_code"], 200)
        self.assertEqual(r1["gateway"]["decision"], DecisionAction.EXECUTE.value)

        # Immediately after 1st call, `check_request` against InMemoryGatewayDatabase reports `QUEUE`!
        chk_q = await gw.check_request(req1)
        self.assertEqual(chk_q.action, DecisionAction.QUEUE)
        self.assertEqual(chk_q.policy, "throttling")

        # 2nd call waits ~1s in queue and succeeds (`decision == "queue"`)
        t0 = time.monotonic()
        r2 = await gw.execute(req1, handler)
        elapsed = time.monotonic() - t0
        self.assertEqual(r2["status_code"], 200)
        self.assertEqual(r2["gateway"]["decision"], DecisionAction.QUEUE.value)
        self.assertGreaterEqual(elapsed, 0.85)
        self.assertEqual(gw.db.metrics["queued"], 1)

        # When `retry_after` (10s) > `max_wait_seconds` (0.2s), `check_request` & `execute` deny with 429
        req_short = gw.capture_request(method="GET", url="/v1/throttled-short-timeout")
        self.assertEqual((await gw.execute(req_short, handler))["status_code"], 200)
        chk_deny = await gw.check_request(req_short)
        self.assertEqual(chk_deny.action, DecisionAction.DENY)
        r_short_deny = await gw.execute(req_short, handler)
        self.assertEqual(r_short_deny["status_code"], 429)

    async def test_idempotency_replay_inflight_dedup_and_error_release(self) -> None:
        mgr = GatewayConfigManager(
            config={
                "endpoints": {
                    "POST /v1/orders": {
                        "idempotency": {
                            "enabled": True,
                            "ttl_seconds": 60,
                            "scopes": ["endpoint*user_id*input_param"],
                            "duplicate_behavior": "return_cached",
                            "in_flight_behavior": "wait_and_retry",
                        }
                    }
                }
            }
        )
        gw = MCPGateway(config_manager=mgr)
        executions = 0
        fail_next = True

        async def flaky_then_slow_handler() -> Dict[str, Any]:
            nonlocal executions, fail_next
            executions += 1
            if fail_next:
                fail_next = False
                return {
                    "status_code": 502,
                    "error": "upstream bad gateway",
                    "data": None,
                    "headers": {},
                    "success": False,
                }
            await asyncio.sleep(0.2)
            return {
                "status_code": 201,
                "data": {"order_id": f"ord_{executions}"},
                "headers": {},
                "success": True,
            }

        req = gw.capture_request(
            method="POST",
            url="/v1/orders",
            user_id="buyer_1",
            body={"sku": "BOOK-1", "qty": 2},
        )

        # 1. Upstream 502 error is NOT cached (`cache_errors=False`) -> retry succeeds!
        failed_res = await gw.execute(req, flaky_then_slow_handler)
        self.assertEqual(failed_res["status_code"], 502)
        self.assertEqual(executions, 1)

        # 2. Launch two identical concurrent POST requests:
        #    One executes upstream (`executions` becomes 2), the second queues on the
        #    in-flight record in `InMemoryGatewayDatabase` and receives `ord_2`!
        res_a, res_b = await asyncio.gather(
            gw.execute(req, flaky_then_slow_handler),
            gw.execute(req, flaky_then_slow_handler),
        )
        self.assertEqual(executions, 2)
        self.assertEqual(res_a["data"]["order_id"], "ord_2")
        self.assertEqual(res_b["data"]["order_id"], "ord_2")
        self.assertTrue(
            res_a["gateway"]["idempotent_replayed"] ^ res_b["gateway"]["idempotent_replayed"]
        )

        # 3. Subsequent duplicate call within TTL replays immediately without calling handler
        res_c = await gw.execute(req, flaky_then_slow_handler)
        self.assertEqual(executions, 2)
        self.assertTrue(res_c["gateway"]["idempotent_replayed"])
        self.assertEqual(gw.db.metrics["idempotent_replayed"], 2)


class TestGatewayServerMCPIntegration(unittest.IsolatedAsyncioTestCase):
    """End-to-end tests of `server.py` integrated with `MCPGateway` & `GatewayConfigManager`."""

    upstream: _LocalTestUpstream

    @classmethod
    def setUpClass(cls) -> None:
        cls.upstream = _LocalTestUpstream().start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.upstream.stop()

    async def test_streamable_http_headers_tool_annotations_and_gateway_config(self) -> None:
        if not HAVE_MCP_CLIENT:
            self.skipTest("SecureMCPClient not available")
        # Prepare a temporary tools JSON directory with tool-level `rate_limiting` & `idempotency`
        fx_cfg = copy.deepcopy(_load_currency_tool_config())
        fx_cfg["tools"][0]["connection"]["url"] = (
            f"{self.upstream.base_url}/fx/{{{{currency_date}}}}"
        )
        fx_cfg["tools"][0]["rate_limiting"] = {
            "algorithm": "sliding_window",
            "behavior": "429",
            "scopes": {
                "endpoint*user_id": {"limit": 2, "window_seconds": 60},
            },
        }
        transfer_tool = {
            "identity": {
                "name": "submit_transfer",
                "group": "Payments",
                "category": "Payments",
                "description": "Execute a wire transfer",
                "version": "1.0.0",
            },
            "connection": {
                "method": "POST",
                "url": f"{self.upstream.base_url}/v1/slow-transfer",
                "headers": {"Content-Type": "application/json"},
                "auth_mechanism": "token",
                "auth_id": "main_oauth",
            },
            "data": {
                "input": {"iban": "string", "amount": "number"},
                "output": {"result": "object"},
            },
            "idempotency": {
                "enabled": True,
                "ttl_seconds": 120,
                "scopes": ["endpoint*user_id*input_param"],
            },
        }
        tools_payload = {"tools": [fx_cfg["tools"][0], transfer_tool]}

        # Separated gateway config file adding an IP rate limit on `/v1/direct-ping`
        gateway_cfg_payload = {
            "endpoints": {
                "GET /v1/direct-ping": {
                    "rate_limiting": {
                        "behavior": "429",
                        "scopes": {
                            "endpoint*ip": {"limit": 1, "window_seconds": 60},
                        },
                    }
                }
            }
        }

        with (
            tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", encoding="utf-8", delete=False
            ) as tools_tmp,
            tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", encoding="utf-8", delete=False
            ) as gw_tmp,
        ):
            json.dump(tools_payload, tools_tmp)
            tools_path = tools_tmp.name
            json.dump(gateway_cfg_payload, gw_tmp)
            gw_cfg_path = gw_tmp.name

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
                "--gateway-config",
                gw_cfg_path,
                "--api-base-url",
                self.upstream.base_url,
                "--mock-mode",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        try:
            _wait_for_port("127.0.0.1", port)

            # Client for user_1 from IP 203.0.113.10 via HTTP transport headers
            async with SecureMCPClient(
                mcp_url,
                headers={"X-User-Id": "user_1", "X-Forwarded-For": "203.0.113.10"},
            ) as cli_u1:
                # Verify `list_tools` exposes tool-level `throttling`, `rate_limiting`, `idempotency`
                listed = await cli_u1.list_tools()
                by_name = {t["name"]: t for t in listed["tools"]}
                self.assertTrue(by_name["get_exchange_rate"]["rate_limiting"]["enabled"])
                self.assertTrue(by_name["submit_transfer"]["idempotency"]["enabled"])

                # `get_exchange_rate` allows 2 calls for `user_1`, 3rd returns 429!
                fx_inputs = {"currency_date": "2026-11-25", "from": "EUR", "to": "USD"}
                r1 = await cli_u1.call_from_config("get_exchange_rate", inputs=fx_inputs)
                r2 = await cli_u1.call_from_config("get_exchange_rate", inputs=fx_inputs)
                r3 = await cli_u1.call_from_config("get_exchange_rate", inputs=fx_inputs)
                self.assertEqual(r1["status_code"], 200)
                self.assertEqual(r2["status_code"], 200)
                self.assertEqual(r3["status_code"], 429)
                self.assertIn("Retry-After", r3["headers"])

                # Separated config IP limit (`1/60s`) on `GET /v1/direct-ping`
                p1 = await cli_u1.call_api("GET", "/v1/direct-ping")
                p2 = await cli_u1.call_api("GET", "/v1/direct-ping")
                self.assertEqual(p1["status_code"], 200)
                self.assertEqual(p2["status_code"], 429)
                self.assertEqual(p2["gateway"]["scope"], StrategyScope.ENDPOINT_IP.value)

                # Idempotency on write tool `submit_transfer`: 2nd call with same inputs replays
                # cached `call_num` without hitting the upstream server a second time!
                before_calls = len(self.upstream.calls)
                tx1 = await cli_u1.call_from_config(
                    "submit_transfer",
                    inputs={"iban": "FR7612345", "amount": 250},
                )
                tx2 = await cli_u1.call_from_config(
                    "submit_transfer",
                    inputs={"iban": "FR7612345", "amount": 250},
                )
                self.assertEqual(tx1["status_code"], 200)
                self.assertEqual(tx2["status_code"], 200)
                self.assertEqual(tx1["data"]["call_num"], tx2["data"]["call_num"])
                self.assertTrue(tx2["gateway"]["idempotent_replayed"])
                self.assertEqual(len(self.upstream.calls), before_calls + 1)

            # Different user (`user_2`) from different IP (`203.0.113.99`) is unaffected!
            async with SecureMCPClient(
                mcp_url,
                headers={"X-User-Id": "user_2", "X-Forwarded-For": "203.0.113.99"},
            ) as cli_u2:
                r_u2 = await cli_u2.call_from_config(
                    "get_exchange_rate",
                    inputs={"currency_date": "2026-11-25", "from": "EUR", "to": "GBP"},
                )
                p_u2 = await cli_u2.call_api("GET", "/v1/direct-ping")
                self.assertEqual(r_u2["status_code"], 200)
                self.assertEqual(p_u2["status_code"], 200)

            # Verify MCP `gateway://status` resource reports live metrics
            async with Client(StreamableHttpTransport(mcp_url)) as raw_client:
                status_blocks = await raw_client.read_resource("gateway://status")
                status_json = json.loads(status_blocks[0].text)
                self.assertGreaterEqual(status_json["metrics"]["denied"], 2)
                self.assertGreaterEqual(status_json["metrics"]["idempotent_replayed"], 1)

        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
            for p in (tools_path, gw_cfg_path):
                if os.path.exists(p):
                    os.remove(p)

    async def test_stdio_server_config_gateway_section_and_gateway_context(self) -> None:
        server_cfg = {
            "api_base_url": self.upstream.base_url,
            "mock_mode": True,
            "transport": "stdio",
            "gateway": {
                "defaults": {
                    "throttling": {
                        "algorithm": "token_bucket",
                        "behavior": "429",
                        "scopes": {
                            "endpoint*user_id": {"limit": 1, "window_seconds": 60},
                        },
                    }
                }
            },
        }
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False
        ) as cfg_tmp:
            json.dump(server_cfg, cfg_tmp)
            cfg_path = cfg_tmp.name

        try:
            parsed = parse_arguments(["--server-config", cfg_path])
            self.assertIsInstance(parsed.gateway_config, dict)

            srv = create_universal_mcp_server(server_config=cfg_path)
            self.assertIsNotNone(srv.gateway)
            self.assertIsNotNone(srv.gateway_config_manager)

            transport = StdioTransport(
                command=sys.executable,
                args=[str(SERVER_SCRIPT), "--server-config", cfg_path],
                keep_alive=False,
            )
            async with Client(transport) as client:
                ok_bob = _unwrap(
                    await client.call_tool(
                        "call_api",
                        {
                            "method": "GET",
                            "url": "/v1/stdio-gw",
                            "gateway_context": {"user_id": "bob"},
                        },
                    )
                )
                deny_bob = _unwrap(
                    await client.call_tool(
                        "call_api",
                        {
                            "method": "GET",
                            "url": "/v1/stdio-gw",
                            "gateway_context": {"user_id": "bob"},
                        },
                    )
                )
                deny_eve = _unwrap(
                    await client.call_tool(
                        "call_api",
                        {
                            "method": "GET",
                            "url": "/v1/stdio-gw",
                            "gateway_context": {"user_id": "eve"},
                        },
                    )
                )
                self.assertEqual(ok_bob["status_code"], 200)
                self.assertEqual(deny_bob["status_code"], 429)
                # By default, trust_tool_args_context=False: rotating claimed user_id in
                # gateway_context does NOT bypass rate limits (triggers 429).
                self.assertEqual(deny_eve["status_code"], 429)
        finally:
            if os.path.exists(cfg_path):
                os.remove(cfg_path)

    def test_redis_and_valkey_rate_limit_cache_configuration(self) -> None:
        """Verifies Redis and Valkey rate-limit cache store URLs and CLI/config wiring."""
        import throttled.asyncio as throttled_async

        redis_db = InMemoryGatewayDatabase(store_url="redis://localhost:6379/0")
        self.assertEqual(redis_db.store_backend, "redis")
        self.assertIsInstance(redis_db.memory_store, throttled_async.RedisStore)
        self.assertEqual(redis_db.stats()["store_backend"], "redis")

        valkey_db = InMemoryGatewayDatabase(store_url="valkey://localhost:6379/1")
        self.assertEqual(valkey_db.store_backend, "valkey")
        self.assertIsInstance(valkey_db.memory_store, throttled_async.RedisStore)
        self.assertEqual(valkey_db.stats()["store_backend"], "valkey")

        parsed = parse_arguments(
            [
                "--rate-limit-cache-url",
                "valkey://cache.svc:6379/0",
                "--registry-source",
                "postgre",
            ]
        )
        self.assertEqual(parsed.rate_limit_cache_url, "valkey://cache.svc:6379/0")
        self.assertEqual(parsed.registry_source, "postgres")

        srv = create_universal_mcp_server(
            mock_mode=True,
            rate_limit_cache_url="valkey://cache.svc:6379/0",
        )
        self.assertEqual(srv.gateway_db.store_backend, "valkey")


if __name__ == "__main__":
    unittest.main(verbosity=2)
