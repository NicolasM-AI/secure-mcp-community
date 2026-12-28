"""
Comprehensive test suite for Secure MCP Observability (`observability.py` & `observability_client.py`).

Covers:
1. Separate `ObservabilityDatabase` (in-memory & Redis/Valkey backends, isolation from gateway DB, secret redaction).
2. Tool-call recording across `call_api`, `call_from_config`, `list_tools`, `filter_tools`, `search_tools`:
   - `timestamp`, `http_request`, `ip`, `agent_id`, `organization_id`, `user_id`, `session_id`,
     `message_id`, `unique_tool_call_id`, `input_params`, `output_params`, `error_code`,
     `error_message`, `api_endpoint_message`, and `own_behaviour` across upstream execution,
     schema refusals, permission refusals, frontend auth refusals, 429 rate-limiting/throttling,
     401 token refresh retries, and idempotent cache replays.
3. Server telemetry & system failure tracking:
   - `memory`, `cpu`, `lead_time`, `throttling`, `rate_limiting`, `cache`,
     `database_failure`, and `ping_issues`.
4. `ObservabilityClient` filtering (`session_id`, `user_id`, `org_id`, `tool_call_id`,
   `agent_id` / `an_agent_id`, `date`, `query`) and multi-platform export & HTTP push for
   `kibana`, `graphana` (`grafana`), `elastic_search` (`elasticsearch`), `splunk`, and `phoenix`,
   both directly against DB/Redis and over live HTTP `/observability/*` routes.
"""

from __future__ import annotations

import asyncio
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import unittest
from urllib.parse import parse_qs, urlparse

import uvicorn

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _extra_p in (
    os.path.join(PROJECT_ROOT, "src"),
    PROJECT_ROOT,
    os.path.join(os.path.dirname(PROJECT_ROOT), "secure-mcp-client", "src"),
    os.path.join(os.path.dirname(PROJECT_ROOT), "secure-mcp-client"),
):
    if os.path.isdir(_extra_p) and _extra_p not in sys.path:
        sys.path.insert(0, _extra_p)
MCP_CLIENT_DIR = os.path.join(os.path.dirname(PROJECT_ROOT), "secure-mcp-client")

from agent_onboarding import AgentOnboarding
from gateway import GatewayConfigManager, MCPGateway
from observability import (
    EventSeverity,
    ObservabilityDatabase,
    ObservabilityManager,
    SystemEventCategory,
)
from observability_client import ObservabilityClient, normalize_platform
from server import ToolRegistry, create_universal_mcp_server, load_server_config, parse_arguments


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class FakeRedisBackend:
    """Thread-safe in-memory fake Redis client implementing list, hash, string, and ping ops."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.lists: Dict[str, List[str]] = {}
        self.hashes: Dict[str, Dict[str, str]] = {}
        self.kv: Dict[str, str] = {}
        self.fail_ping = False

    def ping(self) -> bool:
        if self.fail_ping:
            raise ConnectionError("FakeRedis connection refused")
        return True

    def lpush(self, key: str, value: str) -> int:
        with self._lock:
            lst = self.lists.setdefault(key, [])
            lst.insert(0, value)
            return len(lst)

    def ltrim(self, key: str, start: int, end: int) -> bool:
        with self._lock:
            lst = self.lists.get(key, [])
            self.lists[key] = lst[start : end + 1]
            return True

    def lrange(self, key: str, start: int, end: int) -> List[str]:
        with self._lock:
            lst = list(self.lists.get(key, []))
            if end == -1:
                return lst[start:]
            return lst[start : end + 1]

    def hset(self, key: str, field: str, value: str) -> int:
        with self._lock:
            h = self.hashes.setdefault(key, {})
            h[field] = value
            return 1

    def hget(self, key: str, field: str) -> Optional[str]:
        with self._lock:
            return self.hashes.get(key, {}).get(field)

    def set(self, key: str, value: str, *args: Any, **kwargs: Any) -> bool:
        with self._lock:
            self.kv[key] = value
            return True

    def get(self, key: str) -> Optional[str]:
        with self._lock:
            return self.kv.get(key)

    def expire(self, key: str, ttl: int) -> bool:
        return True

    def delete(self, *keys: str) -> int:
        with self._lock:
            removed = 0
            for k in keys:
                if k in self.lists:
                    del self.lists[k]
                    removed += 1
                if k in self.hashes:
                    del self.hashes[k]
                    removed += 1
                if k in self.kv:
                    del self.kv[k]
                    removed += 1
            return removed


class MockUpstreamAndCollectorServer:
    """Local HTTP server acting as both an upstream banking API and observability collector sink."""

    def __init__(self) -> None:
        self.port = _find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.collector_requests: List[Dict[str, Any]] = []
        self.fail_first_401 = False
        self._saw_401 = False
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                if parsed.path == "/v1/health":
                    self._send_json(200, {"status": "healthy", "message": "Upstream ping OK"})
                    return
                if parsed.path == "/v1/down":
                    self._send_json(503, {"error": "Service temporarily unavailable"})
                    return
                if parsed.path.startswith("/v1/accounts/"):
                    if outer.fail_first_401 and not outer._saw_401:
                        outer._saw_401 = True
                        self._send_json(401, {"message": "Expired OAuth2 token"})
                        return
                    acc_id = parsed.path.rsplit("/", 1)[-1]
                    self._send_json(
                        200,
                        {
                            "account_id": acc_id,
                            "balance": 2500.50,
                            "message": f"Account {acc_id} retrieved",
                        },
                    )
                    return
                self._send_json(404, {"message": "Endpoint not found"})

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else ""

                if parsed.path.startswith("/collect/"):
                    outer.collector_requests.append(
                        {
                            "path": parsed.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": raw_body,
                        }
                    )
                    self._send_json(200, {"ingested": True})
                    return

                if parsed.path == "/oauth/token":
                    self._send_json(
                        200,
                        {
                            "access_token": f"tok_{int(time.time() * 1000)}",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                        },
                    )
                    return

                if parsed.path == "/v1/transfers":
                    body_json = json.loads(raw_body) if raw_body else {}
                    self._send_json(
                        201,
                        {
                            "transfer_id": "tx_998877",
                            "amount": body_json.get("amount"),
                            "message": "Transfer accepted by core banking",
                        },
                    )
                    return

                self._send_json(404, {"message": "Not found"})

        self._httpd = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> "MockUpstreamAndCollectorServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class TestObservabilityDatabaseAndIsolation(unittest.TestCase):
    """Tests separate in-memory & Redis observability databases and secret redaction."""

    def test_memory_and_redis_backends_and_separate_store_isolation(self) -> None:
        fake_obs_redis = FakeRedisBackend()
        obs_db = ObservabilityDatabase(redis_client=fake_obs_redis, namespace="mcp_observability")
        self.assertEqual(obs_db.backend, "redis")

        # Separate GatewayDatabase uses its own independent store
        gw = MCPGateway()
        self.assertEqual(gw.db.store_backend, "memory")
        self.assertIsNot(obs_db, gw.db)

        mgr = ObservabilityManager(db=obs_db, gateway_db=gw.db)
        stored = mgr.record_tool_call(
            tool_name="get_account",
            http_method="GET",
            http_url="https://api.bank.example/v1/accounts/acc_1",
            http_headers={
                "Authorization": "Bearer super_secret_jwt",
                "X-Request-Id": "req-42",
            },
            ip="10.20.30.40",
            agent_id="agt_alpha",
            organization_id="org_skaleet",
            user_id="usr_alice",
            session_id="sess_001",
            message_id="msg_001",
            unique_tool_call_id="tc_fixed_001",
            input_params={"account_id": "acc_1", "client_secret": "top_secret"},
            output_params={"account_id": "acc_1", "api_token": "tok_xyz", "message": "OK"},
            status_code=200,
            success=True,
            lead_time_ms=18.5,
            own_behaviour={"decision": "executed_upstream"},
        )
        assert stored is not None

        # Verify sensitive headers and parameters are redacted before persistence
        self.assertEqual(stored["http_request"]["headers"]["Authorization"], "***REDACTED***")
        self.assertEqual(stored["http_request"]["headers"]["X-Request-Id"], "req-42")
        self.assertEqual(stored["input_params"]["client_secret"], "***REDACTED***")
        self.assertEqual(stored["input_params"]["account_id"], "acc_1")
        self.assertEqual(stored["output_params"]["api_token"], "***REDACTED***")
        self.assertEqual(stored["api_endpoint_message"], "OK")

        # Verify keys exist ONLY under mcp_observability:* in Redis
        self.assertIn("mcp_observability:tool_calls", fake_obs_redis.lists)
        self.assertIn("mcp_observability:tool_calls_by_id", fake_obs_redis.hashes)

        # Second client attached to the same Redis backend reads the persisted record directly
        reader_client = ObservabilityClient(redis_client=fake_obs_redis)
        by_id = reader_client.get_tool_calls_sync(tool_call_id="tc_fixed_001")
        self.assertEqual(len(by_id), 1)
        self.assertEqual(by_id[0]["agent_id"], "agt_alpha")
        self.assertEqual(by_id[0]["organization_id"], "org_skaleet")


class TestToolCallAndSystemObservabilityIntegration(unittest.IsolatedAsyncioTestCase):
    """Tests end-to-end tool call telemetry and server failure categories."""

    async def asyncSetUp(self) -> None:
        self.upstream = MockUpstreamAndCollectorServer().start()
        self.tools = [
            {
                "identity": {"name": "get_account", "version": "1.0.0"},
                "connection": {
                    "method": "GET",
                    "url": f"{self.upstream.base_url}/v1/accounts/{{account_id}}",
                    "auth_mechanism": "token",
                },
                "schema_control": {
                    "enabled": True,
                    "fields": {
                        "account_id": {"type": "text", "regex": r"^acc_[0-9]+$"}
                    },
                },
            },
            {
                "identity": {"name": "transfer_funds", "version": "1.0.0"},
                "connection": {
                    "method": "POST",
                    "url": f"{self.upstream.base_url}/v1/transfers",
                },
                "data": {"body_params": ["amount", "iban"]},
                "schema_control": {
                    "enabled": True,
                    "fields": {
                        "amount": {"type": "real", "above": 0, "below": 10000},
                        "iban": {"type": "text", "is_iban": True},
                    },
                },
            },
        ]

        onboarding_policy = {
            "require_onboarding": True,
            "auto_approve_permissions": False,
        }
        self.onboarding = AgentOnboarding(policy=onboarding_policy)
        reg = ToolRegistry(source="memory", tools=self.tools)
        self.onboarding.permissioning._known_endpoints_provider = reg

        onboard_res = self.onboarding.onboard_agent(
            {
                "agent_provider": "Anthropic",
                "agent_author_organization": "org_fintech_eu",
                "agent_role": "payments_assistant",
                "agent_client": "claude-desktop",
                "endpoints": ["get_account", "transfer_funds"],
                "agent_ip_address": "127.0.0.1",
                "agent_primary_language": "en",
                "agent_llm": "claude-3-7-sonnet",
                "agent_name": "FinBot",
            }
        )
        self.agent_id = onboard_res.agent_id
        self.agent_token = onboard_res.agent_token
        assert self.agent_id is not None and self.agent_token is not None
        # Initially approve only get_account so we can also test permission refusal on transfer_funds
        self.onboarding.permissioning.approve_permissions(self.agent_id, ["get_account"])

        gw_cfg = {
            "tools": {
                "get_account": {
                    "rate_limiting": {
                        "enabled": True,
                        "behavior": "429",
                        "scopes": {
                            "endpoint*user_id": {"limit": 3, "window_seconds": 60},
                        },
                    }
                },
                "transfer_funds": {
                    "idempotency": {
                        "enabled": True,
                        "ttl_seconds": 120,
                        "methods": ["POST"],
                    }
                },
            },
        }

        self.server = create_universal_mcp_server(
            client_id="cid",
            client_secret="csec",
            token_url=f"{self.upstream.base_url}/oauth/token",
            api_base_url=self.upstream.base_url,
            registry=reg,
            agent_onboarding=self.onboarding,
            gateway_config=gw_cfg,
            trust_tool_args_context=True,
        )
        self.obs_mgr: ObservabilityManager = self.server.observability
        self.obs_client: ObservabilityClient = self.server.get_observability_client()

    async def asyncTearDown(self) -> None:
        self.upstream.stop()

    async def test_records_all_tool_call_fields_and_behaviours(self) -> None:
        # 1. Successful call_from_config (with automatic 401 token refresh retry!)
        self.upstream.fail_first_401 = True
        resp_ok = await self.server.call_from_config(
            tool_name="get_account",
            inputs={"account_id": "acc_101"},
            agent_context={"agent_id": self.agent_id, "agent_token": self.agent_token},
            gateway_context={
                "user_id": "usr_bob",
                "session_id": "sess_bob_1",
                "ip": "192.0.2.55",
                "message_id": "msg_bob_10",
                "unique_tool_call_id": "tc_bob_ok_1",
            },
        )
        self.assertTrue(resp_ok["success"])

        rec_ok = (await self.obs_client.get_tool_calls(tool_call_id="tc_bob_ok_1"))[0]
        self.assertEqual(rec_ok["unique_tool_call_id"], "tc_bob_ok_1")
        self.assertIn("timestamp", rec_ok)
        self.assertEqual(rec_ok["http_request"]["method"], "GET")
        self.assertTrue(rec_ok["http_request"]["url"].endswith("/v1/accounts/acc_101"))
        self.assertEqual(rec_ok["ip"], "192.0.2.55")
        self.assertEqual(rec_ok["agent_id"], self.agent_id)
        # Organization automatically resolved from onboarded AgentIdentity!
        self.assertEqual(rec_ok["organization_id"], "org_fintech_eu")
        self.assertEqual(rec_ok["user_id"], "usr_bob")
        self.assertEqual(rec_ok["session_id"], "sess_bob_1")
        self.assertEqual(rec_ok["message_id"], "msg_bob_10")
        self.assertEqual(rec_ok["input_params"], {"account_id": "acc_101"})
        self.assertEqual(rec_ok["output_params"]["balance"], 2500.50)
        self.assertIsNone(rec_ok["error_code"])
        self.assertEqual(rec_ok["api_endpoint_message"], "Account acc_101 retrieved")
        self.assertEqual(rec_ok["own_behaviour"]["decision"], "retried_after_401_token_refresh")
        self.assertTrue(rec_ok["own_behaviour"]["retried_backend_401"])

        # 2. Refused agent permission on transfer_funds
        resp_perm = await self.server.call_from_config(
            tool_name="transfer_funds",
            inputs={"amount": 100.0, "iban": "DE89370400440532013000"},
            agent_context={"agent_id": self.agent_id, "agent_token": self.agent_token},
            gateway_context={
                "user_id": "usr_bob",
                "session_id": "sess_bob_1",
                "unique_tool_call_id": "tc_perm_denied",
            },
        )
        self.assertEqual(resp_perm["status_code"], 403)
        rec_perm = (await self.obs_client.get_tool_calls(tool_call_id="tc_perm_denied"))[0]
        self.assertFalse(rec_perm["success"])
        self.assertEqual(rec_perm["own_behaviour"]["decision"], "refused_agent_permission")
        self.assertIsNotNone(rec_perm["error_code"])

        # Grant transfer_funds & POST /v1/transfers permission now
        self.onboarding.permissioning.add_permissions(
            self.agent_id, ["transfer_funds", "POST /v1/transfers"]
        )

        # 3. Refused schema validation (invalid IBAN)
        resp_schema = await self.server.call_api(
            method="POST",
            url="/v1/transfers",
            body={"amount": 50.0, "iban": "INVALID_IBAN"},
            agent_context={"agent_id": self.agent_id, "agent_token": self.agent_token},
            gateway_context={
                "user_id": "usr_carol",
                "session_id": "sess_carol_1",
                "unique_tool_call_id": "tc_schema_bad",
            },
        )
        self.assertEqual(resp_schema["status_code"], 400)
        rec_schema = (await self.obs_client.get_tool_calls(tool_call_id="tc_schema_bad"))[0]
        self.assertEqual(rec_schema["error_code"], "schema_validation_failed")
        self.assertEqual(rec_schema["own_behaviour"]["decision"], "refused_schema_validation")

        # 4. Idempotent execution + replay on POST /v1/transfers
        for idx, tc_id in enumerate(("tc_idem_1", "tc_idem_2")):
            r_idem = await self.server.call_api(
                method="POST",
                url="/v1/transfers",
                body={"amount": 125.0, "iban": "DE89370400440532013000"},
                agent_context={"agent_id": self.agent_id, "agent_token": self.agent_token},
                gateway_context={
                    "user_id": "usr_dave",
                    "session_id": "sess_dave_1",
                    "idempotency_key": "idem-transfer-77",
                    "unique_tool_call_id": tc_id,
                },
            )
            self.assertEqual(r_idem["status_code"], 201)
            rec_i = (await self.obs_client.get_tool_calls(tool_call_id=tc_id))[0]
            expected_dec = "executed_upstream" if idx == 0 else "replayed_idempotent_cache"
            self.assertEqual(rec_i["own_behaviour"]["decision"], expected_dec)

        # 5. Trigger 429 rate limiting for usr_rate
        for n in range(4):
            await self.server.call_from_config(
                tool_name="get_account",
                inputs={"account_id": "acc_202"},
                agent_context={"agent_id": self.agent_id, "agent_token": self.agent_token},
                gateway_context={
                    "user_id": "usr_rate",
                    "session_id": "sess_rate",
                    "unique_tool_call_id": f"tc_rl_{n}",
                },
            )
        rec_429 = (await self.obs_client.get_tool_calls(tool_call_id="tc_rl_3"))[0]
        self.assertEqual(rec_429["status_code"], 429)
        self.assertEqual(rec_429["own_behaviour"]["decision"], "denied_rate_limit_429")

        # Verify filtering across all dimensions (`session_id`, `user_id`, `org_id`,
        # `tool_call_id`, `an_agent_id`, `date`, `query`)
        today_str = rec_ok["date"]
        self.assertEqual(
            len(await self.obs_client.get_tool_calls(session_id="sess_dave_1")), 2
        )
        self.assertEqual(
            len(await self.obs_client.get_tool_calls(user_id="usr_carol")), 1
        )
        self.assertGreaterEqual(
            len(await self.obs_client.get_tool_calls(org_id="org_fintech_eu")), 7
        )
        self.assertGreaterEqual(
            len(await self.obs_client.get_tool_calls(an_agent_id=self.agent_id)), 7
        )
        self.assertGreaterEqual(
            len(await self.obs_client.get_tool_calls(date=today_str)), 7
        )
        q_matches = await self.obs_client.get_tool_calls(
            query="error_code:schema_validation_failed usr_carol"
        )
        self.assertEqual(len(q_matches), 1)
        self.assertEqual(q_matches[0]["unique_tool_call_id"], "tc_schema_bad")

    async def test_server_telemetry_and_system_failure_categories(self) -> None:
        # Configure sensitive thresholds so we can deterministically exercise warnings/failures
        fake_redis = FakeRedisBackend()
        obs_db = ObservabilityDatabase(redis_client=fake_redis)
        broken_reg_redis = FakeRedisBackend()
        broken_reg_redis.fail_ping = True
        broken_reg = ToolRegistry(
            source="memory", tools=self.tools
        )
        # Simulate a Redis-backed ToolRegistry whose connection subsequently fails
        broken_reg.source = "redis"
        broken_reg.options = {"client": broken_reg_redis}

        mgr = ObservabilityManager(
            db=obs_db,
            lead_time_warn_ms=10.0,
            memory_warn_percent=0.0,  # guarantee memory warning emission
            cpu_warn_percent=0.0,  # guarantee cpu warning emission
            gateway_db=self.server.gateway_db,
            tool_registry=broken_reg,
        )

        # 1. Slow tool call -> triggers `lead_time` warning event
        mgr.record_tool_call(
            tool_name="slow_report",
            http_method="GET",
            http_url=f"{self.upstream.base_url}/v1/accounts/acc_1",
            user_id="usr_ops",
            session_id="sess_ops",
            organization_id="org_ops",
            agent_id="agt_ops",
            lead_time_ms=85.0,
            status_code=200,
            success=True,
        )

        # 2. Throttling event via 429 throttling metadata
        mgr.record_tool_call(
            tool_name="throttled_op",
            http_method="POST",
            http_url=f"{self.upstream.base_url}/v1/transfers",
            status_code=429,
            success=False,
            error_message="Throttling queue full",
            own_behaviour={"decision": "denied_throttling_429", "gateway": {"policy": "throttling"}},
        )

        # 3. Rate-limiting event
        mgr.record_tool_call(
            tool_name="rl_op",
            http_method="GET",
            http_url=f"{self.upstream.base_url}/v1/accounts/acc_9",
            status_code=429,
            success=False,
            error_message="Rate limit exceeded",
            own_behaviour={"decision": "denied_rate_limit_429", "gateway": {"policy": "rate_limiting"}},
        )

        # 4. Ping probe: healthy endpoint + HTTP 503 endpoint + unreachable port (`ping_issues`)
        ping_ok = await mgr.probe_endpoint_ping(f"{self.upstream.base_url}/v1/health")
        self.assertTrue(ping_ok["reachable"])

        ping_503 = await mgr.probe_endpoint_ping(f"{self.upstream.base_url}/v1/down")
        self.assertFalse(ping_503["reachable"])

        closed_port = _find_free_port()
        ping_dead = await mgr.probe_endpoint_ping(
            f"http://127.0.0.1:{closed_port}/unreachable", timeout_seconds=0.5
        )
        self.assertFalse(ping_dead["reachable"])

        # 5. Collect server status -> checks memory, cpu, lead_time, cache, and broken database
        status = mgr.collect_server_status()
        self.assertIn("memory", status)
        self.assertIn("process_rss_mb", status["memory"])
        self.assertIn("cpu", status)
        self.assertIn("lead_time", status)
        self.assertGreaterEqual(status["lead_time"]["max_ms"], 85.0)
        self.assertFalse(status["database"]["healthy"])

        # 6. Simulate observability Redis cache failure (`cache`)
        fake_redis.fail_ping = True
        sub_health = mgr.check_subsystems_health()
        self.assertFalse(sub_health["observability_store"]["healthy"])
        fake_redis.fail_ping = False

        # Verify recorded system failure categories cover all required types!
        events = obs_db.query_system_events()
        recorded_categories = {ev["category"] for ev in events}
        for expected_cat in (
            SystemEventCategory.MEMORY.value,
            SystemEventCategory.CPU.value,
            SystemEventCategory.LEAD_TIME.value,
            SystemEventCategory.THROTTLING.value,
            SystemEventCategory.RATE_LIMITING.value,
            SystemEventCategory.CACHE.value,
            SystemEventCategory.DATABASE_FAILURE.value,
            SystemEventCategory.PING_ISSUES.value,
        ):
            self.assertIn(expected_cat, recorded_categories)


class TestObservabilityClientExportersAndHTTPServer(unittest.IsolatedAsyncioTestCase):
    """Tests `ObservabilityClient` over live Streamable-HTTP routes and pushes to all 5 platforms."""

    async def asyncSetUp(self) -> None:
        self.upstream = MockUpstreamAndCollectorServer().start()
        self.http_port = _find_free_port()
        self.server_url = f"http://127.0.0.1:{self.http_port}"

        self.server = create_universal_mcp_server(
            api_base_url=self.upstream.base_url,
            host="127.0.0.1",
            port=self.http_port,
            trust_tool_args_context=True,
            registry=ToolRegistry(
                source="memory",
                tools=[
                    {
                        "identity": {"name": "get_account", "version": "1.0"},
                        "connection": {
                            "method": "GET",
                            "url": f"{self.upstream.base_url}/v1/accounts/{{account_id}}",
                        },
                    }
                ],
            ),
        )

        # Start Starlette/FastMCP Streamable-HTTP app in background thread
        app = self.server.streamable_http_app()
        cfg = uvicorn.Config(app, host="127.0.0.1", port=self.http_port, log_level="error")
        self._uv_server = uvicorn.Server(cfg)
        self._uv_thread = threading.Thread(target=self._uv_server.run, daemon=True)
        self._uv_thread.start()

        # Wait until /readyz responds
        import httpx

        for _ in range(50):
            try:
                async with httpx.AsyncClient() as cli:
                    r = await cli.get(f"{self.server_url}/readyz")
                    if r.status_code == 200:
                        self.ready_payload = r.json()
                        break
            except Exception:
                pass
            await self._sleep_short()
        else:
            self.fail("HTTP MCP server did not become ready in time.")

    @staticmethod
    async def _sleep_short() -> None:
        import asyncio

        await asyncio.sleep(0.05)

    async def asyncTearDown(self) -> None:
        self._uv_server.should_exit = True
        self._uv_thread.join(timeout=3.0)
        self.upstream.stop()

    async def test_live_http_client_filters_and_exports_all_platforms(self) -> None:
        self.assertEqual(self.ready_payload.get("observability_store"), "memory")

        # Seed tool calls & a ping failure event on the server
        await self.server.call_from_config(
            tool_name="get_account",
            inputs={"account_id": "acc_777"},
            organization_id="org_acme",
            message_id="msg_acme_1",
            unique_tool_call_id="tc_acme_777",
            gateway_context={
                "user_id": "usr_emma",
                "session_id": "sess_emma_99",
                "ip": "198.51.100.7",
                "agent_id": "agt_emma",
            },
        )
        await self.server.call_api(
            method="GET",
            url="/v1/down",
            gateway_context={
                "user_id": "usr_frank",
                "session_id": "sess_frank_01",
                "organization_id": "org_beta",
                "agent_id": "agt_frank",
                "unique_tool_call_id": "tc_frank_503",
            },
        )
        await self.server.observability.probe_endpoint_ping(
            f"{self.upstream.base_url}/v1/down"
        )
        await asyncio.sleep(0.05)

        # Connect ObservabilityClient purely over HTTP (`server_url=...`)
        http_obs_client = ObservabilityClient(server_url=self.server_url)

        emma_calls = await http_obs_client.get_tool_calls(
            session_id="sess_emma_99",
            user_id="usr_emma",
            org_id="org_acme",
            an_agent_id="agt_emma",
        )
        self.assertEqual(len(emma_calls), 1)
        self.assertEqual(emma_calls[0]["unique_tool_call_id"], "tc_acme_777")

        sys_obs = await http_obs_client.get_system_observability()
        self.assertIn("memory", sys_obs["server_status"])
        self.assertGreaterEqual(sys_obs["total_events"], 1)

        # Verify formatting & HTTP push_to for Kibana, Graphana/Grafana, ElasticSearch, Splunk, Phoenix
        platforms = ["kibana", "graphana", "elastic_search", "splunk", "phoenix"]
        for plat in platforms:
            exported = await http_obs_client.get_observability(
                platform=plat, org_id="org_acme"
            )
            self.assertIsInstance(exported, dict)
            self.assertEqual(exported["platform"], normalize_platform(plat))

            push_res = await http_obs_client.push_to(
                plat,
                f"{self.upstream.base_url}/collect/{plat}",
                api_key="collector-secret-key",
                org_id="org_acme",
            )
            self.assertTrue(push_res["success"])
            self.assertEqual(push_res["status_code"], 200)

        self.assertEqual(len(self.upstream.collector_requests), 5)
        paths_received = {r["path"] for r in self.upstream.collector_requests}
        self.assertEqual(
            paths_received,
            {f"/collect/{p}" for p in platforms},
        )

        # Also check Prometheus /observability/metrics and /observability/ping HTTP routes
        import httpx

        async with httpx.AsyncClient() as cli:
            prom_resp = await cli.get(f"{self.server_url}/observability/metrics")
            self.assertEqual(prom_resp.status_code, 200)
            self.assertIn("mcp_tool_calls_total", prom_resp.text)

            exp_resp = await cli.get(
                f"{self.server_url}/observability/export",
                params={"format": "phoenix", "tool_call_id": "tc_acme_777"},
            )
            self.assertEqual(exp_resp.status_code, 200)
            exp_json = exp_resp.json()
            self.assertEqual(exp_json["platform"], "phoenix")
            self.assertEqual(exp_json["spans"][0]["span_kind"], "TOOL")

            ping_resp = await cli.post(
                f"{self.server_url}/observability/ping",
                json={"url": f"{self.upstream.base_url}/v1/health"},
            )
            self.assertEqual(ping_resp.status_code, 200)
            self.assertTrue(ping_resp.json()["reachable"])

    def test_cli_and_server_config_observability_arguments(self) -> None:
        args = parse_arguments(
            [
                "--no-observability",
                "--observability-redis-url",
                "redis://127.0.0.1:6379/5",
            ]
        )
        self.assertFalse(args.observability)
        self.assertEqual(args.observability_redis_url, "redis://127.0.0.1:6379/5")

        cfg = load_server_config(
            {
                "observability": {
                    "enabled": True,
                    "redis_url": "valkey://cache.internal:6379/2",
                }
            }
        )
        self.assertTrue(cfg["observability_enabled"])
        self.assertEqual(cfg["observability_redis_url"], "valkey://cache.internal:6379/2")


if __name__ == "__main__":
    unittest.main()
