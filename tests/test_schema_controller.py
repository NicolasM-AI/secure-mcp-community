"""
Comprehensive unit and MCP server integration tests for `SchemaController`
(`schema_controller.py`) on `call_api` and `call_from_config` (`call_api_from_config`).
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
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

from schema_controller import (
    DateTimeFormat,
    FieldSchemaRule,
    SchemaControl,
    SchemaController,
    compute_text_distance,
    is_valid_datetime,
    is_valid_email,
    is_valid_iban,
    is_valid_phone_number,
)
from server import create_universal_mcp_server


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


class _MockUpstreamRecorder:
    """Records upstream requests so we can verify invalid calls never hit the backend."""

    def __init__(self) -> None:
        self.received_requests: list[Dict[str, Any]] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length).decode("utf-8") if length else ""
                parent.received_requests.append(
                    {"method": method, "path": self.path, "body": raw}
                )
                resp = json.dumps({"ok": True, "path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> "_MockUpstreamRecorder":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class TestSchemaControllerUnit(unittest.TestCase):
    """Unit tests covering every type, number, text, list, and object control."""

    def setUp(self) -> None:
        self.sc = SchemaController(enabled=True)

    def test_01_type_controls_text_list_object_int_and_real(self) -> None:
        self.assertIs(SchemaController, SchemaControl)

        # text
        r_text = FieldSchemaRule.from_raw("text")
        self.assertEqual(self.sc.validate_value("hello", r_text), [])
        self.assertEqual(len(self.sc.validate_value(123, r_text)), 1)

        # int (must strictly reject bool and float)
        r_int = FieldSchemaRule.from_raw("int")
        self.assertEqual(self.sc.validate_value(42, r_int), [])
        self.assertEqual(len(self.sc.validate_value(42.5, r_int)), 1)
        self.assertEqual(len(self.sc.validate_value(True, r_int)), 1)
        self.assertEqual(len(self.sc.validate_value(False, r_int)), 1)

        # real numbers (accepts finite int & float, rejects bool, NaN, Inf, str)
        r_real = FieldSchemaRule.from_raw("real numbers")
        self.assertEqual(self.sc.validate_value(3.14159, r_real), [])
        self.assertEqual(self.sc.validate_value(10, r_real), [])
        self.assertEqual(len(self.sc.validate_value(True, r_real)), 1)
        self.assertEqual(len(self.sc.validate_value(math.nan, r_real)), 1)
        self.assertEqual(len(self.sc.validate_value(math.inf, r_real)), 1)
        self.assertEqual(len(self.sc.validate_value("3.14", r_real)), 1)

        # list & object
        r_list = FieldSchemaRule.from_raw("list")
        self.assertEqual(self.sc.validate_value([1, 2], r_list), [])
        self.assertEqual(len(self.sc.validate_value({"a": 1}, r_list)), 1)

        r_obj = FieldSchemaRule.from_raw("object")
        self.assertEqual(self.sc.validate_value({"a": 1}, r_obj), [])
        self.assertEqual(len(self.sc.validate_value([1, 2], r_obj)), 1)

    def test_02_number_value_controls(self) -> None:
        rule_num = FieldSchemaRule.from_raw(
            {
                "type": "real",
                "in_range": [10.0, 500.0],
                "outside_range": [95.0, 105.0],
                "above": 10.0,
                "below": 500.0,
                "not_in_list": [13.0, 404.0],
            }
        )
        self.assertEqual(self.sc.validate_value(50.5, rule_num), [])
        # Fails `above: 10.0` (strictly above)
        self.assertTrue(any(v.rule == "above" for v in self.sc.validate_value(10.0, rule_num)))
        # Fails `below: 500.0` + `in_range`
        self.assertTrue(any(v.rule == "in_range" for v in self.sc.validate_value(600.0, rule_num)))
        # Fails `outside_range: [95, 105]`
        self.assertTrue(
            any(v.rule == "outside_range" for v in self.sc.validate_value(100.0, rule_num))
        )
        # Fails `not_in_list`
        self.assertTrue(
            any(v.rule == "not_in_list" for v in self.sc.validate_value(404.0, rule_num))
        )

        # Exact numeric `equal`
        rule_eq = FieldSchemaRule.from_raw({"type": "int", "equal": 7})
        self.assertEqual(self.sc.validate_value(7, rule_eq), [])
        self.assertEqual(len(self.sc.validate_value(8, rule_eq)), 1)

    def test_03_text_value_controls_distance_email_iban_phone(self) -> None:
        # 1. strictly_equal
        r_strict = FieldSchemaRule.from_raw({"type": "text", "strictly_equal": "SEPA_INSTANT"})
        self.assertEqual(self.sc.validate_value("SEPA_INSTANT", r_strict), [])
        self.assertEqual(len(self.sc.validate_value("sepa_instant", r_strict)), 1)

        # 2. length_min, length_max, regex, in_list, not_in_list
        r_ccy = FieldSchemaRule.from_raw(
            {
                "type": "text",
                "length_min": 3,
                "length_max": 3,
                "regex": "^[A-Z]{3}$",
                "in_list": ["EUR", "USD", "GBP", "CHF"],
                "not_in_list": ["CHF"],
            }
        )
        self.assertEqual(self.sc.validate_value("EUR", r_ccy), [])
        self.assertTrue(any(v.rule == "length_min" for v in self.sc.validate_value("EU", r_ccy)))
        self.assertTrue(any(v.rule == "regex" for v in self.sc.validate_value("eur", r_ccy)))
        self.assertTrue(any(v.rule == "in_list" for v in self.sc.validate_value("JPY", r_ccy)))
        self.assertTrue(any(v.rule == "not_in_list" for v in self.sc.validate_value("CHF", r_ccy)))

        # 3. text_distance (testing both conventions of `distance` & `distance_value`)
        self.assertEqual(compute_text_distance("transfer", "trasfer", "damerau_levenshtein"), 1.0)
        r_dist_a = FieldSchemaRule.from_raw(
            {
                "type": "text",
                "text_distance": {
                    "distance": "levenshtein",
                    "distance_value": 2,
                    "target": "transfer",
                },
            }
        )
        self.assertEqual(self.sc.validate_value("tranfer", r_dist_a), [])  # dist=1 <= 2
        self.assertEqual(len(self.sc.validate_value("completely_different", r_dist_a)), 1)

        r_dist_b = FieldSchemaRule.from_raw(
            {
                "type": "text",
                "text_distance": {
                    "distance": 1,
                    "distance_value": "SEPA",
                },
            }
        )
        self.assertEqual(self.sc.validate_value("SEPB", r_dist_b), [])  # dist=1 <= 1
        self.assertEqual(len(self.sc.validate_value("SWIFT", r_dist_b)), 1)

        # 4. is_email, is_iban (ISO 13616 MOD-97), is_phone_number
        self.assertTrue(is_valid_email("treasury@company.com"))
        self.assertFalse(is_valid_email("bad..email@company"))
        self.assertTrue(is_valid_iban("FR76 3000 6000 0112 3456 7890 189"))
        self.assertTrue(is_valid_iban("DE89370400440532013000"))
        self.assertFalse(is_valid_iban("DE00370400440532013000"))  # invalid MOD-97 checksum
        self.assertFalse(is_valid_iban("FR7612345"))  # invalid French IBAN length
        self.assertTrue(is_valid_phone_number("+33 6 12 34 56 78"))
        self.assertFalse(is_valid_phone_number("123"))

        r_iban = FieldSchemaRule.from_raw({"type": "text", "is_iban": True})
        self.assertEqual(self.sc.validate_value("DE89370400440532013000", r_iban), [])
        self.assertEqual(len(self.sc.validate_value("DE00370400440532013000", r_iban)), 1)

        # 5. datetime controls (`"Y-m-d"` and `"Y-m-d\TH:i:sP"`)
        self.assertTrue(is_valid_datetime("2026-11-30", ["Y-m-d"]))
        self.assertTrue(is_valid_datetime("2024-02-29", ["Y-m-d"]))  # leap year
        self.assertFalse(is_valid_datetime("2026-02-29", ["Y-m-d"]))  # non-leap year
        self.assertFalse(is_valid_datetime("2026-11-30T16:59:47+01:00", ["Y-m-d"]))

        self.assertTrue(is_valid_datetime("2026-11-30T16:59:47+01:00", [r"Y-m-d\TH:i:sP"]))
        self.assertTrue(is_valid_datetime("2026-11-30T00:00:00-05:00", [r"Y-m-d\TH:i:sP"]))
        self.assertFalse(is_valid_datetime("2026-11-30", [r"Y-m-d\TH:i:sP"]))
        self.assertFalse(is_valid_datetime("2026-11-30T16:59:47Z", [r"Y-m-d\TH:i:sP"]))  # P requires +HH:MM / -HH:MM
        self.assertFalse(is_valid_datetime("2026-11-30T25:00:00+01:00", [r"Y-m-d\TH:i:sP"]))
        self.assertFalse(is_valid_datetime("2026-04-31T12:00:00+00:00", [r"Y-m-d\TH:i:sP"]))

        # `type: "datetime"` without explicit format accepts EITHER "Y-m-d" OR "Y-m-d\TH:i:sP"
        r_dt_either = FieldSchemaRule.from_raw("datetime")
        self.assertEqual(self.sc.validate_value("2026-11-30", r_dt_either), [])
        self.assertEqual(self.sc.validate_value("2026-11-30T16:59:47+00:00", r_dt_either), [])
        self.assertTrue(any(v.rule == "datetime" for v in self.sc.validate_value("not-a-date", r_dt_either)))
        self.assertTrue(any(v.rule == "type" for v in self.sc.validate_value(12345, r_dt_either)))

        # Requesting specifically "Y-m-d" (via dict or shorthand)
        r_dt_ymd = FieldSchemaRule.from_raw({"type": "datetime", "format": "Y-m-d"})
        self.assertEqual(self.sc.validate_value("2026-11-30", r_dt_ymd), [])
        self.assertTrue(
            any(v.rule == "datetime" for v in self.sc.validate_value("2026-11-30T16:59:47+01:00", r_dt_ymd))
        )
        self.assertEqual(self.sc.validate_value("2026-11-30", FieldSchemaRule.from_raw("Y-m-d")), [])

        # Requesting specifically "Y-m-d\TH:i:sP" (via dict or shorthand)
        r_dt_atom = FieldSchemaRule.from_raw({"type": "text", "datetime": r"Y-m-d\TH:i:sP"})
        self.assertEqual(self.sc.validate_value("2026-11-30T16:59:47+02:00", r_dt_atom), [])
        self.assertTrue(
            any(v.rule == "datetime" for v in self.sc.validate_value("2026-11-30", r_dt_atom))
        )
        self.assertEqual(
            self.sc.validate_value("2026-11-30T16:59:47+02:00", FieldSchemaRule.from_raw(r"Y-m-d\TH:i:sP")),
            [],
        )
        self.assertEqual(r_dt_atom.to_dict()["datetime"], DateTimeFormat.DATETIME_ATOM.value)

    def test_04_list_and_object_controls(self) -> None:
        # List length + element type / nested rules
        r_list = FieldSchemaRule.from_raw(
            {
                "type": "list",
                "list_length": [2, 4],
                "list_element_types": {"type": "int", "above": 0},
            }
        )
        self.assertEqual(self.sc.validate_value([10, 20, 30], r_list), [])
        self.assertTrue(any(v.rule == "list_length" for v in self.sc.validate_value([10], r_list)))
        self.assertTrue(
            any(v.rule == "above" for v in self.sc.validate_value([10, -5], r_list))
        )
        self.assertTrue(
            any(v.rule == "type" for v in self.sc.validate_value([10, "twenty"], r_list))
        )

        # Object with expected_keys, elem_type, and `strict` vs `allow_extra` vs `subset` behaviour
        r_obj_strict = FieldSchemaRule.from_raw(
            {
                "type": "object",
                "behaviour": "strict",
                "expected_keys": {
                    "email": {"type": "text", "is_email": True},
                    "phone": {"type": "text", "is_phone_number": True},
                },
            }
        )
        self.assertEqual(
            self.sc.validate_value(
                {"email": "user@acme.io", "phone": "+14155552671"},
                r_obj_strict,
            ),
            [],
        )
        # Missing expected key
        self.assertTrue(
            any(
                v.rule == "expected_keys"
                for v in self.sc.validate_value({"email": "user@acme.io"}, r_obj_strict)
            )
        )
        # Unexpected extra key rejected under `strict`
        self.assertTrue(
            any(
                v.rule == "behaviour"
                for v in self.sc.validate_value(
                    {"email": "user@acme.io", "phone": "+14155552671", "extra": 1},
                    r_obj_strict,
                )
            )
        )

        # Object map with `elem_type` + `allow_extra` behaviour
        r_obj_map = FieldSchemaRule.from_raw(
            {
                "type": "object",
                "behaviour": "allow_extra",
                "expected_keys": ["EUR"],
                "elem_type": {"type": "real", "above": 0.0},
            }
        )
        self.assertEqual(self.sc.validate_value({"EUR": 1.0, "USD": 1.08}, r_obj_map), [])
        self.assertEqual(len(self.sc.validate_value({"EUR": 1.0, "USD": -0.5}, r_obj_map)), 1)


class TestSchemaControllerMCPServerIntegration(unittest.IsolatedAsyncioTestCase):
    """End-to-end verification of `SchemaController` in `server.py` on `call_api` and `call_from_config`."""

    upstream: _MockUpstreamRecorder

    @classmethod
    def setUpClass(cls) -> None:
        cls.upstream = _MockUpstreamRecorder().start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.upstream.stop()

    async def test_json_tool_definition_schema_enforcement_and_optional_bypass(self) -> None:
        tools_json = {
            "tools": [
                {
                    "identity": {
                        "name": "execute_sepa_wire",
                        "description": "Execute validated SEPA wire transfer",
                        "version": "1.0.0",
                    },
                    "connection": {
                        "method": "POST",
                        "url": f"{self.upstream.base_url}/v1/wires/{{wire_type}}",
                    },
                    "data": {
                        "input": {
                            "wire_type": {
                                "type": "text",
                                "text_distance": {
                                    "distance": "levenshtein",
                                    "distance_value": 1,
                                    "target": "SEPA",
                                },
                            },
                            "beneficiary_iban": {
                                "type": "text",
                                "required": True,
                                "is_iban": True,
                            },
                            "amount": {
                                "type": "real",
                                "required": True,
                                "in_range": [1.0, 10000.0],
                                "outside_range": [999.0, 1001.0],
                            },
                            "tags": {
                                "type": "list",
                                "required": True,
                                "list_length": [1, 3],
                                "list_element_types": "text",
                            },
                            "contact": {
                                "type": "object",
                                "required": True,
                                "behaviour": "strict",
                                "expected_keys": {
                                    "email": {"type": "text", "is_email": True},
                                },
                            },
                        },
                        "output": {"ok": "boolean"},
                    },
                    "schema_control": {
                        "enabled": True,
                        "allow_unknown_fields": False,
                    },
                },
                {
                    "identity": {
                        "name": "uncontrolled_webhook",
                        "description": "Tool with schema_control explicitly disabled in JSON",
                        "version": "1.0.0",
                    },
                    "connection": {
                        "method": "POST",
                        "url": f"{self.upstream.base_url}/v1/uncontrolled",
                    },
                    "data": {
                        "input": {"count": "int"},
                        "output": {"ok": "boolean"},
                    },
                    "schema_control": {"enabled": False},
                },
            ]
        }

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False
        ) as tmp_f:
            json.dump(tools_json, tmp_f)
            tools_path = tmp_f.name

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
                "--api-base-url",
                self.upstream.base_url,
                "--mock-mode",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        try:
            _wait_for_port("127.0.0.1", port, proc=proc)

            # Verify programmatic `call_api_from_config` alias on `create_universal_mcp_server`
            local_srv = create_universal_mcp_server(tools_path=tools_path, mock_mode=True)
            self.assertTrue(callable(local_srv.call_api_from_config))
            self.assertIsNotNone(local_srv.schema_controller)

            async with Client(StreamableHttpTransport(url=mcp_url)) as cli:
                before_count = len(self.upstream.received_requests)

                # 1. Invalid `call_from_config` (bad IBAN + forbidden outside_range amount + extra key)
                bad_cfg_res = _unwrap_mcp(
                    await cli.call_tool(
                        "call_from_config",
                        {
                            "tool_name": "execute_sepa_wire",
                            "inputs": {
                                "wire_type": "SEPA",
                                "beneficiary_iban": "INVALID_IBAN_123",
                                "amount": 1000.0,
                                "tags": ["urgent"],
                                "contact": {"email": "ops@acme.com", "extra": "nope"},
                            },
                        },
                    )
                )
                self.assertEqual(bad_cfg_res["status_code"], 400)
                self.assertFalse(bad_cfg_res["success"])
                self.assertEqual(bad_cfg_res["error_code"], "schema_validation_failed")
                violated_rules = {v["rule"] for v in bad_cfg_res["violations"]}
                self.assertIn("is_iban", violated_rules)
                self.assertIn("outside_range", violated_rules)
                self.assertIn("behaviour", violated_rules)
                # Confirm upstream API was NEVER called!
                self.assertEqual(len(self.upstream.received_requests), before_count)

                # 2. Invalid `call_api` matching the registered tool URL `/v1/wires/{wire_type}`
                bad_api_res = _unwrap_mcp(
                    await cli.call_tool(
                        "call_api",
                        {
                            "method": "POST",
                            "url": "/v1/wires/SWIFT_WIRE",  # fails text_distance <= 1 from "SEPA"
                            "body": {
                                "beneficiary_iban": "DE89370400440532013000",
                                "amount": 250.0,
                                "tags": ["fx"],
                                "contact": {"email": "ops@acme.com"},
                            },
                        },
                    )
                )
                self.assertEqual(bad_api_res["status_code"], 400)
                self.assertEqual(bad_api_res["error_code"], "schema_validation_failed")
                self.assertEqual(len(self.upstream.received_requests), before_count)

                # 3. Valid `call_from_config` passes all controls and reaches upstream!
                valid_inputs = {
                    "wire_type": "SEPA",
                    "beneficiary_iban": "DE89370400440532013000",
                    "amount": 500.75,
                    "tags": ["invoice", "q4"],
                    "contact": {"email": "ops@acme.com"},
                }
                good_res = _unwrap_mcp(
                    await cli.call_tool(
                        "call_from_config",
                        {
                            "tool_name": "execute_sepa_wire",
                            "inputs": valid_inputs,
                        },
                    )
                )
                self.assertEqual(good_res["status_code"], 200)
                self.assertTrue(good_res["success"])
                self.assertEqual(len(self.upstream.received_requests), before_count + 1)

                # 4. Valid `call_api` also passes and reaches upstream!
                good_api = _unwrap_mcp(
                    await cli.call_tool(
                        "call_api",
                        {
                            "method": "POST",
                            "url": "/v1/wires/SEPA",
                            "body": {
                                "beneficiary_iban": "FR7630006000011234567890189",
                                "amount": 125.0,
                                "tags": ["payroll"],
                                "contact": {"email": "hr@acme.com"},
                            },
                        },
                    )
                )
                self.assertEqual(good_api["status_code"], 200)
                self.assertEqual(len(self.upstream.received_requests), before_count + 2)

                # 5. Optionality: tool with `"schema_control": {"enabled": false}` in JSON
                #    bypasses validation cleanly
                uncontrolled = _unwrap_mcp(
                    await cli.call_tool(
                        "call_from_config",
                        {
                            "tool_name": "uncontrolled_webhook",
                            "inputs": {"count": "not_an_int_but_disabled_in_json"},
                        },
                    )
                )
                self.assertEqual(uncontrolled["status_code"], 200)

                # 6. Security invariant: by default, per-call `schema_control=False` CANNOT
                #    disable validation configured on the tool/server (fails closed with 400)
                attempted_bypass = _unwrap_mcp(
                    await cli.call_tool(
                        "call_api",
                        {
                            "method": "POST",
                            "url": "/v1/wires/CUSTOM_BYPASS",
                            "body": {"anything": True},
                            "schema_control": False,
                        },
                    )
                )
                self.assertEqual(attempted_bypass["status_code"], 400)
                self.assertEqual(attempted_bypass["error_code"], "schema_validation_failed")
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
            if os.path.exists(tools_path):
                os.unlink(tools_path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
