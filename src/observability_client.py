"""
Observability Client & Multi-Platform Exporters (`observability_client.py`).

Retrieves, filters, formats, and exports MCP tool-call records and server system
telemetry from:
- An `ObservabilityDatabase` / `ObservabilityManager` (in-memory or Redis/Valkey),
- A direct Redis/Valkey observability URL, or
- A running MCP server's HTTP `/observability/*` endpoints.

Supports filtering by:
- `session_id`
- `user_id`
- `org_id` (`organization_id`)
- `tool_call_id` (`unique_tool_call_id`)
- `agent_id` (`an_agent_id`)
- `date` (`YYYY-MM-DD` or ISO timestamp, plus `start_date` / `end_date`)
- `query` (free-text search and `field:value` expressions)

Supports native formatting and HTTP ingestion push for:
- `kibana` (Elastic Common Schema / Kibana Data View + NDJSON)
- `grafana` / `graphana` (Grafana Loki log streams + Prometheus OpenMetrics)
- `elastic_search` / `elasticsearch` (Elasticsearch `_bulk` NDJSON + index documents)
- `splunk` (Splunk HTTP Event Collector / HEC events)
- `phoenix` (Arize Phoenix / OpenInference OpenTelemetry `TOOL` spans)
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import hashlib
import json
import os
import sys
from typing import Any, Dict, List, Optional, Union

import httpx

try:
    from observability import (
        ObservabilityDatabase,
        ObservabilityManager,
        filter_telemetry_dicts,
    )
except ImportError:
    from .observability import (
        ObservabilityDatabase,
        ObservabilityManager,
        filter_telemetry_dicts,
    )


PLATFORM_ALIASES: Dict[str, str] = {
    "json": "json",
    "raw": "json",
    "kibana": "kibana",
    "ecs": "kibana",
    "elastic_search": "elastic_search",
    "elasticsearch": "elastic_search",
    "elastic": "elastic_search",
    "es": "elastic_search",
    "grafana": "grafana",
    "graphana": "grafana",
    "loki": "grafana",
    "prometheus": "prometheus",
    "splunk": "splunk",
    "splunk_hec": "splunk",
    "hec": "splunk",
    "phoenix": "phoenix",
    "arize": "phoenix",
    "arize_phoenix": "phoenix",
    "openinference": "phoenix",
}


def normalize_platform(platform: str) -> str:
    """Normalizes an observability target platform name (supporting `graphana`, `elastic_search`, etc.)."""
    key = str(platform or "json").strip().lower().replace("-", "_")
    if key not in PLATFORM_ALIASES:
        raise ValueError(
            f"Unsupported observability platform '{platform}'. "
            f"Supported platforms: {sorted(set(PLATFORM_ALIASES.values()))}."
        )
    return PLATFORM_ALIASES[key]


# ---------------------------------------------------------------------------
# Platform Formatters (Kibana, Elasticsearch, Grafana/Loki+Prometheus, Splunk, Phoenix)
# ---------------------------------------------------------------------------


def _to_ecs_document(item: Dict[str, Any], *, record_kind: str) -> Dict[str, Any]:
    """Converts a tool call or system event into an Elastic Common Schema (ECS) document."""
    if record_kind == "tool_call":
        http_req = item.get("http_request") or {}
        doc: Dict[str, Any] = {
            "@timestamp": item.get("timestamp_iso"),
            "event": {
                "kind": "event",
                "category": ["network", "web"],
                "dataset": "secure_mcp.tool_call",
                "id": item.get("unique_tool_call_id"),
                "outcome": "success" if item.get("success") else "failure",
                "duration": int(round(float(item.get("lead_time_ms") or 0.0) * 1_000_000)),
            },
            "http": {
                "request": {"method": http_req.get("method", "MCP")},
                "response": {"status_code": item.get("status_code", 200)},
            },
            "url": {
                "full": http_req.get("url", ""),
                "path": http_req.get("path", ""),
            },
            "client": {"ip": item.get("ip")},
            "user": {"id": item.get("user_id")},
            "organization": {"id": item.get("organization_id")},
            "agent": {"id": item.get("agent_id")},
            "trace": {"id": item.get("unique_tool_call_id")},
            "mcp": {
                "tool_name": item.get("tool_name"),
                "unique_tool_call_id": item.get("unique_tool_call_id"),
                "session_id": item.get("session_id"),
                "message_id": item.get("message_id"),
                "lead_time_ms": item.get("lead_time_ms"),
                "input_params": item.get("input_params"),
                "output_params": item.get("output_params"),
                "api_endpoint_message": item.get("api_endpoint_message"),
                "own_behaviour": item.get("own_behaviour"),
            },
        }
        if item.get("error_code") or item.get("error_message"):
            doc["error"] = {
                "code": item.get("error_code"),
                "message": item.get("error_message"),
            }
        return doc

    return {
        "@timestamp": item.get("timestamp_iso"),
        "event": {
            "kind": "alert" if item.get("severity") in ("error", "critical") else "event",
            "category": ["host", "process"],
            "dataset": f"secure_mcp.system.{item.get('category', 'system')}",
            "id": item.get("event_id"),
            "severity": item.get("severity"),
        },
        "message": item.get("message"),
        "service": {"name": "secure-mcp", "node": {"name": item.get("component", "mcp_server")}},
        "user": {"id": item.get("user_id")},
        "organization": {"id": item.get("organization_id")},
        "agent": {"id": item.get("agent_id")},
        "mcp": {
            "category": item.get("category"),
            "session_id": item.get("session_id"),
            "tool_call_id": item.get("tool_call_id"),
            "metrics": item.get("metrics"),
        },
    }


def format_for_elasticsearch(
    tool_calls: List[Dict[str, Any]],
    system_events: List[Dict[str, Any]],
    *,
    index_prefix: str = "secure-mcp",
) -> Dict[str, Any]:
    """Formats records as ECS documents + Elasticsearch `_bulk` NDJSON payload."""
    docs: List[Dict[str, Any]] = []
    ndjson_lines: List[str] = []

    for tc in tool_calls:
        ecs = _to_ecs_document(tc, record_kind="tool_call")
        docs.append(ecs)
        day = str(tc.get("date") or "unknown").replace("-", ".")
        idx_name = f"{index_prefix}-tool-calls-{day}"
        action = {"index": {"_index": idx_name, "_id": tc.get("unique_tool_call_id")}}
        ndjson_lines.append(json.dumps(action))
        ndjson_lines.append(json.dumps(ecs, default=str))

    for ev in system_events:
        ecs = _to_ecs_document(ev, record_kind="system_event")
        docs.append(ecs)
        day = str(ev.get("date") or "unknown").replace("-", ".")
        idx_name = f"{index_prefix}-system-{day}"
        action = {"index": {"_index": idx_name, "_id": ev.get("event_id")}}
        ndjson_lines.append(json.dumps(action))
        ndjson_lines.append(json.dumps(ecs, default=str))

    bulk_body = ("\n".join(ndjson_lines) + "\n") if ndjson_lines else ""
    return {
        "platform": "elastic_search",
        "total_documents": len(docs),
        "documents": docs,
        "bulk_ndjson": bulk_body,
    }


def format_for_kibana(
    tool_calls: List[Dict[str, Any]],
    system_events: List[Dict[str, Any]],
    server_status: Optional[Dict[str, Any]] = None,
    *,
    data_view: str = "secure-mcp-*",
) -> Dict[str, Any]:
    """Formats records as Kibana ECS events & NDJSON Data View payload."""
    events = [
        _to_ecs_document(tc, record_kind="tool_call") for tc in tool_calls
    ] + [
        _to_ecs_document(ev, record_kind="system_event") for ev in system_events
    ]
    ndjson = ("\n".join(json.dumps(e, default=str) for e in events) + "\n") if events else ""
    return {
        "platform": "kibana",
        "data_view": data_view,
        "total_events": len(events),
        "events": events,
        "server_status": server_status or {},
        "ndjson": ndjson,
    }


def format_prometheus_metrics(
    tool_calls: List[Dict[str, Any]],
    system_events: List[Dict[str, Any]],
    server_status: Optional[Dict[str, Any]] = None,
) -> str:
    """Renders Prometheus / Grafana OpenMetrics exposition text."""
    st = server_status or {}
    mem = st.get("memory") or {}
    cpu = st.get("cpu") or {}
    lt = st.get("lead_time") or {}
    throt = st.get("throttling") or {}
    rl = st.get("rate_limiting") or {}
    fail_counts = st.get("failure_counts_by_category") or {}

    ok_calls = sum(1 for c in tool_calls if c.get("success"))
    err_calls = len(tool_calls) - ok_calls

    lines = [
        "# HELP mcp_tool_calls_total Total recorded MCP tool calls matching filter.",
        "# TYPE mcp_tool_calls_total gauge",
        f'mcp_tool_calls_total{{outcome="success"}} {ok_calls}',
        f'mcp_tool_calls_total{{outcome="error"}} {err_calls}',
        "# HELP mcp_tool_call_lead_time_ms Tool call latency percentiles in milliseconds.",
        "# TYPE mcp_tool_call_lead_time_ms gauge",
        f'mcp_tool_call_lead_time_ms{{quantile="0.5"}} {lt.get("p50_ms", 0.0)}',
        f'mcp_tool_call_lead_time_ms{{quantile="0.95"}} {lt.get("p95_ms", 0.0)}',
        f'mcp_tool_call_lead_time_ms{{quantile="0.99"}} {lt.get("p99_ms", 0.0)}',
        f'mcp_tool_call_lead_time_avg_ms {lt.get("avg_ms", 0.0)}',
        "# HELP mcp_process_memory_rss_mb Process resident set size in MiB.",
        "# TYPE mcp_process_memory_rss_mb gauge",
        f'mcp_process_memory_rss_mb {mem.get("process_rss_mb", 0.0)}',
        "# HELP mcp_system_memory_used_percent Host memory utilization percentage.",
        "# TYPE mcp_system_memory_used_percent gauge",
        f'mcp_system_memory_used_percent {mem.get("system_used_percent", 0.0)}',
        "# HELP mcp_process_cpu_percent Process CPU utilization percentage.",
        "# TYPE mcp_process_cpu_percent gauge",
        f'mcp_process_cpu_percent {cpu.get("process_cpu_percent", 0.0)}',
        "# HELP mcp_gateway_throttled_queued_total Requests queued due to throttling.",
        "# TYPE mcp_gateway_throttled_queued_total counter",
        f'mcp_gateway_throttled_queued_total {throt.get("queued_requests", 0)}',
        "# HELP mcp_gateway_rate_limited_429_total Requests denied with HTTP 429.",
        "# TYPE mcp_gateway_rate_limited_429_total counter",
        f'mcp_gateway_rate_limited_429_total {rl.get("denied_429", 0)}',
        "# HELP mcp_system_events_total Recorded server failure/health events by category.",
        "# TYPE mcp_system_events_total counter",
    ]
    for cat_name, count_val in sorted(fail_counts.items()):
        lines.append(f'mcp_system_events_total{{category="{cat_name}"}} {count_val}')
    lines.append(f"mcp_filtered_system_events_count {len(system_events)}")
    return "\n".join(lines) + "\n"


def format_for_grafana(
    tool_calls: List[Dict[str, Any]],
    system_events: List[Dict[str, Any]],
    server_status: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Formats logs as Grafana Loki streams and metrics as Prometheus OpenMetrics."""
    tc_values = [
        [
            str(int(float(tc.get("timestamp") or 0.0) * 1_000_000_000)),
            json.dumps(tc, default=str),
        ]
        for tc in sorted(tool_calls, key=lambda r: float(r.get("timestamp") or 0.0))
    ]
    ev_values = [
        [
            str(int(float(ev.get("timestamp") or 0.0) * 1_000_000_000)),
            json.dumps(ev, default=str),
        ]
        for ev in sorted(system_events, key=lambda r: float(r.get("timestamp") or 0.0))
    ]

    streams: List[Dict[str, Any]] = []
    if tc_values:
        streams.append(
            {
                "stream": {"app": "secure-mcp", "stream_type": "tool_call"},
                "values": tc_values,
            }
        )
    if ev_values:
        streams.append(
            {
                "stream": {"app": "secure-mcp", "stream_type": "system_event"},
                "values": ev_values,
            }
        )

    return {
        "platform": "grafana",
        "loki_payload": {"streams": streams},
        "prometheus_metrics": format_prometheus_metrics(
            tool_calls, system_events, server_status
        ),
        "server_status": server_status or {},
    }


def format_for_splunk(
    tool_calls: List[Dict[str, Any]],
    system_events: List[Dict[str, Any]],
    server_status: Optional[Dict[str, Any]] = None,
    *,
    index: str = "main",
    source: str = "secure-mcp",
) -> Dict[str, Any]:
    """Formats records as Splunk HTTP Event Collector (HEC) JSON envelopes."""
    host = (server_status or {}).get("hostname") or "secure-mcp-host"
    hec_events: List[Dict[str, Any]] = []

    for tc in tool_calls:
        hec_events.append(
            {
                "time": round(float(tc.get("timestamp") or 0.0), 6),
                "host": host,
                "source": source,
                "sourcetype": "mcp:tool_call",
                "index": index,
                "event": tc,
            }
        )
    for ev in system_events:
        hec_events.append(
            {
                "time": round(float(ev.get("timestamp") or 0.0), 6),
                "host": host,
                "source": source,
                "sourcetype": "mcp:system_event",
                "index": index,
                "event": ev,
            }
        )

    hec_body = "".join(json.dumps(item, default=str) + "\n" for item in hec_events)
    return {
        "platform": "splunk",
        "total_events": len(hec_events),
        "events": hec_events,
        "hec_body": hec_body,
    }


def _hex_id(seed: str, length: int) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:length]


def format_for_phoenix(
    tool_calls: List[Dict[str, Any]],
    system_events: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Formats records as Arize Phoenix / OpenInference OpenTelemetry trace spans."""
    spans: List[Dict[str, Any]] = []

    for tc in tool_calls:
        tc_id = str(tc.get("unique_tool_call_id") or "")
        end_ts = float(tc.get("timestamp") or 0.0)
        lead_sec = float(tc.get("lead_time_ms") or 0.0) / 1000.0
        start_ts = max(0.0, end_ts - lead_sec)

        trace_seed = f"{tc.get('session_id') or tc_id}:{tc.get('message_id') or tc_id}"
        span_doc: Dict[str, Any] = {
            "name": f"mcp.tool.{tc.get('tool_name', 'unknown')}",
            "context": {
                "trace_id": _hex_id(trace_seed, 32),
                "span_id": _hex_id(tc_id, 16),
            },
            "span_kind": "TOOL",
            "parent_id": None,
            "start_time": datetime.fromtimestamp(start_ts, tz=timezone.utc)
            .isoformat()
            .replace("+00:00", "Z"),
            "end_time": tc.get("timestamp_iso"),
            "status_code": "OK" if tc.get("success") else "ERROR",
            "status_message": tc.get("error_message") or tc.get("api_endpoint_message") or "",
            "attributes": {
                "openinference.span.kind": "TOOL",
                "tool.name": tc.get("tool_name"),
                "tool.parameters": json.dumps(tc.get("input_params") or {}, default=str),
                "input.value": json.dumps(tc.get("input_params") or {}, default=str),
                "output.value": json.dumps(tc.get("output_params"), default=str),
                "session.id": tc.get("session_id"),
                "user.id": tc.get("user_id"),
                "metadata": {
                    "unique_tool_call_id": tc_id,
                    "message_id": tc.get("message_id"),
                    "agent_id": tc.get("agent_id"),
                    "organization_id": tc.get("organization_id"),
                    "ip": tc.get("ip"),
                    "http_request": tc.get("http_request"),
                    "status_code": tc.get("status_code"),
                    "lead_time_ms": tc.get("lead_time_ms"),
                    "error_code": tc.get("error_code"),
                    "api_endpoint_message": tc.get("api_endpoint_message"),
                    "own_behaviour": tc.get("own_behaviour"),
                },
            },
        }
        spans.append(span_doc)

    for ev in system_events:
        ev_id = str(ev.get("event_id") or "")
        spans.append(
            {
                "name": f"mcp.system.{ev.get('category', 'event')}",
                "context": {
                    "trace_id": _hex_id(ev.get("tool_call_id") or ev_id, 32),
                    "span_id": _hex_id(ev_id, 16),
                },
                "span_kind": "CHAIN",
                "parent_id": None,
                "start_time": ev.get("timestamp_iso"),
                "end_time": ev.get("timestamp_iso"),
                "status_code": (
                    "ERROR" if ev.get("severity") in ("error", "critical") else "OK"
                ),
                "status_message": ev.get("message", ""),
                "attributes": {
                    "openinference.span.kind": "CHAIN",
                    "session.id": ev.get("session_id"),
                    "user.id": ev.get("user_id"),
                    "metadata": ev,
                },
            }
        )

    return {
        "platform": "phoenix",
        "total_spans": len(spans),
        "spans": spans,
    }


def format_observability_payload(
    platform: str,
    *,
    tool_calls: List[Dict[str, Any]],
    system_events: List[Dict[str, Any]],
    server_status: Optional[Dict[str, Any]] = None,
) -> Union[Dict[str, Any], str]:
    """Formats filtered observability data for the target `platform`."""
    canon = normalize_platform(platform)
    if canon == "json":
        return {
            "platform": "json",
            "total_tool_calls": len(tool_calls),
            "total_system_events": len(system_events),
            "tool_calls": tool_calls,
            "system_events": system_events,
            "server_status": server_status or {},
        }
    if canon == "elastic_search":
        return format_for_elasticsearch(tool_calls, system_events)
    if canon == "kibana":
        return format_for_kibana(tool_calls, system_events, server_status)
    if canon == "grafana":
        return format_for_grafana(tool_calls, system_events, server_status)
    if canon == "prometheus":
        return format_prometheus_metrics(tool_calls, system_events, server_status)
    if canon == "splunk":
        return format_for_splunk(tool_calls, system_events, server_status)
    if canon == "phoenix":
        return format_for_phoenix(tool_calls, system_events)
    raise ValueError(f"Unsupported platform: {platform}")


# ---------------------------------------------------------------------------
# ObservabilityClient
# ---------------------------------------------------------------------------


class ObservabilityClient:
    """
    Client for querying, filtering, formatting, and pushing Secure MCP observability
    telemetry (`kibana`, `graphana` / `grafana`, `elastic_search`, `splunk`, `phoenix`).

    Can connect to:
    1. A live `ObservabilityManager` or `ObservabilityDatabase` (`manager=...` / `db=...`),
    2. A dedicated Redis/Valkey observability URL (`redis_url=...`), or
    3. A running Secure MCP HTTP server (`server_url="http://127.0.0.1:8000"`).
    """

    def __init__(
        self,
        *,
        server_url: Optional[str] = None,
        db: Optional[ObservabilityDatabase] = None,
        manager: Optional[ObservabilityManager] = None,
        redis_url: Optional[str] = None,
        redis_client: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout_seconds: float = 15.0,
        ca_cert: Optional[str] = None,
        client_cert: Optional[str] = None,
        client_key: Optional[str] = None,
        verify: Optional[Any] = None,
    ) -> None:
        self.manager = manager
        self.ca_cert = ca_cert
        self.client_cert = client_cert
        self.client_key = client_key
        self.verify = verify
        self.db = (
            db
            or (manager.db if manager is not None else None)
            or (
                ObservabilityDatabase(
                    redis_url=redis_url,
                    redis_client=redis_client,
                    ssl_ca_certs=ca_cert,
                    ssl_certfile=client_cert,
                    ssl_keyfile=client_key,
                )
                if (redis_url or redis_client is not None)
                else None
            )
        )
        self.server_url = (server_url or os.getenv("MCP_OBSERVABILITY_URL") or "").rstrip("/")
        self.headers = dict(headers or {})
        self.timeout_seconds = timeout_seconds

        if self.db is None and not self.server_url:
            default_scheme = "https" if (ca_cert or os.getenv("TLS_CA_CERTS")) else "http"
            self.server_url = f"{default_scheme}://127.0.0.1:8000"

    def _httpx_verify(self) -> Any:
        try:
            from tls_utils import resolve_httpx_verify
        except ImportError:
            from .tls_utils import resolve_httpx_verify

        return resolve_httpx_verify(
            self.verify,
            ca_certs=self.ca_cert,
            client_cert=self.client_cert,
            client_key=self.client_key,
        )

    @staticmethod
    def _build_filter_kwargs(
        *,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        org_id: Optional[str] = None,
        organization_id: Optional[str] = None,
        tool_call_id: Optional[str] = None,
        unique_tool_call_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        an_agent_id: Optional[str] = None,
        date: Optional[str] = None,
        start_date: Optional[Union[str, float]] = None,
        end_date: Optional[Union[str, float]] = None,
        query: Optional[str] = None,
        category: Optional[str] = None,
        severity: Optional[str] = None,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> Dict[str, Any]:
        return {
            "session_id": session_id,
            "user_id": user_id,
            "org_id": org_id or organization_id,
            "tool_call_id": tool_call_id or unique_tool_call_id,
            "agent_id": agent_id or an_agent_id,
            "date": date,
            "start_date": start_date,
            "end_date": end_date,
            "query": query,
            "category": category,
            "severity": severity,
            "limit": limit,
            "offset": offset,
        }

    async def get_tool_calls(
        self,
        *,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        org_id: Optional[str] = None,
        organization_id: Optional[str] = None,
        tool_call_id: Optional[str] = None,
        unique_tool_call_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        an_agent_id: Optional[str] = None,
        date: Optional[str] = None,
        start_date: Optional[Union[str, float]] = None,
        end_date: Optional[Union[str, float]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """Fetches and filters tool-call records."""
        fk = self._build_filter_kwargs(
            session_id=session_id,
            user_id=user_id,
            org_id=org_id,
            organization_id=organization_id,
            tool_call_id=tool_call_id,
            unique_tool_call_id=unique_tool_call_id,
            agent_id=agent_id,
            an_agent_id=an_agent_id,
            date=date,
            start_date=start_date,
            end_date=end_date,
            query=query,
            limit=limit,
            offset=offset,
        )
        if self.db is not None:
            fk.pop("category", None)
            fk.pop("severity", None)
            return self.db.query_tool_calls(**fk)

        qp = {k: str(v) for k, v in fk.items() if v is not None and v != 0 or k == "offset" and v > 0}
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            verify=self._httpx_verify(),
        ) as cli:
            resp = await cli.get(
                f"{self.server_url}/observability/tool-calls",
                params=qp,
                headers=self.headers,
            )
            resp.raise_for_status()
            data = resp.json()
            return data.get("tool_calls", [])

    async def get_system_observability(
        self,
        *,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        org_id: Optional[str] = None,
        organization_id: Optional[str] = None,
        tool_call_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        an_agent_id: Optional[str] = None,
        date: Optional[str] = None,
        start_date: Optional[Union[str, float]] = None,
        end_date: Optional[Union[str, float]] = None,
        query: Optional[str] = None,
        category: Optional[str] = None,
        severity: Optional[str] = None,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """Fetches server resource/health status and filtered system failure events."""
        fk = self._build_filter_kwargs(
            session_id=session_id,
            user_id=user_id,
            org_id=org_id,
            organization_id=organization_id,
            tool_call_id=tool_call_id,
            agent_id=agent_id,
            an_agent_id=an_agent_id,
            date=date,
            start_date=start_date,
            end_date=end_date,
            query=query,
            category=category,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        if self.db is not None:
            status = (
                self.manager.collect_server_status()
                if self.manager is not None
                else self.db.get_latest_server_snapshot()
            )
            events = self.db.query_system_events(**fk)
            return {
                "server_status": status,
                "system_events": events,
                "total_events": len(events),
            }

        qp = {k: str(v) for k, v in fk.items() if v is not None and v != 0 or k == "offset" and v > 0}
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            verify=self._httpx_verify(),
        ) as cli:
            resp = await cli.get(
                f"{self.server_url}/observability/system",
                params=qp,
                headers=self.headers,
            )
            resp.raise_for_status()
            return resp.json()

    async def get_observability(
        self,
        *,
        platform: str = "json",
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        org_id: Optional[str] = None,
        organization_id: Optional[str] = None,
        tool_call_id: Optional[str] = None,
        unique_tool_call_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        an_agent_id: Optional[str] = None,
        date: Optional[str] = None,
        start_date: Optional[Union[str, float]] = None,
        end_date: Optional[Union[str, float]] = None,
        query: Optional[str] = None,
        category: Optional[str] = None,
        severity: Optional[str] = None,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> Union[Dict[str, Any], str]:
        """
        Queries and filters both tool calls and server system telemetry, returning
        output formatted for `platform` (`json`, `kibana`, `graphana`/`grafana`,
        `elastic_search`/`elasticsearch`, `splunk`, `phoenix`, or `prometheus`).
        """
        tool_calls = await self.get_tool_calls(
            session_id=session_id,
            user_id=user_id,
            org_id=org_id,
            organization_id=organization_id,
            tool_call_id=tool_call_id,
            unique_tool_call_id=unique_tool_call_id,
            agent_id=agent_id,
            an_agent_id=an_agent_id,
            date=date,
            start_date=start_date,
            end_date=end_date,
            query=query,
            limit=limit,
            offset=offset,
        )
        sys_obs = await self.get_system_observability(
            session_id=session_id,
            user_id=user_id,
            org_id=org_id,
            organization_id=organization_id,
            tool_call_id=tool_call_id,
            agent_id=agent_id,
            an_agent_id=an_agent_id,
            date=date,
            start_date=start_date,
            end_date=end_date,
            query=query,
            category=category,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        return format_observability_payload(
            platform,
            tool_calls=tool_calls,
            system_events=sys_obs.get("system_events", []),
            server_status=sys_obs.get("server_status"),
        )

    query = get_observability
    export = get_observability

    async def push_to(
        self,
        platform: str,
        endpoint_url: str,
        *,
        api_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        **filter_kwargs: Any,
    ) -> Dict[str, Any]:
        """
        Formats filtered observability records for `platform` (`elastic_search`,
        `kibana`, `graphana`/`grafana`, `splunk`, `phoenix`) and pushes them over HTTP
        to the destination observability collector (`endpoint_url`).
        """
        canon = normalize_platform(platform)
        formatted = await self.get_observability(platform=canon, **filter_kwargs)
        req_headers: Dict[str, str] = dict(extra_headers or {})

        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            verify=self._httpx_verify(),
        ) as cli:
            if canon == "elastic_search":
                assert isinstance(formatted, dict)
                req_headers.setdefault("Content-Type", "application/x-ndjson")
                if api_key:
                    req_headers.setdefault("Authorization", f"ApiKey {api_key}")
                resp = await cli.post(
                    endpoint_url,
                    content=formatted["bulk_ndjson"].encode("utf-8"),
                    headers=req_headers,
                )
            elif canon == "kibana":
                assert isinstance(formatted, dict)
                req_headers.setdefault("Content-Type", "application/x-ndjson")
                req_headers.setdefault("kbn-xsrf", "true")
                if api_key:
                    req_headers.setdefault("Authorization", f"ApiKey {api_key}")
                resp = await cli.post(
                    endpoint_url,
                    content=formatted["ndjson"].encode("utf-8"),
                    headers=req_headers,
                )
            elif canon == "grafana":
                assert isinstance(formatted, dict)
                req_headers.setdefault("Content-Type", "application/json")
                if api_key:
                    req_headers.setdefault("Authorization", f"Bearer {api_key}")
                resp = await cli.post(
                    endpoint_url,
                    json=formatted["loki_payload"],
                    headers=req_headers,
                )
            elif canon == "splunk":
                assert isinstance(formatted, dict)
                req_headers.setdefault("Content-Type", "application/json")
                if api_key:
                    req_headers.setdefault("Authorization", f"Splunk {api_key}")
                resp = await cli.post(
                    endpoint_url,
                    content=formatted["hec_body"].encode("utf-8"),
                    headers=req_headers,
                )
            elif canon == "phoenix":
                assert isinstance(formatted, dict)
                req_headers.setdefault("Content-Type", "application/json")
                if api_key:
                    req_headers.setdefault("Authorization", f"Bearer {api_key}")
                resp = await cli.post(
                    endpoint_url,
                    json={"data": formatted["spans"]},
                    headers=req_headers,
                )
            else:
                req_headers.setdefault("Content-Type", "application/json")
                resp = await cli.post(
                    endpoint_url,
                    json=formatted if isinstance(formatted, dict) else {"metrics": formatted},
                    headers=req_headers,
                )

        return {
            "platform": canon,
            "endpoint_url": endpoint_url,
            "status_code": resp.status_code,
            "success": resp.is_success,
        }

    # Synchronous convenience wrappers
    def get_tool_calls_sync(self, **kwargs: Any) -> List[Dict[str, Any]]:
        return asyncio.run(self.get_tool_calls(**kwargs))

    def get_system_observability_sync(self, **kwargs: Any) -> Dict[str, Any]:
        return asyncio.run(self.get_system_observability(**kwargs))

    def get_observability_sync(self, **kwargs: Any) -> Union[Dict[str, Any], str]:
        return asyncio.run(self.get_observability(**kwargs))

    def push_to_sync(
        self,
        platform: str,
        endpoint_url: str,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        return asyncio.run(self.push_to(platform, endpoint_url, **kwargs))


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        description="Query, filter, and export Secure MCP observability telemetry."
    )
    parser.add_argument("--url", default=None, help="MCP server base HTTP URL (default: http://127.0.0.1:8000).")
    parser.add_argument("--redis-url", default=None, help="Direct Redis/Valkey URL for observability DB.")
    parser.add_argument(
        "--format",
        "-f",
        default="json",
        help="Target format: json, kibana, graphana/grafana, elastic_search, splunk, phoenix, prometheus.",
    )
    parser.add_argument("--session-id", default=None)
    parser.add_argument("--user-id", default=None)
    parser.add_argument("--org-id", default=None)
    parser.add_argument("--tool-call-id", default=None)
    parser.add_argument("--agent-id", default=None)
    parser.add_argument("--date", default=None, help="Date filter (YYYY-MM-DD or ISO timestamp).")
    parser.add_argument("--query", "-q", default=None, help="Free-text or field:value search query.")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--push-url", default=None, help="Optional collector endpoint URL to push formatted telemetry.")
    parser.add_argument("--api-key", default=None, help="Optional API key/HEC token when pushing.")
    parser.add_argument("--ca-cert", default=None, help="Path to TLS CA certificate bundle for HTTPS / rediss:// connections.")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification (development only).")

    args = parser.parse_args(argv)
    client = ObservabilityClient(
        server_url=args.url,
        redis_url=args.redis_url,
        ca_cert=args.ca_cert,
        verify=False if args.insecure else None,
    )
    filters = {
        "session_id": args.session_id,
        "user_id": args.user_id,
        "org_id": args.org_id,
        "tool_call_id": args.tool_call_id,
        "agent_id": args.agent_id,
        "date": args.date,
        "query": args.query,
        "limit": args.limit,
    }
    if args.push_url:
        res = client.push_to_sync(
            args.format, args.push_url, api_key=args.api_key, **filters
        )
        print(json.dumps(res, indent=2))
    else:
        out = client.get_observability_sync(platform=args.format, **filters)
        if isinstance(out, str):
            sys.stdout.write(out)
        else:
            print(json.dumps(out, indent=2, default=str))


if __name__ == "__main__":
    main()
