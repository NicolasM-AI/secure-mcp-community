"""
MCP Server & Tool-Call Observability Module (`observability.py`).

Provides two complementary telemetry streams stored in a dedicated, separate
in-memory or Redis/Valkey database (`ObservabilityDatabase`):

1. **Tool-Call Execution Telemetry (`ToolCallRecord`)**:
   Records every MCP tool call with:
   - `timestamp` & `timestamp_iso`
   - `http_request` (method, url, path, secret-redacted headers)
   - `ip`
   - `agent_id`
   - `organization_id` (`org_id`)
   - `user_id`
   - `session_id`
   - `message_id`
   - `unique_tool_call_id` (`tool_call_id`)
   - `input_params` (secret-redacted)
   - `output_params`
   - `error_code` & `error_message`
   - `api_endpoint_message`
   - `own_behaviour` (structured server decision & internal behavior)
   - `lead_time_ms`

2. **Server Health & System Failures Telemetry (`SystemFailureEvent` & live metrics)**:
   Tracks server resource metrics and operational failures across:
   - `memory` (process RSS/VMS & host memory usage %)
   - `cpu` (process CPU time, utilization %, load averages)
   - `lead_time` (p50, p95, p99, avg, max tool-call latency & slow-call alerts)
   - `throttling` (queued calls, throttle rejections, active queue depth)
   - `rate_limiting` (429 rejections and scope breakdown)
   - `cache` (rate-limit & observability cache connectivity and failures)
   - `database_failure` (ToolRegistry / database read or connection failures)
   - `ping_issues` (health probe, upstream, cache, or DB ping timeouts/failures)
"""

from __future__ import annotations

from collections import deque
import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
import logging
import math
import os
import resource
import socket
import threading
import time
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple, Union
from urllib.parse import urlparse
import uuid

import httpx

logger = logging.getLogger("secure-mcp.observability")

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "client_secret",
        "api_key",
        "api_secret",
        "access_token",
        "refresh_token",
        "token",
        "auth_token",
        "bearer_token",
        "agent_token",
        "authorization",
        "x-api-key",
        "x-api-secret",
        "x-agent-token",
        "x-auth-password",
        "x-frontend-auth-token",
    }
)


class SystemEventCategory(str, Enum):
    """Categories of server operational events and system failures."""

    MEMORY = "memory"
    CPU = "cpu"
    LEAD_TIME = "lead_time"
    THROTTLING = "throttling"
    RATE_LIMITING = "rate_limiting"
    CACHE = "cache"
    DATABASE_FAILURE = "database_failure"
    PING_ISSUES = "ping_issues"
    UPSTREAM_FAILURE = "upstream_failure"
    AUTH_FAILURE = "auth_failure"
    SYSTEM = "system"


class EventSeverity(str, Enum):
    """Severity levels for server telemetry events."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Redaction, Formatting & Time Helpers
# ---------------------------------------------------------------------------


def _utc_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _utc_date_str(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def redact_sensitive_data(value: Any, *, max_depth: int = 6) -> Any:
    """Recursively redacts sensitive tokens, secrets, and passwords before storage."""
    if max_depth <= 0:
        return value
    if isinstance(value, dict):
        redacted: Dict[str, Any] = {}
        for k, v in value.items():
            k_str = str(k)
            k_low = k_str.lower()
            k_norm = k_low.replace("-", "_")
            if k_low in SENSITIVE_KEYS or k_norm.endswith(
                ("_token", "_secret", "_password", "_api_key", "_apikey")
            ):
                redacted[k_str] = "***REDACTED***" if v else v
            else:
                redacted[k_str] = redact_sensitive_data(v, max_depth=max_depth - 1)
        return redacted
    if isinstance(value, list):
        return [redact_sensitive_data(item, max_depth=max_depth - 1) for item in value]
    return value


def extract_mcp_message_context() -> Dict[str, Optional[str]]:
    """Extracts `message_id`, `session_id`, and HTTP headers from live MCP `request_ctx`."""
    ctx_info: Dict[str, Optional[str]] = {
        "message_id": None,
        "session_id": None,
        "ip": None,
        "organization_id": None,
    }
    ctx: Any = None
    try:
        from mcp.server.lowlevel.server import request_ctx

        ctx = request_ctx.get()
    except Exception:
        ctx = None

    if ctx is not None:
        req_id = getattr(ctx, "request_id", None)
        if req_id is not None:
            ctx_info["message_id"] = str(req_id)

        http_req = getattr(ctx, "request", None)
        if http_req is not None:
            hdrs = {
                str(k).lower(): str(v)
                for k, v in (getattr(http_req, "headers", None) or {}).items()
            }
            ctx_info["message_id"] = (
                ctx_info["message_id"]
                or hdrs.get("x-message-id")
                or hdrs.get("x-request-id")
            )
            ctx_info["session_id"] = (
                hdrs.get("mcp-session-id")
                or hdrs.get("x-session-id")
            )
            ctx_info["organization_id"] = (
                hdrs.get("x-organization-id")
                or hdrs.get("x-org-id")
            )
            xff = hdrs.get("x-forwarded-for")
            if xff:
                ctx_info["ip"] = xff.split(",")[0].strip()
            elif hdrs.get("x-real-ip"):
                ctx_info["ip"] = hdrs["x-real-ip"].strip()
            else:
                client_obj = getattr(http_req, "client", None)
                host_val = getattr(client_obj, "host", None)
                if host_val:
                    ctx_info["ip"] = str(host_val)

    return ctx_info


def collect_host_and_process_resources(
    prev_cpu_sample: Optional[Tuple[float, float]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any], Tuple[float, float]]:
    """
    Collects process & system `memory` and `cpu` metrics using Linux `/proc`, `os`,
    and `resource` (zero external dependencies).
    Returns `(memory_info, cpu_info, new_cpu_sample)`.
    """
    # 1. Memory metrics
    rss_kb = 0
    vms_kb = 0
    mem_total_kb = 0
    mem_avail_kb = 0

    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss_kb = int(line.split()[1])
                elif line.startswith("VmSize:"):
                    vms_kb = int(line.split()[1])
    except OSError:
        ru = resource.getrusage(resource.RUSAGE_SELF)
        rss_kb = int(ru.ru_maxrss)

    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    mem_total_kb = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    mem_avail_kb = int(line.split()[1])
    except OSError:
        pass

    sys_used_pct = (
        round(((mem_total_kb - mem_avail_kb) / mem_total_kb) * 100.0, 2)
        if mem_total_kb > 0
        else 0.0
    )
    proc_pct = (
        round((rss_kb / mem_total_kb) * 100.0, 2)
        if mem_total_kb > 0
        else 0.0
    )
    memory_info: Dict[str, Any] = {
        "process_rss_mb": round(rss_kb / 1024.0, 2),
        "process_vms_mb": round(vms_kb / 1024.0, 2),
        "process_memory_percent": proc_pct,
        "system_total_mb": round(mem_total_kb / 1024.0, 2) if mem_total_kb else None,
        "system_available_mb": round(mem_avail_kb / 1024.0, 2) if mem_avail_kb else None,
        "system_used_percent": sys_used_pct,
    }

    # 2. CPU metrics
    now_wall = time.monotonic()
    proc_cpu_sec = time.process_time()
    cores = os.cpu_count() or 1
    cpu_pct = 0.0
    if prev_cpu_sample is not None:
        dt_wall = now_wall - prev_cpu_sample[0]
        dt_cpu = proc_cpu_sec - prev_cpu_sample[1]
        if dt_wall > 0.001:
            cpu_pct = round(min(100.0 * cores, max(0.0, (dt_cpu / dt_wall) * 100.0)), 2)

    try:
        load_1, load_5, load_15 = os.getloadavg()
        load_avg: Optional[List[float]] = [round(load_1, 2), round(load_5, 2), round(load_15, 2)]
    except (AttributeError, OSError):
        load_avg = None

    cpu_info: Dict[str, Any] = {
        "process_cpu_seconds": round(proc_cpu_sec, 4),
        "process_cpu_percent": cpu_pct,
        "cpu_count": cores,
        "load_average": load_avg,
    }
    return memory_info, cpu_info, (now_wall, proc_cpu_sec)


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return round(sorted_vals[lo], 3)
    frac = idx - lo
    return round(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac, 3)


# ---------------------------------------------------------------------------
# Telemetry Record Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class ToolCallRecord:
    """Complete record of a single MCP tool execution."""

    unique_tool_call_id: str
    timestamp: float
    timestamp_iso: str
    date: str
    tool_name: str
    http_request: Dict[str, Any]
    ip: str
    agent_id: Optional[str]
    organization_id: Optional[str]
    user_id: Optional[str]
    session_id: Optional[str]
    message_id: str
    input_params: Dict[str, Any]
    output_params: Any
    status_code: int
    success: bool
    lead_time_ms: float
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    api_endpoint_message: Optional[str] = None
    own_behaviour: Dict[str, Any] = field(default_factory=dict)

    @property
    def tool_call_id(self) -> str:
        return self.unique_tool_call_id

    @property
    def org_id(self) -> Optional[str]:
        return self.organization_id

    def to_dict(self) -> Dict[str, Any]:
        return {
            "unique_tool_call_id": self.unique_tool_call_id,
            "tool_call_id": self.unique_tool_call_id,
            "timestamp": self.timestamp,
            "timestamp_iso": self.timestamp_iso,
            "date": self.date,
            "tool_name": self.tool_name,
            "http_request": copy.deepcopy(self.http_request),
            "ip": self.ip,
            "agent_id": self.agent_id,
            "organization_id": self.organization_id,
            "org_id": self.organization_id,
            "user_id": self.user_id,
            "session_id": self.session_id,
            "message_id": self.message_id,
            "input_params": copy.deepcopy(self.input_params),
            "output_params": copy.deepcopy(self.output_params),
            "status_code": self.status_code,
            "success": self.success,
            "lead_time_ms": round(self.lead_time_ms, 3),
            "error_code": self.error_code,
            "error_message": self.error_message,
            "api_endpoint_message": self.api_endpoint_message,
            "own_behaviour": copy.deepcopy(self.own_behaviour),
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ToolCallRecord":
        ts = float(raw.get("timestamp") or time.time())
        tc_id = str(raw.get("unique_tool_call_id") or raw.get("tool_call_id") or "")
        org = raw.get("organization_id") or raw.get("org_id")
        return cls(
            unique_tool_call_id=tc_id,
            timestamp=ts,
            timestamp_iso=str(raw.get("timestamp_iso") or _utc_iso(ts)),
            date=str(raw.get("date") or _utc_date_str(ts)),
            tool_name=str(raw.get("tool_name") or ""),
            http_request=dict(raw.get("http_request") or {}),
            ip=str(raw.get("ip") or "127.0.0.1"),
            agent_id=raw.get("agent_id"),
            organization_id=org,
            user_id=raw.get("user_id"),
            session_id=raw.get("session_id"),
            message_id=str(raw.get("message_id") or ""),
            input_params=dict(raw.get("input_params") or {}),
            output_params=raw.get("output_params"),
            status_code=int(raw.get("status_code", 200)),
            success=bool(raw.get("success", True)),
            lead_time_ms=float(raw.get("lead_time_ms", 0.0)),
            error_code=raw.get("error_code"),
            error_message=raw.get("error_message"),
            api_endpoint_message=raw.get("api_endpoint_message"),
            own_behaviour=dict(raw.get("own_behaviour") or {}),
        )


@dataclass
class SystemFailureEvent:
    """Server operational alert / system failure event."""

    event_id: str
    timestamp: float
    timestamp_iso: str
    date: str
    category: str
    severity: str
    message: str
    component: str = "mcp_server"
    tool_call_id: Optional[str] = None
    session_id: Optional[str] = None
    user_id: Optional[str] = None
    organization_id: Optional[str] = None
    agent_id: Optional[str] = None
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "timestamp_iso": self.timestamp_iso,
            "date": self.date,
            "category": self.category,
            "severity": self.severity,
            "message": self.message,
            "component": self.component,
            "tool_call_id": self.tool_call_id,
            "session_id": self.session_id,
            "user_id": self.user_id,
            "organization_id": self.organization_id,
            "org_id": self.organization_id,
            "agent_id": self.agent_id,
            "metrics": copy.deepcopy(self.metrics),
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "SystemFailureEvent":
        ts = float(raw.get("timestamp") or time.time())
        return cls(
            event_id=str(raw.get("event_id") or f"evt_{uuid.uuid4().hex[:12]}"),
            timestamp=ts,
            timestamp_iso=str(raw.get("timestamp_iso") or _utc_iso(ts)),
            date=str(raw.get("date") or _utc_date_str(ts)),
            category=str(raw.get("category") or SystemEventCategory.SYSTEM.value),
            severity=str(raw.get("severity") or EventSeverity.ERROR.value),
            message=str(raw.get("message") or ""),
            component=str(raw.get("component") or "mcp_server"),
            tool_call_id=raw.get("tool_call_id"),
            session_id=raw.get("session_id"),
            user_id=raw.get("user_id"),
            organization_id=raw.get("organization_id") or raw.get("org_id"),
            agent_id=raw.get("agent_id"),
            metrics=dict(raw.get("metrics") or {}),
        )


# ---------------------------------------------------------------------------
# Filtering Engine (Shared by In-Memory & Redis Backends and ObservabilityClient)
# ---------------------------------------------------------------------------


def _parse_date_bounds(
    date: Optional[str] = None,
    start_date: Optional[Union[str, float]] = None,
    end_date: Optional[Union[str, float]] = None,
) -> Tuple[Optional[str], Optional[float], Optional[float]]:
    """
    Normalizes `date` (`YYYY-MM-DD` or ISO timestamp) and optional `start_date`/`end_date`
    into `(exact_date_prefix, min_ts, max_ts)`.
    """
    exact_day: Optional[str] = None
    min_ts: Optional[float] = None
    max_ts: Optional[float] = None

    if date:
        d_clean = str(date).strip()
        if len(d_clean) == 10 and d_clean[4] == "-" and d_clean[7] == "-":
            exact_day = d_clean
        else:
            try:
                parsed_dt = datetime.fromisoformat(d_clean.replace("Z", "+00:00"))
                exact_day = parsed_dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
            except ValueError:
                exact_day = d_clean

    def _to_epoch(val: Optional[Union[str, float]], end_of_day: bool = False) -> Optional[float]:
        if val is None:
            return None
        if isinstance(val, (int, float)):
            return float(val)
        s = str(val).strip()
        if not s:
            return None
        if len(s) == 10 and s[4] == "-" and s[7] == "-":
            suffix = "T23:59:59.999999+00:00" if end_of_day else "T00:00:00+00:00"
            return datetime.fromisoformat(s + suffix).timestamp()
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()

    min_ts = _to_epoch(start_date, end_of_day=False)
    max_ts = _to_epoch(end_date, end_of_day=True)
    return exact_day, min_ts, max_ts


def _matches_free_text_query(record_dict: Dict[str, Any], query: str) -> bool:
    """
    Matches `query` against a telemetry record dictionary.
    Supports both free-text case-insensitive tokens and `field:value` expressions
    (e.g. `"status_code:429"`, `"decision:refused_schema_validation"`, `"currency"`).
    """
    q = query.strip()
    if not q:
        return True

    serialized_lc = json.dumps(record_dict, default=str).lower()
    tokens = q.split()
    for tok in tokens:
        if ":" in tok and not tok.startswith(("http:", "https:")):
            k_part, v_part = tok.split(":", 1)
            k_lc = k_part.strip().lower()
            v_lc = v_part.strip().lower()
            if k_lc in record_dict and str(record_dict[k_lc]).lower() == v_lc:
                continue
            own_b = record_dict.get("own_behaviour")
            if isinstance(own_b, dict) and k_lc in own_b and str(own_b[k_lc]).lower() == v_lc:
                continue
            if f'"{k_lc}": "{v_lc}"' in serialized_lc or f'"{k_lc}": {v_lc}' in serialized_lc:
                continue
            return False
        else:
            if tok.lower() not in serialized_lc:
                return False
    return True


def filter_telemetry_dicts(
    items: Iterable[Dict[str, Any]],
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
) -> List[Dict[str, Any]]:
    """Filters tool-call or system-event dicts across all supported dimensions."""
    eff_org = org_id or organization_id
    eff_tc_id = tool_call_id or unique_tool_call_id
    eff_agent = agent_id or an_agent_id
    exact_day, min_ts, max_ts = _parse_date_bounds(date, start_date, end_date)

    matched: List[Dict[str, Any]] = []
    for rec in items:
        if session_id and rec.get("session_id") != session_id:
            continue
        if user_id and rec.get("user_id") != user_id:
            continue
        if eff_org and (rec.get("organization_id") or rec.get("org_id")) != eff_org:
            continue
        if eff_tc_id:
            rec_tc = rec.get("unique_tool_call_id") or rec.get("tool_call_id")
            if rec_tc != eff_tc_id:
                continue
        if eff_agent and rec.get("agent_id") != eff_agent:
            continue
        if category and str(rec.get("category", "")).lower() != category.strip().lower():
            continue
        if severity and str(rec.get("severity", "")).lower() != severity.strip().lower():
            continue

        rec_ts = float(rec.get("timestamp") or 0.0)
        rec_date = str(rec.get("date") or _utc_date_str(rec_ts))
        if exact_day and not (
            rec_date == exact_day or str(rec.get("timestamp_iso", "")).startswith(exact_day)
        ):
            continue
        if min_ts is not None and rec_ts < min_ts:
            continue
        if max_ts is not None and rec_ts > max_ts:
            continue
        if query and not _matches_free_text_query(rec, query):
            continue

        matched.append(rec)

    # Newest-first ordering
    matched.sort(key=lambda r: float(r.get("timestamp") or 0.0), reverse=True)
    if offset > 0:
        matched = matched[offset:]
    if limit is not None and limit >= 0:
        matched = matched[:limit]
    return matched


# ---------------------------------------------------------------------------
# Separate Redis / In-Memory ObservabilityDatabase
# ---------------------------------------------------------------------------


def _normalize_redis_url(
    url: str,
    *,
    ssl_ca_certs: Optional[str] = None,
    ssl_certfile: Optional[str] = None,
    ssl_keyfile: Optional[str] = None,
    ssl_cert_reqs: Optional[str] = None,
) -> str:
    try:
        from tls_utils import enrich_redis_tls_url
    except ImportError:
        from .tls_utils import enrich_redis_tls_url

    return enrich_redis_tls_url(
        url,
        ca_certs=ssl_ca_certs or os.getenv("OBSERVABILITY_CA_CERT"),
        client_cert=ssl_certfile,
        client_key=ssl_keyfile,
        cert_reqs=ssl_cert_reqs,
    )


class ObservabilityDatabase:
    """
    Separate observability datastore supporting:
    - `"memory"`: Fast thread-safe in-memory store with bounded ring buffers and O(1) ID lookup.
    - `"redis"` (or `"valkey"`): Dedicated Redis/Valkey persistence using an isolated
      key prefix (`mcp_observability`) and optional separate Redis URL/DB index.
    """

    def __init__(
        self,
        *,
        redis_url: Optional[str] = None,
        redis_client: Optional[Any] = None,
        namespace: str = "mcp_observability",
        max_tool_calls: int = 10000,
        max_system_events: int = 5000,
        ssl_ca_certs: Optional[str] = None,
        ssl_certfile: Optional[str] = None,
        ssl_keyfile: Optional[str] = None,
        ssl_cert_reqs: Optional[str] = None,
    ) -> None:
        self.namespace = namespace
        self.max_tool_calls = max_tool_calls
        self.max_system_events = max_system_events
        self.redis_url = (
            _normalize_redis_url(
                redis_url,
                ssl_ca_certs=ssl_ca_certs,
                ssl_certfile=ssl_certfile,
                ssl_keyfile=ssl_keyfile,
                ssl_cert_reqs=ssl_cert_reqs,
            )
            if redis_url
            else None
        )
        self.tls_enabled = bool(self.redis_url and self.redis_url.lower().startswith("rediss://"))

        self._lock = threading.RLock()
        self._tool_calls: Deque[Dict[str, Any]] = deque(maxlen=max_tool_calls)
        self._tool_calls_by_id: Dict[str, Dict[str, Any]] = {}
        self._system_events: Deque[Dict[str, Any]] = deque(maxlen=max_system_events)
        self._latest_server_snapshot: Dict[str, Any] = {}

        if redis_client is not None:
            self._redis = redis_client
            self.backend = "redis"
        elif self.redis_url:
            import redis

            self._redis = redis.from_url(self.redis_url, decode_responses=True)
            self.backend = "redis"
        else:
            self._redis = None
            self.backend = "memory"

    @property
    def _redis_tool_calls_key(self) -> str:
        return f"{self.namespace}:tool_calls"

    @property
    def _redis_tool_calls_hash_key(self) -> str:
        return f"{self.namespace}:tool_calls_by_id"

    @property
    def _redis_events_key(self) -> str:
        return f"{self.namespace}:system_events"

    @property
    def _redis_snapshot_key(self) -> str:
        return f"{self.namespace}:server_snapshot"

    def store_tool_call(self, record: Union[ToolCallRecord, Dict[str, Any]]) -> Dict[str, Any]:
        doc = record.to_dict() if isinstance(record, ToolCallRecord) else copy.deepcopy(record)
        tc_id = str(doc["unique_tool_call_id"])

        with self._lock:
            if len(self._tool_calls) == self.max_tool_calls and self._tool_calls:
                evicted = self._tool_calls[0]
                self._tool_calls_by_id.pop(str(evicted.get("unique_tool_call_id")), None)
            self._tool_calls.append(doc)
            self._tool_calls_by_id[tc_id] = doc

        if self._redis is not None:
            serialized = json.dumps(doc, default=str)
            self._redis.lpush(self._redis_tool_calls_key, serialized)
            self._redis.ltrim(self._redis_tool_calls_key, 0, self.max_tool_calls - 1)
            self._redis.hset(self._redis_tool_calls_hash_key, tc_id, serialized)
        return doc

    def store_system_event(
        self, event: Union[SystemFailureEvent, Dict[str, Any]]
    ) -> Dict[str, Any]:
        doc = event.to_dict() if isinstance(event, SystemFailureEvent) else copy.deepcopy(event)
        with self._lock:
            self._system_events.append(doc)

        if self._redis is not None:
            serialized = json.dumps(doc, default=str)
            self._redis.lpush(self._redis_events_key, serialized)
            self._redis.ltrim(self._redis_events_key, 0, self.max_system_events - 1)
        return doc

    def store_server_snapshot(self, snapshot: Dict[str, Any]) -> None:
        with self._lock:
            self._latest_server_snapshot = copy.deepcopy(snapshot)
        if self._redis is not None:
            self._redis.set(self._redis_snapshot_key, json.dumps(snapshot, default=str))

    def get_tool_call_by_id(self, tool_call_id: str) -> Optional[Dict[str, Any]]:
        if self._redis is not None:
            raw = self._redis.hget(self._redis_tool_calls_hash_key, tool_call_id)
            if raw:
                return json.loads(raw)
        with self._lock:
            found = self._tool_calls_by_id.get(tool_call_id)
            return copy.deepcopy(found) if found else None

    def query_tool_calls(self, **filters: Any) -> List[Dict[str, Any]]:
        # Fast-path single ID lookup when no other restrictive filters require scanning
        tc_id = filters.get("tool_call_id") or filters.get("unique_tool_call_id")
        if tc_id and self._redis is not None:
            single = self.get_tool_call_by_id(str(tc_id))
            candidates = [single] if single else []
        elif self._redis is not None:
            raw_list = self._redis.lrange(self._redis_tool_calls_key, 0, self.max_tool_calls - 1)
            candidates = [json.loads(item) for item in raw_list]
        else:
            with self._lock:
                candidates = [copy.deepcopy(item) for item in self._tool_calls]

        return filter_telemetry_dicts(candidates, **filters)

    def query_system_events(self, **filters: Any) -> List[Dict[str, Any]]:
        if self._redis is not None:
            raw_list = self._redis.lrange(self._redis_events_key, 0, self.max_system_events - 1)
            candidates = [json.loads(item) for item in raw_list]
        else:
            with self._lock:
                candidates = [copy.deepcopy(item) for item in self._system_events]

        return filter_telemetry_dicts(candidates, **filters)

    def get_latest_server_snapshot(self) -> Dict[str, Any]:
        if self._redis is not None:
            raw = self._redis.get(self._redis_snapshot_key)
            if raw:
                return json.loads(raw)
        with self._lock:
            return copy.deepcopy(self._latest_server_snapshot)

    def ping(self) -> Tuple[bool, float, Optional[str]]:
        """Checks connectivity and latency to the observability database."""
        t0 = time.perf_counter()
        if self._redis is not None:
            try:
                self._redis.ping()
                return True, round((time.perf_counter() - t0) * 1000.0, 3), None
            except Exception as exc:
                return False, round((time.perf_counter() - t0) * 1000.0, 3), str(exc)
        return True, round((time.perf_counter() - t0) * 1000.0, 3), None

    def clear(self) -> None:
        with self._lock:
            self._tool_calls.clear()
            self._tool_calls_by_id.clear()
            self._system_events.clear()
            self._latest_server_snapshot.clear()
        if self._redis is not None:
            self._redis.delete(
                self._redis_tool_calls_key,
                self._redis_tool_calls_hash_key,
                self._redis_events_key,
                self._redis_snapshot_key,
            )


# ---------------------------------------------------------------------------
# ObservabilityManager
# ---------------------------------------------------------------------------


class ObservabilityManager:
    """
    Central observability recorder attached to the MCP server.

    - Records every tool call (`record_tool_call`) with full identity, HTTP request,
      redacted inputs, outputs, error codes/messages, upstream API message, and the
      MCP server's `own_behaviour`.
    - Monitors server health (`collect_server_status`) and records system failures
      across `memory`, `cpu`, `lead_time`, `throttling`, `rate_limiting`, `cache`,
      `database_failure`, and `ping_issues`.
    """

    def __init__(
        self,
        *,
        enabled: bool = True,
        db: Optional[ObservabilityDatabase] = None,
        redis_url: Optional[str] = None,
        redis_client: Optional[Any] = None,
        lead_time_warn_ms: float = 5000.0,
        memory_warn_percent: float = 90.0,
        cpu_warn_percent: float = 95.0,
        gateway_db: Optional[Any] = None,
        tool_registry: Optional[Any] = None,
        agent_onboarding: Optional[Any] = None,
    ) -> None:
        self.enabled = enabled
        self.db = db or ObservabilityDatabase(
            redis_url=redis_url,
            redis_client=redis_client,
        )
        self.lead_time_warn_ms = lead_time_warn_ms
        self.memory_warn_percent = memory_warn_percent
        self.cpu_warn_percent = cpu_warn_percent

        self.gateway_db = gateway_db
        self.tool_registry = tool_registry
        self.agent_onboarding = agent_onboarding

        self._lock = threading.RLock()
        self._started_at = time.time()
        self._hostname = socket.gethostname()
        self._lead_times_ms: Deque[float] = deque(maxlen=2000)
        self._cpu_sample: Optional[Tuple[float, float]] = None
        # Prime initial CPU sample
        _, _, self._cpu_sample = collect_host_and_process_resources(None)

        self._failure_counters: Dict[str, int] = {
            cat.value: 0 for cat in SystemEventCategory
        }

    def resolve_organization_id(
        self,
        *,
        explicit_org_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        gateway_context: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        """Resolves `organization_id` from explicit input, headers, or onboarded `AgentIdentity`."""
        if explicit_org_id:
            return str(explicit_org_id)
        if isinstance(gateway_context, dict):
            gw_org = gateway_context.get("organization_id") or gateway_context.get("org_id")
            if gw_org:
                return str(gw_org)
        if agent_id and self.agent_onboarding is not None:
            try:
                rec = self.agent_onboarding.get_agent(agent_id)
                if rec is not None and rec.agent_identity.agent_author_organization:
                    return rec.agent_identity.agent_author_organization
            except Exception:
                pass
        return None

    def record_system_event(
        self,
        category: Union[str, SystemEventCategory],
        message: str,
        *,
        severity: Union[str, EventSeverity] = EventSeverity.ERROR,
        component: str = "mcp_server",
        tool_call_id: Optional[str] = None,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        organization_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        metrics: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Records a server operational or failure event into `ObservabilityDatabase`."""
        if not self.enabled:
            return None
        cat_str = (
            category.value if isinstance(category, SystemEventCategory) else str(category).strip().lower()
        )
        sev_str = (
            severity.value if isinstance(severity, EventSeverity) else str(severity).strip().lower()
        )
        now = time.time()
        with self._lock:
            self._failure_counters[cat_str] = self._failure_counters.get(cat_str, 0) + 1

        event = SystemFailureEvent(
            event_id=f"evt_{uuid.uuid4().hex[:16]}",
            timestamp=now,
            timestamp_iso=_utc_iso(now),
            date=_utc_date_str(now),
            category=cat_str,
            severity=sev_str,
            message=message,
            component=component,
            tool_call_id=tool_call_id,
            session_id=session_id,
            user_id=user_id,
            organization_id=organization_id,
            agent_id=agent_id,
            metrics=dict(metrics or {}),
        )
        try:
            return self.db.store_system_event(event)
        except Exception as exc:
            logger.error("Failed to store observability system event: %s", exc)
            return event.to_dict()

    def record_tool_call(
        self,
        *,
        tool_name: str,
        http_method: str = "MCP",
        http_url: str = "",
        http_headers: Optional[Dict[str, str]] = None,
        ip: Optional[str] = None,
        agent_id: Optional[str] = None,
        organization_id: Optional[str] = None,
        user_id: Optional[str] = None,
        session_id: Optional[str] = None,
        message_id: Optional[str] = None,
        unique_tool_call_id: Optional[str] = None,
        input_params: Optional[Dict[str, Any]] = None,
        output_params: Any = None,
        status_code: int = 200,
        success: bool = True,
        lead_time_ms: float = 0.0,
        error_code: Optional[str] = None,
        error_message: Optional[str] = None,
        api_endpoint_message: Optional[str] = None,
        own_behaviour: Optional[Union[str, Dict[str, Any]]] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Records a completed (or refused/failed) MCP tool call and triggers automatic
        system events on throttling, rate limiting, slow lead times, or upstream ping/network errors.
        """
        if not self.enabled:
            return None

        now = time.time()
        mcp_ctx = extract_mcp_message_context()
        tc_id = unique_tool_call_id or f"tc_{uuid.uuid4().hex}"
        eff_msg_id = message_id or mcp_ctx.get("message_id") or f"msg_{uuid.uuid4().hex[:12]}"
        eff_session = session_id or mcp_ctx.get("session_id") or "default_session"
        eff_ip = ip or mcp_ctx.get("ip") or "127.0.0.1"
        eff_org = self.resolve_organization_id(
            explicit_org_id=organization_id or mcp_ctx.get("organization_id"),
            agent_id=agent_id,
        )

        parsed_path = urlparse(http_url).path if http_url.startswith(("http://", "https://")) else http_url
        http_req_doc: Dict[str, Any] = {
            "method": (http_method or "MCP").upper(),
            "url": http_url,
            "path": parsed_path,
            "headers": redact_sensitive_data(dict(http_headers or {})),
        }

        if isinstance(own_behaviour, str):
            behaviour_doc: Dict[str, Any] = {"decision": own_behaviour}
        elif isinstance(own_behaviour, dict):
            behaviour_doc = copy.deepcopy(own_behaviour)
        else:
            behaviour_doc = {"decision": "executed" if success else "failed"}

        # Derive `api_endpoint_message` automatically if not explicitly provided
        eff_api_msg = api_endpoint_message
        if eff_api_msg is None and http_url:
            if isinstance(output_params, dict):
                eff_api_msg = (
                    str(
                        output_params.get("message")
                        or output_params.get("detail")
                        or output_params.get("error")
                        or f"HTTP {status_code}"
                    )
                )
            elif isinstance(output_params, str) and output_params:
                eff_api_msg = output_params[:256]
            else:
                eff_api_msg = f"HTTP {status_code}"

        with self._lock:
            self._lead_times_ms.append(float(lead_time_ms))

        record = ToolCallRecord(
            unique_tool_call_id=tc_id,
            timestamp=now,
            timestamp_iso=_utc_iso(now),
            date=_utc_date_str(now),
            tool_name=tool_name,
            http_request=http_req_doc,
            ip=eff_ip,
            agent_id=agent_id,
            organization_id=eff_org,
            user_id=user_id,
            session_id=eff_session,
            message_id=eff_msg_id,
            input_params=redact_sensitive_data(dict(input_params or {})),
            output_params=redact_sensitive_data(output_params),
            status_code=status_code,
            success=success,
            lead_time_ms=lead_time_ms,
            error_code=error_code,
            error_message=error_message,
            api_endpoint_message=eff_api_msg,
            own_behaviour=behaviour_doc,
        )

        stored: Dict[str, Any]
        try:
            stored = self.db.store_tool_call(record)
        except Exception as exc:
            logger.error("Observability cache/store write error: %s", exc)
            stored = record.to_dict()

        # Automatic system event emission for throttling, rate_limiting, lead_time, and ping/network errors
        gw_meta = behaviour_doc.get("gateway") if isinstance(behaviour_doc.get("gateway"), dict) else {}
        gw_policy = gw_meta.get("policy")
        if status_code == 429 or gw_policy in ("throttling", "rate_limiting"):
            cat = (
                SystemEventCategory.THROTTLING
                if gw_policy == "throttling"
                else SystemEventCategory.RATE_LIMITING
            )
            self.record_system_event(
                cat,
                error_message or f"{cat.value} triggered on tool '{tool_name}' ({http_url}).",
                severity=EventSeverity.WARNING,
                component="mcp_gateway",
                tool_call_id=tc_id,
                session_id=eff_session,
                user_id=user_id,
                organization_id=eff_org,
                agent_id=agent_id,
                metrics=gw_meta,
            )

        if lead_time_ms >= self.lead_time_warn_ms:
            self.record_system_event(
                SystemEventCategory.LEAD_TIME,
                f"High lead time ({lead_time_ms:.1f}ms >= {self.lead_time_warn_ms:.1f}ms) on '{tool_name}'.",
                severity=EventSeverity.WARNING,
                tool_call_id=tc_id,
                session_id=eff_session,
                user_id=user_id,
                organization_id=eff_org,
                agent_id=agent_id,
                metrics={"lead_time_ms": round(lead_time_ms, 3), "threshold_ms": self.lead_time_warn_ms},
            )

        if not success and status_code >= 500:
            is_ping_err = any(
                kw in (error_message or "").lower()
                for kw in ("connect", "timeout", "timed out", "unreachable", "dns", "name resolution")
            )
            self.record_system_event(
                SystemEventCategory.PING_ISSUES if is_ping_err else SystemEventCategory.UPSTREAM_FAILURE,
                error_message or f"Upstream HTTP {status_code} failure on '{tool_name}' ({http_url}).",
                severity=EventSeverity.ERROR,
                component="generic_proxy",
                tool_call_id=tc_id,
                session_id=eff_session,
                user_id=user_id,
                organization_id=eff_org,
                agent_id=agent_id,
                metrics={"status_code": status_code, "url": http_url},
            )

        return stored

    def lead_time_stats(self) -> Dict[str, Any]:
        """Computes rolling latency statistics (`avg`, `p50`, `p95`, `p99`, `max`) in ms."""
        with self._lock:
            samples = sorted(self._lead_times_ms)
        if not samples:
            return {
                "sample_count": 0,
                "avg_ms": 0.0,
                "min_ms": 0.0,
                "p50_ms": 0.0,
                "p95_ms": 0.0,
                "p99_ms": 0.0,
                "max_ms": 0.0,
            }
        return {
            "sample_count": len(samples),
            "avg_ms": round(sum(samples) / len(samples), 3),
            "min_ms": round(samples[0], 3),
            "p50_ms": _percentile(samples, 50.0),
            "p95_ms": _percentile(samples, 95.0),
            "p99_ms": _percentile(samples, 99.0),
            "max_ms": round(samples[-1], 3),
        }

    def check_subsystems_health(self) -> Dict[str, Any]:
        """Probes observability store, gateway rate-limit cache, and tool registry database."""
        # 1. Observability DB ping
        obs_ok, obs_ms, obs_err = self.db.ping()
        if not obs_ok:
            self.record_system_event(
                SystemEventCategory.CACHE,
                f"Observability store ({self.db.backend}) ping failed: {obs_err}",
                severity=EventSeverity.CRITICAL,
                component="observability_db",
            )

        # 2. Gateway cache status
        gw_stats: Dict[str, Any] = {}
        cache_status: Dict[str, Any] = {"backend": "memory", "healthy": True}
        if self.gateway_db is not None:
            try:
                gw_stats = self.gateway_db.stats()
                cache_status["backend"] = getattr(self.gateway_db, "store_backend", "memory")
                raw_redis = getattr(self.gateway_db, "_redis_sync_client", None)
                if raw_redis is not None:
                    raw_redis.ping()
            except Exception as exc:
                cache_status["healthy"] = False
                cache_status["error"] = str(exc)
                self.record_system_event(
                    SystemEventCategory.CACHE,
                    f"Gateway rate-limit cache failure: {exc}",
                    severity=EventSeverity.ERROR,
                    component="gateway_cache",
                )

        # 3. ToolRegistry / Database status
        db_status: Dict[str, Any] = {"source": "memory", "healthy": True}
        if self.tool_registry is not None:
            db_status["source"] = getattr(self.tool_registry, "source", "unknown")
            db_status["loaded_tools"] = len(getattr(self.tool_registry, "tools", []))
            opts = getattr(self.tool_registry, "options", {}) or {}
            try:
                if db_status["source"] == "redis" and "client" in opts:
                    opts["client"].ping()
                elif db_status["source"] == "postgres" and "conn" in opts:
                    if getattr(opts["conn"], "closed", 0):
                        raise RuntimeError("PostgreSQL connection is closed.")
            except Exception as exc:
                db_status["healthy"] = False
                db_status["error"] = str(exc)
                self.record_system_event(
                    SystemEventCategory.DATABASE_FAILURE,
                    f"Tools database ('{db_status['source']}') failure: {exc}",
                    severity=EventSeverity.CRITICAL,
                    component="tool_registry",
                )

        return {
            "observability_store": {
                "backend": self.db.backend,
                "tls": getattr(self.db, "tls_enabled", False),
                "healthy": obs_ok,
                "ping_ms": obs_ms,
                "error": obs_err,
            },
            "gateway_stats": gw_stats,
            "cache": cache_status,
            "database": db_status,
        }

    async def probe_endpoint_ping(
        self,
        url: str,
        *,
        timeout_seconds: float = 5.0,
        verify: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Actively pings an HTTP/HTTPS endpoint and records a `ping_issues` event on failure."""
        try:
            from tls_utils import resolve_httpx_verify
        except ImportError:
            from .tls_utils import resolve_httpx_verify

        t0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(
                timeout=timeout_seconds,
                verify=resolve_httpx_verify(verify),
            ) as cli:
                resp = await cli.get(url)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            ok = resp.status_code < 500
            if not ok:
                self.record_system_event(
                    SystemEventCategory.PING_ISSUES,
                    f"Ping to {url} returned HTTP {resp.status_code}.",
                    severity=EventSeverity.WARNING,
                    component="ping_probe",
                    metrics={"url": url, "status_code": resp.status_code, "latency_ms": latency_ms},
                )
            return {
                "url": url,
                "reachable": ok,
                "status_code": resp.status_code,
                "latency_ms": latency_ms,
            }
        except Exception as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self.record_system_event(
                SystemEventCategory.PING_ISSUES,
                f"Ping issue reaching {url}: {exc}",
                severity=EventSeverity.ERROR,
                component="ping_probe",
                metrics={"url": url, "latency_ms": latency_ms, "error": str(exc)},
            )
            return {
                "url": url,
                "reachable": False,
                "error": str(exc),
                "latency_ms": latency_ms,
            }

    def collect_server_status(self) -> Dict[str, Any]:
        """
        Collects a live snapshot of server telemetry:
        `memory`, `cpu`, `lead_time`, `throttling`, `rate_limiting`, `cache`,
        `database`, `ping_issues`, and failure counters.
        """
        now = time.time()
        with self._lock:
            mem_info, cpu_info, self._cpu_sample = collect_host_and_process_resources(
                self._cpu_sample
            )
            counters_copy = dict(self._failure_counters)

        # Emit resource warnings if configured thresholds are exceeded
        if (mem_info.get("system_used_percent") or 0.0) >= self.memory_warn_percent:
            self.record_system_event(
                SystemEventCategory.MEMORY,
                f"System memory usage ({mem_info['system_used_percent']}%) exceeded {self.memory_warn_percent}%.",
                severity=EventSeverity.WARNING,
                metrics=mem_info,
            )
        if (cpu_info.get("process_cpu_percent") or 0.0) >= self.cpu_warn_percent:
            self.record_system_event(
                SystemEventCategory.CPU,
                f"Process CPU usage ({cpu_info['process_cpu_percent']}%) exceeded {self.cpu_warn_percent}%.",
                severity=EventSeverity.WARNING,
                metrics=cpu_info,
            )

        subsystems = self.check_subsystems_health()
        gw_stats = subsystems.get("gateway_stats") or {}
        gw_metrics = gw_stats.get("metrics") or gw_stats.get("counters") or {}
        active_queues_dict = gw_stats.get("active_queues") or {}
        active_q_total = (
            sum(int(v) for v in active_queues_dict.values())
            if isinstance(active_queues_dict, dict)
            else int(gw_stats.get("active_queue_total", 0))
        )

        snapshot: Dict[str, Any] = {
            "timestamp": now,
            "timestamp_iso": _utc_iso(now),
            "hostname": self._hostname,
            "uptime_seconds": round(now - self._started_at, 2),
            "memory": mem_info,
            "cpu": cpu_info,
            "lead_time": self.lead_time_stats(),
            "throttling": {
                "queued_requests": gw_metrics.get("queued", gw_metrics.get("queued_requests", 0)),
                "active_queue_total": active_q_total,
                "events_recorded": counters_copy.get(SystemEventCategory.THROTTLING.value, 0),
            },
            "rate_limiting": {
                "denied_429": gw_metrics.get("denied", gw_metrics.get("denied_429", 0)),
                "events_recorded": counters_copy.get(SystemEventCategory.RATE_LIMITING.value, 0),
            },
            "cache": subsystems["cache"],
            "database": subsystems["database"],
            "observability_store": subsystems["observability_store"],
            "failure_counts_by_category": counters_copy,
        }
        try:
            self.db.store_server_snapshot(snapshot)
        except Exception as exc:
            logger.debug("Could not persist server snapshot: %s", exc)
        return snapshot


_CLIENT_EXPORTS = {
    "ObservabilityClient",
    "format_for_elasticsearch",
    "format_for_grafana",
    "format_for_kibana",
    "format_for_phoenix",
    "format_for_splunk",
    "format_observability_payload",
    "format_prometheus_metrics",
}


def __getattr__(name: str) -> Any:
    if name in _CLIENT_EXPORTS:
        try:
            import observability_client as _oc
        except ImportError:
            from . import observability_client as _oc  # type: ignore[no-redef]
        return getattr(_oc, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

