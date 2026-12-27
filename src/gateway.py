"""
MCP Traffic Gateway & In-Memory Database (`gateway.py`).

Captures incoming MCP endpoint/tool requests, evaluates `idempotency`, `rate_limiting`,
and `throttling` strategies defined in `GatewayConfigManager` against an in-memory
database (`InMemoryGatewayDatabase`, backed by `throttled.asyncio.MemoryStore`), and
determines whether each request should be:
- `execute`: Permitted immediately (or replayed from the idempotency cache).
- `queue`:   Held in the gateway queue (`wait_and_retry`) until capacity refills or an
             in-flight idempotent execution completes.
- `deny`:    Rejected with HTTP 429 (or 409 for strict idempotency conflicts) and
             standard `Retry-After` / `X-RateLimit-*` metadata.
"""

from __future__ import annotations

import asyncio
from collections import deque
import copy
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import logging
import math
import time
from typing import Any, Awaitable, Callable, Deque, Dict, List, Optional, Tuple

import throttled.asyncio as throttled_async
from throttled.rate_limiter.base import RateLimitResult, RateLimitState

try:
    from gateway_config_manager import (
        EndpointGatewayPolicy,
        ExceedBehavior,
        GatewayConfigManager,
        IdempotencyDuplicateBehavior,
        IdempotencyInFlightBehavior,
        ScopeLimitRule,
        StrategyScope,
        WRITE_HTTP_METHODS,
        canonicalize_endpoint_id,
    )
except ImportError:
    from .gateway_config_manager import (
        EndpointGatewayPolicy,
        ExceedBehavior,
        GatewayConfigManager,
        IdempotencyDuplicateBehavior,
        IdempotencyInFlightBehavior,
        ScopeLimitRule,
        StrategyScope,
        WRITE_HTTP_METHODS,
        canonicalize_endpoint_id,
    )

logger = logging.getLogger("secure-mcp.gateway")


class DecisionAction(str, Enum):
    """Gateway admission decision for a captured MCP request."""

    EXECUTE = "execute"
    QUEUE = "queue"
    DENY = "deny"


@dataclass
class GatewayRequest:
    """Normalized representation of an outbound API / tool request captured by the gateway."""

    method: str
    url: str
    tool_name: Optional[str] = None
    url_template: Optional[str] = None
    user_id: str = "anonymous"
    ip: str = "127.0.0.1"
    session_id: str = "default_session"
    input_params: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    idempotency_key: Optional[str] = None
    is_write_action: Optional[bool] = None
    tool_def: Optional[Dict[str, Any]] = None
    timestamp: float = field(default_factory=time.time)

    @property
    def effective_is_write(self) -> bool:
        if self.is_write_action is not None:
            return self.is_write_action
        if isinstance(self.tool_def, dict):
            ann = self.tool_def.get("annotations")
            if isinstance(ann, dict) and "writeHint" in ann:
                return bool(ann["writeHint"])
        return (self.method or "GET").upper() in WRITE_HTTP_METHODS


@dataclass
class GatewayCheckResult:
    """Result of checking a `GatewayRequest` against `InMemoryGatewayDatabase`."""

    action: DecisionAction
    endpoint_id: str
    reason: str = "allowed"
    policy: Optional[str] = None  # "throttling" | "rate_limiting" | "idempotency"
    scope: Optional[str] = None
    scope_key: Optional[str] = None
    retry_after: float = 0.0
    limit: Optional[int] = None
    remaining: Optional[int] = None
    reset_after: float = 0.0
    idempotent_cached: bool = False
    status_code: int = 200

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action.value,
            "endpoint_id": self.endpoint_id,
            "reason": self.reason,
            "policy": self.policy,
            "scope": self.scope,
            "scope_key": self.scope_key,
            "retry_after": round(self.retry_after, 4),
            "limit": self.limit,
            "remaining": self.remaining,
            "reset_after": round(self.reset_after, 4),
            "idempotent_cached": self.idempotent_cached,
            "status_code": self.status_code,
        }


@dataclass
class IdempotencyRecord:
    """Entry stored in `InMemoryGatewayDatabase` for idempotency tracking."""

    key: str
    endpoint_id: str
    status: str  # "IN_FLIGHT" | "COMPLETED"
    created_at: float
    expires_at: float
    event: asyncio.Event = field(default_factory=asyncio.Event)
    response: Optional[Dict[str, Any]] = None


def normalize_rate_limit_store_url(store_url: Optional[str]) -> Tuple[str, Optional[str]]:
    """
    Normalizes a rate-limiting cache store URL.

    Supports:
    - `None` / `""` / `"memory"` / `"in-memory"` -> `("memory", None)`
    - `"redis://..."` / `"rediss://..."` / `"unix://..."` -> `("redis", store_url)`
    - `"valkey://..."` / `"valkeys://..."` -> `("valkey", "redis://..." | "rediss://...")`
      (Valkey is wire-compatible with Redis; `redis.asyncio` requires the `redis(s)://` scheme.)
    """
    if not store_url:
        return "memory", None
    trimmed = str(store_url).strip()
    if not trimmed or trimmed.lower() in ("memory", "in-memory", "in_memory", "none"):
        return "memory", None
    lower = trimmed.lower()
    try:
        from tls_utils import enrich_redis_tls_url
    except ImportError:
        from .tls_utils import enrich_redis_tls_url

    if lower.startswith("valkeys://"):
        return "valkey", enrich_redis_tls_url("rediss://" + trimmed[len("valkeys://") :])
    if lower.startswith("valkey://"):
        return "valkey", "redis://" + trimmed[len("valkey://") :]
    if lower.startswith(("redis://", "rediss://", "unix://")):
        return "redis", enrich_redis_tls_url(trimmed)
    raise ValueError(
        f"Unsupported rate-limit cache URL '{store_url}'. "
        "Expected 'memory', 'redis://...', 'rediss://...', 'valkey://...', or 'valkeys://...'."
    )


class InMemoryGatewayDatabase:
    """
    Thread/task-safe database backing the MCP Gateway, supporting both in-memory
    (`throttled.asyncio.MemoryStore`) and distributed Redis / Valkey
    (`throttled.asyncio.RedisStore`) rate-limiting cache backends.

    Stores:
    1. `memory_store` / `store`: `MemoryStore` or `RedisStore` for `throttled-py` quotas/windows.
    2. `idempotency_records`: In-flight and completed idempotent responses with TTL expiry.
    3. `active_queues`: Live queue depth per scope key for `wait_and_retry` admission control.
    4. `metrics` & `decision_log`: Real-time counters and bounded decision history.
    """

    def __init__(
        self,
        max_store_size: Optional[int] = None,
        max_log_entries: int = 1000,
        store_url: Optional[str] = None,
        store_options: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._max_store_size = max_store_size
        self._max_log_entries = max_log_entries
        self._raw_store_url = store_url
        self._store_options = dict(store_options) if store_options else None
        self.store_backend, self._normalized_store_url = normalize_rate_limit_store_url(store_url)
        self.memory_store = self._create_store()
        self.store = self.memory_store

        self._lock = asyncio.Lock()
        self.idempotency_records: Dict[str, IdempotencyRecord] = {}
        self.active_queues: Dict[str, int] = {}
        self.in_flight_requests: int = 0
        self.metrics: Dict[str, int] = {
            "total_requests": 0,
            "executed": 0,
            "queued": 0,
            "denied": 0,
            "idempotent_replayed": 0,
        }
        self.decision_log: Deque[Dict[str, Any]] = deque(maxlen=max_log_entries)

    def _create_store(self) -> throttled_async.BaseStore:
        if self._normalized_store_url:
            return throttled_async.RedisStore(
                server=self._normalized_store_url,
                options=dict(self._store_options) if self._store_options else None,
            )
        store_opts: Dict[str, Any] = dict(self._store_options or {})
        if self._max_store_size:
            store_opts.setdefault("MAX_SIZE", self._max_store_size)
        return throttled_async.MemoryStore(options=store_opts or None)

    def _prune_expired_unlocked(self, now: float) -> None:
        expired = [
            k
            for k, rec in self.idempotency_records.items()
            if rec.status == "COMPLETED" and rec.expires_at <= now
        ]
        for k in expired:
            self.idempotency_records.pop(k, None)

    async def peek_idempotency(self, key: str) -> Optional[IdempotencyRecord]:
        """Inspects an idempotency record without modifying state."""
        now = time.monotonic()
        async with self._lock:
            self._prune_expired_unlocked(now)
            return self.idempotency_records.get(key)

    async def acquire_idempotency(
        self,
        key: str,
        endpoint_id: str,
        ttl_seconds: float,
    ) -> Tuple[str, IdempotencyRecord]:
        """
        Atomically checks or creates an idempotency record.

        Returns `(state, record)` where `state` is one of:
        - `"ACQUIRED"`: Caller owns execution and must call `complete_idempotency` or `release_idempotency`.
        - `"COMPLETED"`: Cached completed response already exists within TTL.
        - `"IN_FLIGHT"`: Another identical request is currently executing.
        """
        now = time.monotonic()
        async with self._lock:
            self._prune_expired_unlocked(now)
            existing = self.idempotency_records.get(key)
            if existing is not None:
                return existing.status, existing

            rec = IdempotencyRecord(
                key=key,
                endpoint_id=endpoint_id,
                status="IN_FLIGHT",
                created_at=now,
                expires_at=now + ttl_seconds,
            )
            self.idempotency_records[key] = rec
            return "ACQUIRED", rec

    async def complete_idempotency(
        self,
        key: str,
        response: Dict[str, Any],
        ttl_seconds: float,
    ) -> None:
        """Marks an in-flight idempotency record as `COMPLETED` and wakes waiting callers."""
        now = time.monotonic()
        async with self._lock:
            rec = self.idempotency_records.get(key)
            if rec is not None:
                rec.status = "COMPLETED"
                rec.response = copy.deepcopy(response)
                rec.expires_at = now + ttl_seconds
                rec.event.set()

    async def release_idempotency(self, key: str) -> None:
        """Removes an `IN_FLIGHT` idempotency record (e.g. on upstream error or denial) and wakes waiters."""
        async with self._lock:
            rec = self.idempotency_records.pop(key, None)
            if rec is not None and not rec.event.is_set():
                rec.event.set()

    async def try_enter_queue(self, queue_key: str, max_queue_size: int) -> bool:
        """Attempts to reserve a slot in the `wait_and_retry` queue for `queue_key`."""
        if max_queue_size <= 0:
            return False
        async with self._lock:
            current = self.active_queues.get(queue_key, 0)
            if current >= max_queue_size:
                return False
            self.active_queues[queue_key] = current + 1
            return True

    async def leave_queue(self, queue_key: str) -> None:
        """Releases a reserved slot in the `wait_and_retry` queue."""
        async with self._lock:
            current = self.active_queues.get(queue_key, 0)
            if current <= 1:
                self.active_queues.pop(queue_key, None)
            else:
                self.active_queues[queue_key] = current - 1

    def get_queue_depth(self, queue_key: str) -> int:
        return self.active_queues.get(queue_key, 0)

    async def record_decision(
        self,
        action: DecisionAction,
        endpoint_id: str,
        *,
        policy: Optional[str] = None,
        scope: Optional[str] = None,
        waited_seconds: float = 0.0,
        idempotent_replayed: bool = False,
        user_id: str = "anonymous",
        ip: str = "127.0.0.1",
        session_id: str = "default_session",
    ) -> None:
        """Updates gateway counters and appends to the bounded audit log."""
        async with self._lock:
            self.metrics["total_requests"] += 1
            if action == DecisionAction.EXECUTE:
                self.metrics["executed"] += 1
            elif action == DecisionAction.QUEUE:
                self.metrics["queued"] += 1
                self.metrics["executed"] += 1
            elif action == DecisionAction.DENY:
                self.metrics["denied"] += 1
            if idempotent_replayed:
                self.metrics["idempotent_replayed"] += 1

            self.decision_log.append(
                {
                    "timestamp": time.time(),
                    "action": action.value,
                    "endpoint_id": endpoint_id,
                    "policy": policy,
                    "scope": scope,
                    "waited_seconds": round(waited_seconds, 4),
                    "idempotent_replayed": idempotent_replayed,
                    "user_id": user_id,
                    "ip": ip,
                    "session_id": session_id,
                }
            )

    def stats(self) -> Dict[str, Any]:
        """Returns a snapshot of gateway metrics, store backend, queue depths, and idempotency cache."""
        return {
            "store_backend": self.store_backend,
            "metrics": dict(self.metrics),
            "active_queues": dict(self.active_queues),
            "idempotency_entries": len(self.idempotency_records),
            "in_flight_requests": self.in_flight_requests,
            "recent_decisions": list(self.decision_log)[-20:],
        }

    async def reset(self) -> None:
        """Clears all rate-limit buckets, queues, idempotency records, and counters."""
        async with self._lock:
            self.memory_store = self._create_store()
            self.store = self.memory_store
            for rec in self.idempotency_records.values():
                if not rec.event.is_set():
                    rec.event.set()
            self.idempotency_records.clear()
            self.active_queues.clear()
            self.in_flight_requests = 0
            for k in self.metrics:
                self.metrics[k] = 0
            self.decision_log.clear()


# ---------------------------------------------------------------------------
# Request Context Extraction & Scope Key Helpers
# ---------------------------------------------------------------------------


def _extract_mcp_runtime_context() -> Dict[str, Optional[str]]:
    """
    Extracts `user_id`, `ip`, `session_id`, and `idempotency_key` from the active
    MCP / Starlette HTTP request context when running inside FastMCP / MCPServer.
    """
    info: Dict[str, Optional[str]] = {
        "user_id": None,
        "ip": None,
        "session_id": None,
        "idempotency_key": None,
    }

    # 1. Standard `mcp.server.lowlevel.server.request_ctx` (used by `mcp.server.fastmcp`)
    ctx = None
    try:
        from mcp.server.lowlevel.server import request_ctx

        ctx = request_ctx.get()
    except Exception:
        ctx = None

    http_req = getattr(ctx, "request", None) if ctx is not None else None

    # 2. Fallback to standalone `fastmcp.server.dependencies` if used
    if http_req is None:
        try:
            from fastmcp.server.dependencies import get_http_request

            http_req = get_http_request()
        except Exception:
            http_req = None

    if http_req is not None:
        headers_raw = getattr(http_req, "headers", None) or {}
        headers_lc = {str(k).lower(): str(v) for k, v in headers_raw.items()}

        xff = headers_lc.get("x-forwarded-for")
        if xff:
            info["ip"] = xff.split(",")[0].strip()
        elif headers_lc.get("x-real-ip"):
            info["ip"] = headers_lc["x-real-ip"].strip()
        else:
            client_addr = getattr(http_req, "client", None)
            host = getattr(client_addr, "host", None)
            if host:
                info["ip"] = str(host)

        info["user_id"] = (
            headers_lc.get("x-user-id")
            or headers_lc.get("x-mcp-user-id")
            or headers_lc.get("x-Authenticated-user".lower())
        )
        info["session_id"] = (
            headers_lc.get("mcp-session-id")
            or headers_lc.get("x-session-id")
            or headers_lc.get("x-mcp-session-id")
        )
        info["idempotency_key"] = (
            headers_lc.get("idempotency-key")
            or headers_lc.get("x-idempotency-key")
        )

    if ctx is not None:
        meta = getattr(ctx, "meta", None)
        if meta is not None:
            meta_dict = (
                meta.model_dump(exclude_none=True)
                if hasattr(meta, "model_dump")
                else (dict(meta) if isinstance(meta, dict) else {})
            )
            info["user_id"] = info["user_id"] or meta_dict.get("user_id")
            info["ip"] = info["ip"] or meta_dict.get("ip") or meta_dict.get("client_ip")
            info["session_id"] = info["session_id"] or meta_dict.get("session_id")
            info["idempotency_key"] = info["idempotency_key"] or meta_dict.get("idempotency_key")

        session_obj = getattr(ctx, "session", None)
        if not info["session_id"] and session_obj is not None:
            info["session_id"] = f"mcp_session_{id(session_obj)}"

    return info


def compute_input_params_digest(
    input_params: Dict[str, Any],
    param_names: Optional[List[str]] = None,
) -> str:
    """Computes a deterministic SHA-256 digest of selected (or all) input parameters."""
    if not input_params:
        selected: Dict[str, Any] = {}
    elif param_names:
        selected = {}
        for pname in sorted(param_names):
            if pname in input_params:
                selected[pname] = input_params[pname]
            else:
                alt_under = pname.replace("-", "_")
                alt_dash = pname.replace("_", "-")
                if alt_under in input_params:
                    selected[pname] = input_params[alt_under]
                elif alt_dash in input_params:
                    selected[pname] = input_params[alt_dash]
                else:
                    selected[pname] = None
    else:
        selected = dict(input_params)

    canonical_json = json.dumps(selected, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()[:24]


def build_scope_key(
    namespace: str,
    endpoint_id: str,
    scope: StrategyScope,
    request: GatewayRequest,
    param_names: Optional[List[str]] = None,
) -> str:
    """Builds the composite key for any of the 5 gateway scopes."""
    if scope == StrategyScope.ENDPOINT:
        return f"{namespace}:{endpoint_id}:endpoint"
    if scope == StrategyScope.ENDPOINT_USER:
        return f"{namespace}:{endpoint_id}:user:{request.user_id}"
    if scope == StrategyScope.ENDPOINT_IP:
        return f"{namespace}:{endpoint_id}:ip:{request.ip}"
    if scope == StrategyScope.ENDPOINT_SESSION:
        return f"{namespace}:{endpoint_id}:session:{request.session_id}"
    if scope == StrategyScope.ENDPOINT_USER_PARAM:
        digest = compute_input_params_digest(request.input_params, param_names=param_names)
        return f"{namespace}:{endpoint_id}:user_param:{request.user_id}:{digest}"
    raise ValueError(f"Unsupported scope: {scope}")


# ---------------------------------------------------------------------------
# MCPGateway
# ---------------------------------------------------------------------------


class MCPGateway:
    """
    Gateway intercepting outbound MCP API/tool requests.

    Responsibilities:
    1. Capture request context (`endpoint`, `user_id`, `ip`, `session_id`, `input_params`,
       `idempotency_key`, write/action classification).
    2. Inspect `InMemoryGatewayDatabase` and `throttled-py` limiters to decide whether a
       request should be `execute`, `queue` (`wait_and_retry`), or `deny` (`429`).
    3. Coordinate queued retries, idempotency replay / in-flight deduplication, and
       structured `429` error responses.
    """

    def __init__(
        self,
        config_manager: Optional[GatewayConfigManager] = None,
        db: Optional[InMemoryGatewayDatabase] = None,
        store_url: Optional[str] = None,
        store_options: Optional[Dict[str, Any]] = None,
        trust_tool_args_context: bool = False,
    ) -> None:
        self.config_manager = config_manager or GatewayConfigManager()
        self.db = db or InMemoryGatewayDatabase(
            store_url=store_url,
            store_options=store_options,
        )
        self.trust_tool_args_context = trust_tool_args_context
        self._limiters: Dict[Tuple[Any, ...], throttled_async.Throttled] = {}
        self._store_ref = self.db.memory_store

    def _get_limiter(
        self,
        policy_name: str,
        rule: ScopeLimitRule,
    ) -> throttled_async.Throttled:
        """Returns a cached `throttled.asyncio.Throttled` bound to `self.db.memory_store`."""
        if self._store_ref is not self.db.memory_store:
            # DB was reset; clear cached limiters so they bind to the fresh MemoryStore
            self._limiters.clear()
            self._store_ref = self.db.memory_store

        cache_sig = (
            policy_name,
            rule.scope.value,
            rule.algorithm,
            rule.quota,
            rule.limit,
            rule.window_seconds,
            rule.burst,
        )
        limiter = self._limiters.get(cache_sig)
        if limiter is None:
            quota_obj = rule.build_throttled_quota()
            limiter = throttled_async.Throttled(
                using=rule.algorithm,
                quota=quota_obj,
                store=self.db.memory_store,
                timeout=-1,  # Default non-blocking; explicit timeout passed per `limit()` call
                key_prefix=f"mcp_gw:{policy_name}",
            )
            self._limiters[cache_sig] = limiter
        return limiter

    def capture_request(
        self,
        *,
        method: str,
        url: str,
        tool_name: Optional[str] = None,
        url_template: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        body: Any = None,
        inputs: Optional[Dict[str, Any]] = None,
        user_id: Optional[str] = None,
        client_ip: Optional[str] = None,
        session_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        gateway_context: Optional[Dict[str, Any]] = None,
        tool_def: Optional[Dict[str, Any]] = None,
        is_write_action: Optional[bool] = None,
        trust_tool_args_context: Optional[bool] = None,
    ) -> GatewayRequest:
        """
        Captures and normalizes an incoming MCP request, merging explicit arguments,
        request headers, and live MCP/HTTP runtime context (`request_ctx`).
        """
        runtime_ctx = _extract_mcp_runtime_context()
        gw_ctx = dict(gateway_context) if isinstance(gateway_context, dict) else {}
        hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
        hdrs_lc = {k.lower(): v for k, v in hdrs.items()}
        trust_args = self.trust_tool_args_context if trust_tool_args_context is None else trust_tool_args_context

        # 1. User ID: authenticated session / explicit parameter / transport header / runtime context
        eff_user_id = (
            user_id
            or hdrs_lc.get("x-user-id")
            or hdrs_lc.get("x-mcp-user-id")
            or runtime_ctx.get("user_id")
        )
        if not eff_user_id and trust_args:
            eff_user_id = gw_ctx.get("user_id")
        eff_user_id = eff_user_id or "anonymous"

        # 2. Client IP: explicit parameter / transport header / runtime context
        eff_ip = (
            client_ip
            or (hdrs_lc["x-forwarded-for"].split(",")[0].strip() if "x-forwarded-for" in hdrs_lc else None)
            or hdrs_lc.get("x-real-ip")
            or runtime_ctx.get("ip")
        )
        if not eff_ip and trust_args:
            eff_ip = gw_ctx.get("ip") or gw_ctx.get("client_ip")
        eff_ip = eff_ip or "127.0.0.1"

        # 3. Session ID: explicit parameter / transport header / runtime session
        eff_session = (
            session_id
            or hdrs_lc.get("mcp-session-id")
            or hdrs_lc.get("x-session-id")
            or runtime_ctx.get("session_id")
        )
        if not eff_session and trust_args:
            eff_session = gw_ctx.get("session_id") or gw_ctx.get("session")
        eff_session = eff_session or "default_session"

        # 4. Idempotency Key
        eff_idem_key = (
            idempotency_key
            or hdrs_lc.get("idempotency-key")
            or hdrs_lc.get("x-idempotency-key")
            or runtime_ctx.get("idempotency_key")
            or gw_ctx.get("idempotency_key")
        )

        combined_inputs: Dict[str, Any] = {}
        if isinstance(params, dict):
            combined_inputs.update(params)
        if isinstance(body, dict):
            combined_inputs.update(body)
        elif body is not None:
            combined_inputs["_body"] = body
        if isinstance(inputs, dict):
            for k, v in inputs.items():
                if k not in (
                    "token",
                    "auth_token",
                    "bearer_token",
                    "session_state",
                    "tool_context",
                    "gateway_context",
                ):
                    combined_inputs[k] = v

        return GatewayRequest(
            method=(method or "GET").upper(),
            url=url,
            tool_name=tool_name,
            url_template=url_template,
            user_id=str(eff_user_id),
            ip=str(eff_ip),
            session_id=str(eff_session),
            input_params=combined_inputs,
            headers=hdrs,
            idempotency_key=str(eff_idem_key) if eff_idem_key else None,
            is_write_action=is_write_action,
            tool_def=tool_def,
        )

    def _build_idempotency_keys(
        self,
        policy: EndpointGatewayPolicy,
        request: GatewayRequest,
        is_write: bool,
    ) -> List[Tuple[str, str]]:
        """Returns list of `(scope_label, db_key)` pairs for idempotency."""
        if request.idempotency_key:
            return [
                (
                    "idempotency_key",
                    f"idem:{policy.endpoint_id}:explicit:{request.user_id}:{request.idempotency_key}",
                )
            ]
        keys: List[Tuple[str, str]] = []
        for scope in policy.idempotency.active_scopes(is_write):
            k = build_scope_key(
                "idem",
                policy.endpoint_id,
                scope,
                request,
                param_names=policy.idempotency.param_names,
            )
            keys.append((scope.value, k))
        return keys

    @staticmethod
    def _build_error_response(
        *,
        status_code: int,
        message: str,
        policy_name: str,
        scope: str,
        endpoint_id: str,
        state: Optional[RateLimitState] = None,
        retry_after: float = 0.0,
        waited_seconds: float = 0.0,
        queued_before_deny: bool = False,
    ) -> Dict[str, Any]:
        eff_retry = retry_after
        if state is not None and state.retry_after > eff_retry:
            eff_retry = float(state.retry_after)

        resp_headers: Dict[str, str] = {}
        if status_code == 429:
            resp_headers["Retry-After"] = str(max(1, int(math.ceil(eff_retry or 1.0))))
        if state is not None:
            resp_headers["X-RateLimit-Limit"] = str(state.limit)
            resp_headers["X-RateLimit-Remaining"] = str(max(0, state.remaining))
            resp_headers["X-RateLimit-Reset"] = str(round(float(state.reset_after), 3))

        detail = {
            "error": "too_many_requests" if status_code == 429 else "idempotency_conflict",
            "message": message,
            "decision": DecisionAction.DENY.value,
            "policy": policy_name,
            "scope": scope,
            "endpoint_id": endpoint_id,
            "retry_after": round(eff_retry, 4),
            "limit": state.limit if state is not None else None,
            "remaining": state.remaining if state is not None else None,
            "reset_after": round(float(state.reset_after), 4) if state is not None else 0.0,
        }
        return {
            "status_code": status_code,
            "http_code": status_code,
            "error": message,
            "data": detail,
            "result": None,
            "headers": resp_headers,
            "success": False,
            "gateway": {
                "decision": DecisionAction.DENY.value,
                "policy": policy_name,
                "scope": scope,
                "endpoint_id": endpoint_id,
                "retry_after": round(eff_retry, 4),
                "waited_seconds": round(waited_seconds, 4),
                "queued_before_deny": queued_before_deny,
            },
        }

    # ------------------------------------------------------------------
    # Non-mutating Check Against In-Memory Database
    # ------------------------------------------------------------------
    async def check_request(self, request: GatewayRequest) -> GatewayCheckResult:
        """
        Checks `request` against `InMemoryGatewayDatabase` without consuming tokens,
        returning whether the request should be `execute`, `queue`, or `deny`.
        """
        policy = self.config_manager.resolve_policy(
            request.method,
            request.url,
            tool_name=request.tool_name,
            tool_def=request.tool_def,
            is_write_action=request.effective_is_write,
        )
        is_write = bool(policy.is_write_action)

        # 1. Check idempotency records in InMemoryGatewayDatabase
        if policy.idempotency.applies_to(request.method, is_write):
            for scope_label, idem_key in self._build_idempotency_keys(policy, request, is_write):
                rec = await self.db.peek_idempotency(idem_key)
                if rec is None:
                    continue
                if rec.status == "COMPLETED":
                    dup_beh = policy.idempotency.duplicate_behavior
                    if dup_beh in (
                        IdempotencyDuplicateBehavior.DENY_429.value,
                        IdempotencyDuplicateBehavior.DENY_409.value,
                    ):
                        code = int(dup_beh)
                        return GatewayCheckResult(
                            action=DecisionAction.DENY,
                            endpoint_id=policy.endpoint_id,
                            reason="duplicate_idempotent_request",
                            policy="idempotency",
                            scope=scope_label,
                            scope_key=idem_key,
                            retry_after=max(0.0, rec.expires_at - time.monotonic()),
                            status_code=code,
                        )
                    return GatewayCheckResult(
                        action=DecisionAction.EXECUTE,
                        endpoint_id=policy.endpoint_id,
                        reason="idempotent_cache_hit",
                        policy="idempotency",
                        scope=scope_label,
                        scope_key=idem_key,
                        idempotent_cached=True,
                        status_code=200,
                    )
                if rec.status == "IN_FLIGHT":
                    inflight_beh = policy.idempotency.in_flight_behavior
                    if inflight_beh in (
                        IdempotencyInFlightBehavior.DENY_429.value,
                        IdempotencyInFlightBehavior.DENY_409.value,
                    ):
                        return GatewayCheckResult(
                            action=DecisionAction.DENY,
                            endpoint_id=policy.endpoint_id,
                            reason="idempotent_request_in_flight",
                            policy="idempotency",
                            scope=scope_label,
                            scope_key=idem_key,
                            status_code=int(inflight_beh),
                        )
                    return GatewayCheckResult(
                        action=DecisionAction.QUEUE,
                        endpoint_id=policy.endpoint_id,
                        reason="idempotent_request_in_flight_wait",
                        policy="idempotency",
                        scope=scope_label,
                        scope_key=idem_key,
                        status_code=200,
                    )

        # 2. Gather active rate_limiting and throttling rules
        rule_pairs: List[Tuple[str, ScopeLimitRule]] = [
            ("rate_limiting", r) for r in policy.rate_limiting.active_rules(is_write)
        ] + [
            ("throttling", r) for r in policy.throttling.active_rules(is_write)
        ]

        deny_pairs = [p for p in rule_pairs if p[1].behavior == ExceedBehavior.DENY_429]
        queue_pairs = [p for p in rule_pairs if p[1].behavior == ExceedBehavior.WAIT_AND_RETRY]

        # Evaluate 429-deny rules first
        for pol_name, rule in deny_pairs:
            limiter = self._get_limiter(pol_name, rule)
            scope_key = build_scope_key(
                pol_name, policy.endpoint_id, rule.scope, request, param_names=rule.param_names
            )
            state = await limiter.peek(scope_key)
            if state.remaining < rule.cost:
                return GatewayCheckResult(
                    action=DecisionAction.DENY,
                    endpoint_id=policy.endpoint_id,
                    reason=f"{pol_name}_exceeded",
                    policy=pol_name,
                    scope=rule.scope.value,
                    scope_key=scope_key,
                    retry_after=float(state.retry_after or state.reset_after),
                    limit=state.limit,
                    remaining=state.remaining,
                    reset_after=float(state.reset_after),
                    status_code=429,
                )

        # Evaluate wait_and_retry rules next
        queued_candidate: Optional[GatewayCheckResult] = None
        for pol_name, rule in queue_pairs:
            limiter = self._get_limiter(pol_name, rule)
            scope_key = build_scope_key(
                pol_name, policy.endpoint_id, rule.scope, request, param_names=rule.param_names
            )
            state = await limiter.peek(scope_key)
            if state.remaining < rule.cost:
                q_depth = self.db.get_queue_depth(scope_key)
                if state.retry_after > 0:
                    est_wait = float(state.retry_after)
                elif rule.algorithm in ("fixed_window", "sliding_window"):
                    est_wait = float(state.reset_after)
                else:
                    emission = float(getattr(limiter.limiter.quota, "emission_interval", 0.0))
                    est_wait = (
                        min(float(state.reset_after), emission)
                        if state.reset_after > 0 and emission > 0
                        else (float(state.reset_after) or emission)
                    )
                if (
                    rule.max_wait_seconds <= 0
                    or q_depth >= rule.max_queue_size
                    or (est_wait > 0 and est_wait > rule.max_wait_seconds)
                ):
                    return GatewayCheckResult(
                        action=DecisionAction.DENY,
                        endpoint_id=policy.endpoint_id,
                        reason=(
                            f"{pol_name}_queue_full"
                            if q_depth >= rule.max_queue_size
                            else f"{pol_name}_wait_exceeds_timeout"
                        ),
                        policy=pol_name,
                        scope=rule.scope.value,
                        scope_key=scope_key,
                        retry_after=float(state.retry_after or state.reset_after),
                        limit=state.limit,
                        remaining=state.remaining,
                        reset_after=float(state.reset_after),
                        status_code=429,
                    )
                if queued_candidate is None:
                    queued_candidate = GatewayCheckResult(
                        action=DecisionAction.QUEUE,
                        endpoint_id=policy.endpoint_id,
                        reason=f"{pol_name}_wait_and_retry",
                        policy=pol_name,
                        scope=rule.scope.value,
                        scope_key=scope_key,
                        retry_after=float(state.retry_after or state.reset_after),
                        limit=state.limit,
                        remaining=state.remaining,
                        reset_after=float(state.reset_after),
                        status_code=200,
                    )

        if queued_candidate is not None:
            return queued_candidate

        return GatewayCheckResult(
            action=DecisionAction.EXECUTE,
            endpoint_id=policy.endpoint_id,
            reason="allowed",
            status_code=200,
        )

    # ------------------------------------------------------------------
    # Full Interception & Execution Pipeline
    # ------------------------------------------------------------------
    async def execute(
        self,
        request: GatewayRequest,
        handler: Callable[[], Awaitable[Dict[str, Any]]],
    ) -> Dict[str, Any]:
        """
        Intercepts `request`, enforces `idempotency`, `rate_limiting`, and `throttling`
        against `InMemoryGatewayDatabase` (via `throttled-py`), and executes, queues,
        replays, or denies (`429`) the request.
        """
        policy = self.config_manager.resolve_policy(
            request.method,
            request.url,
            tool_name=request.tool_name,
            tool_def=request.tool_def,
            is_write_action=request.effective_is_write,
        )
        is_write = bool(policy.is_write_action)

        if not policy.has_active_policies(request.method, is_write):
            self.db.in_flight_requests += 1
            try:
                resp = await handler()
            finally:
                self.db.in_flight_requests -= 1
            await self.db.record_decision(
                DecisionAction.EXECUTE,
                policy.endpoint_id,
                user_id=request.user_id,
                ip=request.ip,
                session_id=request.session_id,
            )
            return resp

        was_queued = False
        total_waited = 0.0
        acquired_idem_keys: List[str] = []

        # 1. Idempotency check / acquisition
        if policy.idempotency.applies_to(request.method, is_write):
            idem_pairs = self._build_idempotency_keys(policy, request, is_write)
            for scope_label, idem_key in idem_pairs:
                while True:
                    state_str, rec = await self.db.acquire_idempotency(
                        idem_key,
                        policy.endpoint_id,
                        policy.idempotency.ttl_seconds,
                    )
                    if state_str == "ACQUIRED":
                        acquired_idem_keys.append(idem_key)
                        break

                    if state_str == "COMPLETED":
                        for prev_k in acquired_idem_keys:
                            await self.db.release_idempotency(prev_k)
                        dup_beh = policy.idempotency.duplicate_behavior
                        if dup_beh in (
                            IdempotencyDuplicateBehavior.DENY_429.value,
                            IdempotencyDuplicateBehavior.DENY_409.value,
                        ):
                            code = int(dup_beh)
                            await self.db.record_decision(
                                DecisionAction.DENY,
                                policy.endpoint_id,
                                policy="idempotency",
                                scope=scope_label,
                                waited_seconds=total_waited,
                                user_id=request.user_id,
                                ip=request.ip,
                                session_id=request.session_id,
                            )
                            return self._build_error_response(
                                status_code=code,
                                message=(
                                    f"Duplicate idempotent request rejected for endpoint "
                                    f"'{policy.endpoint_id}' at scope '{scope_label}'."
                                ),
                                policy_name="idempotency",
                                scope=scope_label,
                                endpoint_id=policy.endpoint_id,
                                retry_after=max(0.0, rec.expires_at - time.monotonic()),
                                waited_seconds=total_waited,
                                queued_before_deny=was_queued,
                            )

                        cached_resp = copy.deepcopy(rec.response or {})
                        act = DecisionAction.QUEUE if was_queued else DecisionAction.EXECUTE
                        cached_resp["gateway"] = {
                            "decision": act.value,
                            "policy": "idempotency",
                            "scope": scope_label,
                            "endpoint_id": policy.endpoint_id,
                            "idempotent_replayed": True,
                            "waited_seconds": round(total_waited, 4),
                        }
                        await self.db.record_decision(
                            act,
                            policy.endpoint_id,
                            policy="idempotency",
                            scope=scope_label,
                            waited_seconds=total_waited,
                            idempotent_replayed=True,
                            user_id=request.user_id,
                            ip=request.ip,
                            session_id=request.session_id,
                        )
                        return cached_resp

                    # state_str == "IN_FLIGHT"
                    inflight_beh = policy.idempotency.in_flight_behavior
                    if inflight_beh in (
                        IdempotencyInFlightBehavior.DENY_429.value,
                        IdempotencyInFlightBehavior.DENY_409.value,
                    ):
                        for prev_k in acquired_idem_keys:
                            await self.db.release_idempotency(prev_k)
                        code = int(inflight_beh)
                        await self.db.record_decision(
                            DecisionAction.DENY,
                            policy.endpoint_id,
                            policy="idempotency",
                            scope=scope_label,
                            user_id=request.user_id,
                            ip=request.ip,
                            session_id=request.session_id,
                        )
                        return self._build_error_response(
                            status_code=code,
                            message=(
                                f"Identical idempotent request is already in flight for "
                                f"'{policy.endpoint_id}' at scope '{scope_label}'."
                            ),
                            policy_name="idempotency",
                            scope=scope_label,
                            endpoint_id=policy.endpoint_id,
                            retry_after=1.0,
                        )

                    # Wait & retry for the in-flight execution to complete
                    was_queued = True
                    wait_start = time.monotonic()
                    try:
                        await asyncio.wait_for(
                            rec.event.wait(),
                            timeout=policy.idempotency.max_wait_seconds,
                        )
                    except asyncio.TimeoutError:
                        total_waited += time.monotonic() - wait_start
                        for prev_k in acquired_idem_keys:
                            await self.db.release_idempotency(prev_k)
                        await self.db.record_decision(
                            DecisionAction.DENY,
                            policy.endpoint_id,
                            policy="idempotency",
                            scope=scope_label,
                            waited_seconds=total_waited,
                            user_id=request.user_id,
                            ip=request.ip,
                            session_id=request.session_id,
                        )
                        return self._build_error_response(
                            status_code=429,
                            message=(
                                f"Timed out waiting ({policy.idempotency.max_wait_seconds}s) for "
                                f"in-flight idempotent request on '{policy.endpoint_id}'."
                            ),
                            policy_name="idempotency",
                            scope=scope_label,
                            endpoint_id=policy.endpoint_id,
                            retry_after=1.0,
                            waited_seconds=total_waited,
                            queued_before_deny=True,
                        )
                    total_waited += time.monotonic() - wait_start
                    # Loop around: either `rec` is now COMPLETED in DB, or it was released on error

        # Helper to release any acquired idempotency locks if rate-limiting denies the request
        async def _abort_idempotency() -> None:
            for k in acquired_idem_keys:
                await self.db.release_idempotency(k)

        try:
            # 2. Evaluate `rate_limiting` and `throttling` rules via `throttled-py`
            rule_pairs: List[Tuple[str, ScopeLimitRule]] = [
                ("rate_limiting", r) for r in policy.rate_limiting.active_rules(is_write)
            ] + [
                ("throttling", r) for r in policy.throttling.active_rules(is_write)
            ]

            deny_pairs = [p for p in rule_pairs if p[1].behavior == ExceedBehavior.DENY_429]
            queue_pairs = [
                p for p in rule_pairs if p[1].behavior == ExceedBehavior.WAIT_AND_RETRY
            ]

            tightest_state: Optional[RateLimitState] = None

            def _track_state(st: RateLimitState) -> None:
                nonlocal tightest_state
                if tightest_state is None or st.remaining < tightest_state.remaining:
                    tightest_state = st

            # Pre-peek all 429 rules so an already-exhausted secondary scope doesn't burn primary tokens
            for pol_name, rule in deny_pairs:
                limiter = self._get_limiter(pol_name, rule)
                scope_key = build_scope_key(
                    pol_name,
                    policy.endpoint_id,
                    rule.scope,
                    request,
                    param_names=rule.param_names,
                )
                peek_state = await limiter.peek(scope_key)
                if peek_state.remaining < rule.cost:
                    await _abort_idempotency()
                    await self.db.record_decision(
                        DecisionAction.DENY,
                        policy.endpoint_id,
                        policy=pol_name,
                        scope=rule.scope.value,
                        waited_seconds=total_waited,
                        user_id=request.user_id,
                        ip=request.ip,
                        session_id=request.session_id,
                    )
                    return self._build_error_response(
                        status_code=429,
                        message=(
                            f"Too Many Requests: {pol_name} limit exceeded for "
                            f"'{policy.endpoint_id}' at scope '{rule.scope.value}'."
                        ),
                        policy_name=pol_name,
                        scope=rule.scope.value,
                        endpoint_id=policy.endpoint_id,
                        state=peek_state,
                        retry_after=float(peek_state.retry_after or peek_state.reset_after),
                        waited_seconds=total_waited,
                        queued_before_deny=was_queued,
                    )

            # Deduct tokens from all 429-deny rules (non-blocking)
            for pol_name, rule in deny_pairs:
                limiter = self._get_limiter(pol_name, rule)
                scope_key = build_scope_key(
                    pol_name,
                    policy.endpoint_id,
                    rule.scope,
                    request,
                    param_names=rule.param_names,
                )
                res: RateLimitResult = await limiter.limit(scope_key, cost=rule.cost, timeout=-1)
                _track_state(res.state)
                if res.limited:
                    await _abort_idempotency()
                    await self.db.record_decision(
                        DecisionAction.DENY,
                        policy.endpoint_id,
                        policy=pol_name,
                        scope=rule.scope.value,
                        waited_seconds=total_waited,
                        user_id=request.user_id,
                        ip=request.ip,
                        session_id=request.session_id,
                    )
                    return self._build_error_response(
                        status_code=429,
                        message=(
                            f"Too Many Requests: {pol_name} limit exceeded for "
                            f"'{policy.endpoint_id}' at scope '{rule.scope.value}'."
                        ),
                        policy_name=pol_name,
                        scope=rule.scope.value,
                        endpoint_id=policy.endpoint_id,
                        state=res.state,
                        waited_seconds=total_waited,
                        queued_before_deny=was_queued,
                    )

            # Evaluate `wait_and_retry` (queueing) rules
            for pol_name, rule in queue_pairs:
                limiter = self._get_limiter(pol_name, rule)
                scope_key = build_scope_key(
                    pol_name,
                    policy.endpoint_id,
                    rule.scope,
                    request,
                    param_names=rule.param_names,
                )
                res = await limiter.limit(scope_key, cost=rule.cost, timeout=-1)
                if not res.limited:
                    _track_state(res.state)
                    continue

                # Immediate attempt was rate-limited -> enter gateway queue & wait-and-retry
                if rule.max_wait_seconds <= 0 or res.state.retry_after > rule.max_wait_seconds:
                    await _abort_idempotency()
                    await self.db.record_decision(
                        DecisionAction.DENY,
                        policy.endpoint_id,
                        policy=pol_name,
                        scope=rule.scope.value,
                        waited_seconds=total_waited,
                        user_id=request.user_id,
                        ip=request.ip,
                        session_id=request.session_id,
                    )
                    return self._build_error_response(
                        status_code=429,
                        message=(
                            f"Too Many Requests: {pol_name} retry_after ({res.state.retry_after}s) "
                            f"exceeds max_wait_seconds ({rule.max_wait_seconds}s) for "
                            f"'{policy.endpoint_id}' at scope '{rule.scope.value}'."
                        ),
                        policy_name=pol_name,
                        scope=rule.scope.value,
                        endpoint_id=policy.endpoint_id,
                        state=res.state,
                        waited_seconds=total_waited,
                        queued_before_deny=was_queued,
                    )

                entered = await self.db.try_enter_queue(scope_key, rule.max_queue_size)
                if not entered:
                    await _abort_idempotency()
                    await self.db.record_decision(
                        DecisionAction.DENY,
                        policy.endpoint_id,
                        policy=pol_name,
                        scope=rule.scope.value,
                        waited_seconds=total_waited,
                        user_id=request.user_id,
                        ip=request.ip,
                        session_id=request.session_id,
                    )
                    return self._build_error_response(
                        status_code=429,
                        message=(
                            f"Too Many Requests: gateway queue full (max_queue_size={rule.max_queue_size}) "
                            f"for '{policy.endpoint_id}' at scope '{rule.scope.value}'."
                        ),
                        policy_name=pol_name,
                        scope=rule.scope.value,
                        endpoint_id=policy.endpoint_id,
                        state=res.state,
                        waited_seconds=total_waited,
                        queued_before_deny=was_queued,
                    )

                was_queued = True
                wait_t0 = time.monotonic()
                try:
                    res = await limiter.limit(
                        scope_key,
                        cost=rule.cost,
                        timeout=rule.max_wait_seconds,
                    )
                finally:
                    total_waited += time.monotonic() - wait_t0
                    await self.db.leave_queue(scope_key)

                _track_state(res.state)
                if res.limited:
                    await _abort_idempotency()
                    await self.db.record_decision(
                        DecisionAction.DENY,
                        policy.endpoint_id,
                        policy=pol_name,
                        scope=rule.scope.value,
                        waited_seconds=total_waited,
                        user_id=request.user_id,
                        ip=request.ip,
                        session_id=request.session_id,
                    )
                    return self._build_error_response(
                        status_code=429,
                        message=(
                            f"Too Many Requests: {pol_name} still limited after waiting "
                            f"{total_waited:.2f}s for '{policy.endpoint_id}' at scope '{rule.scope.value}'."
                        ),
                        policy_name=pol_name,
                        scope=rule.scope.value,
                        endpoint_id=policy.endpoint_id,
                        state=res.state,
                        waited_seconds=total_waited,
                        queued_before_deny=True,
                    )

            # 3. Execute upstream handler
            self.db.in_flight_requests += 1
            try:
                resp = await handler()
            finally:
                self.db.in_flight_requests -= 1

            if isinstance(resp, dict):
                if tightest_state is not None:
                    hdrs_out = dict(resp.get("headers") or {})
                    hdrs_out.setdefault("X-RateLimit-Limit", str(tightest_state.limit))
                    hdrs_out.setdefault(
                        "X-RateLimit-Remaining", str(max(0, tightest_state.remaining))
                    )
                    hdrs_out.setdefault(
                        "X-RateLimit-Reset", str(round(float(tightest_state.reset_after), 3))
                    )
                    resp["headers"] = hdrs_out

                final_action = DecisionAction.QUEUE if was_queued else DecisionAction.EXECUTE
                resp["gateway"] = {
                    "decision": final_action.value,
                    "endpoint_id": policy.endpoint_id,
                    "waited_seconds": round(total_waited, 4),
                    "idempotent_replayed": False,
                }

                # Complete or release idempotency records
                should_cache = bool(resp.get("success", False)) or policy.idempotency.cache_errors
                if acquired_idem_keys:
                    if should_cache:
                        for idem_k in acquired_idem_keys:
                            await self.db.complete_idempotency(
                                idem_k,
                                resp,
                                policy.idempotency.ttl_seconds,
                            )
                    else:
                        await _abort_idempotency()

                await self.db.record_decision(
                    final_action,
                    policy.endpoint_id,
                    waited_seconds=total_waited,
                    idempotent_replayed=False,
                    user_id=request.user_id,
                    ip=request.ip,
                    session_id=request.session_id,
                )
            else:
                await _abort_idempotency()

            return resp

        except Exception:
            await _abort_idempotency()
            raise
