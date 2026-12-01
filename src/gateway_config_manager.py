"""
Gateway Configuration Manager (`gateway_config_manager.py`).

Defines per-endpoint and per-tool `throttling`, `rate_limiting`, and `idempotency`
strategies for endpoints called by the MCP server.

Supported scopes (granularities):
1. `endpoint`                       - Global per endpoint / tool
2. `endpoint*user_id`               - Per endpoint x user_id
3. `endpoint*ip`                    - Per endpoint x client IP
4. `endpoint*session_level`         - Per endpoint x MCP/HTTP session_id
5. `endpoint*user_id*input_param`   - Per endpoint x user_id x input_param (for write/action queries)

Throttling and rate limiting quotas and algorithms are built for `throttled-py`
(`fixed_window`, `sliding_window`, `token_bucket`, `leaking_bucket`, `gcra`), with
configurable overflow behavior:
- `"429"` (`ExceedBehavior.DENY_429`): Immediately reject with HTTP 429 Too Many Requests.
- `"wait_and_retry"` (`ExceedBehavior.WAIT_AND_RETRY`): Queue, wait, and retry within
  `max_wait_seconds` before falling back to 429 if still rate-limited.

Strategies can be declared:
1. Inline on each tool definition (like `annotations`, via `throttling`, `rate_limiting`,
   and `idempotency` blocks at tool level or inside `annotations`).
2. Separately in a standalone gateway config file/dict (`defaults`, `tools`, `endpoints`),
   which merges with and can override tool-level definitions.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import timedelta
from enum import Enum
import json
import logging
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union
from urllib.parse import urlparse

from throttled import Quota, RateLimiterType, per_duration

try:
    import yaml
except ImportError:
    yaml = None

logger = logging.getLogger("secure-mcp.gateway_config")


class StrategyScope(str, Enum):
    """Granularity levels at which gateway policies are evaluated."""

    ENDPOINT = "endpoint"
    ENDPOINT_USER = "endpoint*user_id"
    ENDPOINT_IP = "endpoint*ip"
    ENDPOINT_SESSION = "endpoint*session_level"
    ENDPOINT_USER_PARAM = "endpoint*user_id*input_param"


SCOPE_ALIASES: Dict[str, StrategyScope] = {
    "endpoint": StrategyScope.ENDPOINT,
    "endpoint_level": StrategyScope.ENDPOINT,
    "endpoint*level": StrategyScope.ENDPOINT,
    "global": StrategyScope.ENDPOINT,
    "tool": StrategyScope.ENDPOINT,
    "endpoint*user_id": StrategyScope.ENDPOINT_USER,
    "endpoint_user_id": StrategyScope.ENDPOINT_USER,
    "endpoint*user": StrategyScope.ENDPOINT_USER,
    "endpoint_user": StrategyScope.ENDPOINT_USER,
    "user_id": StrategyScope.ENDPOINT_USER,
    "user": StrategyScope.ENDPOINT_USER,
    "endpoint*ip": StrategyScope.ENDPOINT_IP,
    "endpoint_ip": StrategyScope.ENDPOINT_IP,
    "endpoint*client_ip": StrategyScope.ENDPOINT_IP,
    "ip": StrategyScope.ENDPOINT_IP,
    "client_ip": StrategyScope.ENDPOINT_IP,
    "endpoint*session_level": StrategyScope.ENDPOINT_SESSION,
    "endpoint_session_level": StrategyScope.ENDPOINT_SESSION,
    "endpoint*session": StrategyScope.ENDPOINT_SESSION,
    "endpoint_session": StrategyScope.ENDPOINT_SESSION,
    "endpoint*session_id": StrategyScope.ENDPOINT_SESSION,
    "endpoint_session_id": StrategyScope.ENDPOINT_SESSION,
    "session_level": StrategyScope.ENDPOINT_SESSION,
    "session": StrategyScope.ENDPOINT_SESSION,
    "session_id": StrategyScope.ENDPOINT_SESSION,
    "endpoint*user_id*input_param": StrategyScope.ENDPOINT_USER_PARAM,
    "enpoint*user_id*input_param": StrategyScope.ENDPOINT_USER_PARAM,
    "endpoint_user_id_input_param": StrategyScope.ENDPOINT_USER_PARAM,
    "enpoint_user_id_input_param": StrategyScope.ENDPOINT_USER_PARAM,
    "endpoint*user*input_param": StrategyScope.ENDPOINT_USER_PARAM,
    "endpoint_user_param": StrategyScope.ENDPOINT_USER_PARAM,
    "user_param": StrategyScope.ENDPOINT_USER_PARAM,
    "input_param": StrategyScope.ENDPOINT_USER_PARAM,
}

# Ordered from coarsest/fastest to finest so broad caps protect shared resources
SCOPE_EVALUATION_ORDER: Tuple[StrategyScope, ...] = (
    StrategyScope.ENDPOINT,
    StrategyScope.ENDPOINT_IP,
    StrategyScope.ENDPOINT_SESSION,
    StrategyScope.ENDPOINT_USER,
    StrategyScope.ENDPOINT_USER_PARAM,
)


class ExceedBehavior(str, Enum):
    """Behavior when the number of queries in the time window is exceeded."""

    DENY_429 = "429"
    WAIT_AND_RETRY = "wait_and_retry"


class IdempotencyDuplicateBehavior(str, Enum):
    """Behavior when a duplicate idempotent request is detected."""

    RETURN_CACHED = "return_cached"
    DENY_429 = "429"
    DENY_409 = "409"


class IdempotencyInFlightBehavior(str, Enum):
    """Behavior when an identical idempotent request is currently executing."""

    WAIT = "wait_and_retry"
    DENY_429 = "429"
    DENY_409 = "409"


ALGORITHM_ALIASES: Dict[str, str] = {
    "fixed_window": RateLimiterType.FIXED_WINDOW.value,
    "fixed-window": RateLimiterType.FIXED_WINDOW.value,
    "fixed": RateLimiterType.FIXED_WINDOW.value,
    "sliding_window": RateLimiterType.SLIDING_WINDOW.value,
    "sliding-window": RateLimiterType.SLIDING_WINDOW.value,
    "sliding": RateLimiterType.SLIDING_WINDOW.value,
    "token_bucket": RateLimiterType.TOKEN_BUCKET.value,
    "token-bucket": RateLimiterType.TOKEN_BUCKET.value,
    "token": RateLimiterType.TOKEN_BUCKET.value,
    "leaking_bucket": RateLimiterType.LEAKING_BUCKET.value,
    "leaking-bucket": RateLimiterType.LEAKING_BUCKET.value,
    "leaky_bucket": RateLimiterType.LEAKING_BUCKET.value,
    "leaky-bucket": RateLimiterType.LEAKING_BUCKET.value,
    "gcra": RateLimiterType.GCRA.value,
}

WRITE_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_WINDOW_UNIT_SECONDS: Dict[str, float] = {
    "ms": 0.001,
    "millisecond": 0.001,
    "milliseconds": 0.001,
    "s": 1.0,
    "sec": 1.0,
    "secs": 1.0,
    "second": 1.0,
    "seconds": 1.0,
    "m": 60.0,
    "min": 60.0,
    "mins": 60.0,
    "minute": 60.0,
    "minutes": 60.0,
    "h": 3600.0,
    "hr": 3600.0,
    "hrs": 3600.0,
    "hour": 3600.0,
    "hours": 3600.0,
    "d": 86400.0,
    "day": 86400.0,
    "days": 86400.0,
    "w": 604800.0,
    "week": 604800.0,
    "weeks": 604800.0,
}


def normalize_scope(raw: Union[str, StrategyScope]) -> StrategyScope:
    """Normalizes a scope string or alias into a canonical `StrategyScope`."""
    if isinstance(raw, StrategyScope):
        return raw
    cleaned = str(raw).strip().lower().replace(" ", "")
    if cleaned in SCOPE_ALIASES:
        return SCOPE_ALIASES[cleaned]
    raise ValueError(
        f"Unsupported strategy scope '{raw}'. Expected one of "
        f"{[s.value for s in StrategyScope]}."
    )


def normalize_behavior(
    raw: Optional[Union[str, int, ExceedBehavior]],
    default: ExceedBehavior = ExceedBehavior.DENY_429,
) -> ExceedBehavior:
    """Normalizes an exceed behavior value into `ExceedBehavior`."""
    if raw is None:
        return default
    if isinstance(raw, ExceedBehavior):
        return raw
    val = str(raw).strip().lower().replace("-", "_").replace(" ", "_")
    if val in ("429", "deny", "error", "reject", "send_429", "fail", "immediate", "drop"):
        return ExceedBehavior.DENY_429
    if val in (
        "wait_and_retry",
        "wait",
        "retry",
        "queue",
        "queued",
        "wait_retry",
        "block",
    ):
        return ExceedBehavior.WAIT_AND_RETRY
    raise ValueError(
        f"Unsupported exceed behavior '{raw}'. Expected '429' ('deny') or 'wait_and_retry' ('queue')."
    )


def normalize_algorithm(raw: Optional[str], default: str) -> str:
    """Normalizes a `throttled-py` rate limiter algorithm name."""
    if not raw:
        return default
    cleaned = str(raw).strip().lower()
    if cleaned in ALGORITHM_ALIASES:
        return ALGORITHM_ALIASES[cleaned]
    raise ValueError(
        f"Unsupported rate limiter algorithm '{raw}'. "
        f"Expected one of {sorted(set(ALGORITHM_ALIASES.values()))}."
    )


def parse_window_seconds(raw: Any) -> Optional[float]:
    """Parses a window specification (e.g. `60`, `'10s'`, `'5m'`, `'1h'`, `'m'`) into seconds."""
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        if float(raw) <= 0:
            raise ValueError(f"Window duration must be positive, got {raw}.")
        return float(raw)
    text = str(raw).strip().lower()
    if not text:
        return None
    if text in _WINDOW_UNIT_SECONDS:
        return _WINDOW_UNIT_SECONDS[text]
    match = re.fullmatch(r"([0-9]*\.?[0-9]+)\s*([a-z]*)", text)
    if not match:
        raise ValueError(f"Invalid time window '{raw}'. Examples: 60, '10s', '1m', '1h'.")
    amount = float(match.group(1))
    unit = match.group(2) or "s"
    if unit not in _WINDOW_UNIT_SECONDS:
        raise ValueError(f"Unsupported time unit '{unit}' in window '{raw}'.")
    if amount <= 0:
        raise ValueError(f"Window duration must be positive, got '{raw}'.")
    return amount * _WINDOW_UNIT_SECONDS[unit]


def _url_pattern_to_regex(pattern: str) -> re.Pattern[str]:
    """Compiles a URL or path template (`{id}`, `{{id}}`, or `*`) into a regex."""
    trimmed = pattern.strip()
    # Replace {{param}}, {param}, and * placeholders with tokens before re.escape
    tokenized = re.sub(r"\{+[^{}]+\}+", "__MCP_PARAM__", trimmed)
    tokenized = tokenized.replace("*", "__MCP_WILDCARD__")
    escaped = re.escape(tokenized)
    escaped = escaped.replace("__MCP_PARAM__", r"[^/?#]+")
    escaped = escaped.replace("__MCP_WILDCARD__", r".*")
    return re.compile(rf"^{escaped}/?$", re.IGNORECASE)


def canonicalize_endpoint_id(
    method: str,
    url: str,
    tool_name: Optional[str] = None,
    url_template: Optional[str] = None,
) -> str:
    """Builds a stable canonical endpoint identifier."""
    norm_method = (method or "GET").strip().upper()
    if tool_name:
        return f"tool:{tool_name.strip()}"
    target = (url_template or url or "/").strip()
    # Normalize multi-braces {{param}} -> {param} so templates match consistently
    target = re.sub(r"\{+([^{}]+)\}+", r"{\1}", target)
    if target.startswith(("http://", "https://")):
        parsed = urlparse(target)
        norm_url = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path.rstrip('/') or '/'}"
    else:
        norm_url = "/" + target.lstrip("/").rstrip("/") if target != "/" else "/"
    return f"{norm_method} {norm_url}"


@dataclass
class ScopeLimitRule:
    """Configuration for a single `throttling` or `rate_limiting` rule at a specific scope."""

    scope: StrategyScope
    enabled: bool = True
    quota: Optional[str] = None
    limit: Optional[int] = None
    window_seconds: Optional[float] = None
    burst: Optional[int] = None
    algorithm: str = RateLimiterType.TOKEN_BUCKET.value
    behavior: ExceedBehavior = ExceedBehavior.DENY_429
    max_wait_seconds: float = 10.0
    max_queue_size: int = 100
    cost: int = 1
    param_names: Optional[List[str]] = None
    write_only: bool = False

    def __post_init__(self) -> None:
        self.scope = normalize_scope(self.scope)
        self.behavior = normalize_behavior(self.behavior)
        self.algorithm = normalize_algorithm(self.algorithm, RateLimiterType.TOKEN_BUCKET.value)
        if not self.quota and (self.limit is None or self.limit <= 0):
            raise ValueError(
                f"Scope rule '{self.scope.value}' requires either a valid 'quota' string "
                f"(e.g. '10/m') or a positive 'limit' (got quota={self.quota!r}, limit={self.limit!r})."
            )
        if not self.quota and self.window_seconds is None:
            self.window_seconds = 60.0
        if self.cost <= 0:
            raise ValueError(f"Rule 'cost' must be >= 1, got {self.cost}.")
        if self.max_wait_seconds < 0:
            raise ValueError(f"Rule 'max_wait_seconds' must be >= 0, got {self.max_wait_seconds}.")
        if self.max_queue_size < 0:
            raise ValueError(f"Rule 'max_queue_size' must be >= 0, got {self.max_queue_size}.")

    def build_throttled_quota(self) -> Union[str, Quota]:
        """Builds a `throttled-py` quota string or `Quota` instance."""
        if self.quota:
            q_str = self.quota.strip()
            if self.burst is not None and "burst" not in q_str.lower():
                return f"{q_str} burst {int(self.burst)}"
            return q_str

        assert self.limit is not None
        win_sec = self.window_seconds if self.window_seconds is not None else 60.0
        if win_sec < 1.0:
            # throttled-py Quota uses integer period_sec >= 1; scale sub-second windows proportionally
            scaled_limit = max(1, int(round(self.limit / win_sec)))
            eff_burst = (
                int(self.burst)
                if (self.burst is not None and self.burst > 0)
                else int(self.limit)
            )
            return per_duration(timedelta(seconds=1), limit=scaled_limit, burst=eff_burst)

        period_int = max(1, int(round(win_sec)))
        eff_burst_opt = int(self.burst) if (self.burst is not None and self.burst > 0) else None
        return per_duration(timedelta(seconds=period_int), limit=int(self.limit), burst=eff_burst_opt)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "scope": self.scope.value,
            "enabled": self.enabled,
            "algorithm": self.algorithm,
            "behavior": self.behavior.value,
            "max_wait_seconds": self.max_wait_seconds,
            "max_queue_size": self.max_queue_size,
            "cost": self.cost,
            "write_only": self.write_only,
        }
        if self.quota is not None:
            out["quota"] = self.quota
        if self.limit is not None:
            out["limit"] = self.limit
        if self.window_seconds is not None:
            out["window_seconds"] = self.window_seconds
        if self.burst is not None:
            out["burst"] = self.burst
        if self.param_names is not None:
            out["param_names"] = list(self.param_names)
        return out


@dataclass
class PolicySectionConfig:
    """Configuration block for either `throttling` or `rate_limiting` on an endpoint/tool."""

    enabled: bool = False
    default_algorithm: str = RateLimiterType.TOKEN_BUCKET.value
    default_behavior: ExceedBehavior = ExceedBehavior.DENY_429
    default_max_wait_seconds: float = 10.0
    default_max_queue_size: int = 100
    rules: Dict[StrategyScope, ScopeLimitRule] = field(default_factory=dict)

    def active_rules(self, is_write_action: bool) -> List[ScopeLimitRule]:
        """Returns enabled rules in deterministic evaluation order for the request type."""
        if not self.enabled:
            return []
        ordered: List[ScopeLimitRule] = []
        for scope in SCOPE_EVALUATION_ORDER:
            rule = self.rules.get(scope)
            if rule is None or not rule.enabled:
                continue
            if rule.write_only and not is_write_action:
                continue
            ordered.append(rule)
        return ordered

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "algorithm": self.default_algorithm,
            "behavior": self.default_behavior.value,
            "max_wait_seconds": self.default_max_wait_seconds,
            "max_queue_size": self.default_max_queue_size,
            "scopes": {scope.value: rule.to_dict() for scope, rule in self.rules.items()},
        }


@dataclass
class IdempotencyConfig:
    """Configuration block for `idempotency` on an endpoint/tool."""

    enabled: bool = False
    ttl_seconds: float = 300.0
    scopes: List[StrategyScope] = field(
        default_factory=lambda: [StrategyScope.ENDPOINT_USER_PARAM]
    )
    param_names: Optional[List[str]] = None
    write_only: bool = True
    methods: Optional[List[str]] = None
    duplicate_behavior: str = IdempotencyDuplicateBehavior.RETURN_CACHED.value
    in_flight_behavior: str = IdempotencyInFlightBehavior.WAIT.value
    max_wait_seconds: float = 15.0
    cache_errors: bool = False

    def applies_to(self, method: str, is_write_action: bool) -> bool:
        """Checks whether idempotency enforcement applies to this HTTP method / action."""
        if not self.enabled:
            return False
        norm_method = (method or "GET").upper()
        if self.methods is not None:
            return norm_method in {m.upper() for m in self.methods}
        if self.write_only:
            return is_write_action
        return True

    def active_scopes(self, is_write_action: bool) -> List[StrategyScope]:
        """Returns applicable idempotency scopes."""
        out: List[StrategyScope] = []
        for scope in self.scopes:
            if scope == StrategyScope.ENDPOINT_USER_PARAM and self.write_only and not is_write_action:
                continue
            out.append(scope)
        return out

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "enabled": self.enabled,
            "ttl_seconds": self.ttl_seconds,
            "scopes": [s.value for s in self.scopes],
            "write_only": self.write_only,
            "duplicate_behavior": self.duplicate_behavior,
            "in_flight_behavior": self.in_flight_behavior,
            "max_wait_seconds": self.max_wait_seconds,
            "cache_errors": self.cache_errors,
        }
        if self.param_names is not None:
            out["param_names"] = list(self.param_names)
        if self.methods is not None:
            out["methods"] = list(self.methods)
        return out


@dataclass
class EndpointGatewayPolicy:
    """Resolved gateway policy (throttling + rate_limiting + idempotency) for an endpoint."""

    endpoint_id: str
    tool_name: Optional[str] = None
    method: Optional[str] = None
    url_pattern: Optional[str] = None
    is_write_action: Optional[bool] = None
    throttling: PolicySectionConfig = field(
        default_factory=lambda: PolicySectionConfig(
            enabled=False,
            default_algorithm=RateLimiterType.TOKEN_BUCKET.value,
            default_behavior=ExceedBehavior.WAIT_AND_RETRY,
        )
    )
    rate_limiting: PolicySectionConfig = field(
        default_factory=lambda: PolicySectionConfig(
            enabled=False,
            default_algorithm=RateLimiterType.SLIDING_WINDOW.value,
            default_behavior=ExceedBehavior.DENY_429,
        )
    )
    idempotency: IdempotencyConfig = field(default_factory=IdempotencyConfig)

    def has_active_policies(self, method: str, is_write_action: bool) -> bool:
        return bool(
            self.throttling.active_rules(is_write_action)
            or self.rate_limiting.active_rules(is_write_action)
            or self.idempotency.applies_to(method, is_write_action)
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "endpoint_id": self.endpoint_id,
            "throttling": self.throttling.to_dict(),
            "rate_limiting": self.rate_limiting.to_dict(),
            "idempotency": self.idempotency.to_dict(),
        }
        if self.tool_name:
            out["tool_name"] = self.tool_name
        if self.method:
            out["method"] = self.method
        if self.url_pattern:
            out["url_pattern"] = self.url_pattern
        if self.is_write_action is not None:
            out["is_write_action"] = self.is_write_action
        return out


# ---------------------------------------------------------------------------
# Parsing & Merging Helpers
# ---------------------------------------------------------------------------


def _parse_param_names(raw: Any) -> Optional[List[str]]:
    if raw is None or raw == "*" or raw == "all":
        return None
    if isinstance(raw, str):
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        return parts or None
    if isinstance(raw, (list, tuple, set)):
        parts = [str(p).strip() for p in raw if str(p).strip()]
        return parts or None
    return None


def _parse_single_scope_rule(
    scope: StrategyScope,
    raw_rule: Union[str, int, Dict[str, Any]],
    *,
    default_algorithm: str,
    default_behavior: ExceedBehavior,
    default_max_wait_seconds: float,
    default_max_queue_size: int,
    default_param_names: Optional[List[str]] = None,
) -> Optional[ScopeLimitRule]:
    """Parses a scope rule from a string quota ('10/m'), integer limit, or dict."""
    if raw_rule is False or raw_rule is None:
        return None
    if isinstance(raw_rule, str):
        return ScopeLimitRule(
            scope=scope,
            enabled=True,
            quota=raw_rule,
            algorithm=default_algorithm,
            behavior=default_behavior,
            max_wait_seconds=default_max_wait_seconds,
            max_queue_size=default_max_queue_size,
            param_names=default_param_names,
            write_only=(scope == StrategyScope.ENDPOINT_USER_PARAM),
        )
    if isinstance(raw_rule, int):
        return ScopeLimitRule(
            scope=scope,
            enabled=True,
            limit=raw_rule,
            window_seconds=60.0,
            algorithm=default_algorithm,
            behavior=default_behavior,
            max_wait_seconds=default_max_wait_seconds,
            max_queue_size=default_max_queue_size,
            param_names=default_param_names,
            write_only=(scope == StrategyScope.ENDPOINT_USER_PARAM),
        )
    if not isinstance(raw_rule, dict):
        raise ValueError(f"Invalid rule format for scope '{scope.value}': {raw_rule!r}")

    enabled = bool(raw_rule.get("enabled", True))
    quota = raw_rule.get("quota") or raw_rule.get("rate")
    limit = (
        raw_rule.get("limit")
        if raw_rule.get("limit") is not None
        else (
            raw_rule.get("max_requests")
            if raw_rule.get("max_requests") is not None
            else raw_rule.get("requests")
        )
    )
    if limit is not None:
        limit = int(limit)

    raw_window = (
        raw_rule.get("window_seconds")
        if raw_rule.get("window_seconds") is not None
        else (
            raw_rule.get("window")
            if raw_rule.get("window") is not None
            else raw_rule.get("period")
        )
    )
    window_seconds = parse_window_seconds(raw_window)
    burst = int(raw_rule["burst"]) if raw_rule.get("burst") is not None else None
    algorithm = normalize_algorithm(
        raw_rule.get("algorithm") or raw_rule.get("using") or raw_rule.get("strategy"),
        default_algorithm,
    )
    behavior = normalize_behavior(
        raw_rule.get("behavior")
        or raw_rule.get("on_limit")
        or raw_rule.get("exceed_behavior")
        or raw_rule.get("action"),
        default=default_behavior,
    )
    max_wait_seconds = float(
        raw_rule.get("max_wait_seconds")
        if raw_rule.get("max_wait_seconds") is not None
        else (
            raw_rule.get("timeout")
            if raw_rule.get("timeout") is not None
            else default_max_wait_seconds
        )
    )
    max_queue_size = int(
        raw_rule.get("max_queue_size")
        if raw_rule.get("max_queue_size") is not None
        else default_max_queue_size
    )
    cost = int(raw_rule.get("cost", 1))
    param_names = _parse_param_names(
        raw_rule.get("param_names")
        or raw_rule.get("input_params")
        or raw_rule.get("input_param")
        or raw_rule.get("params")
    ) or default_param_names

    if "write_only" in raw_rule:
        write_only = bool(raw_rule["write_only"])
    elif raw_rule.get("apply_to_readonly") is True:
        write_only = False
    else:
        write_only = scope == StrategyScope.ENDPOINT_USER_PARAM

    if not enabled and not quota and limit is None:
        return None

    return ScopeLimitRule(
        scope=scope,
        enabled=enabled,
        quota=str(quota) if quota else None,
        limit=limit,
        window_seconds=window_seconds,
        burst=burst,
        algorithm=algorithm,
        behavior=behavior,
        max_wait_seconds=max_wait_seconds,
        max_queue_size=max_queue_size,
        cost=cost,
        param_names=param_names,
        write_only=write_only,
    )


def parse_policy_section(
    raw: Any,
    *,
    fallback_algorithm: str,
    fallback_behavior: ExceedBehavior,
) -> PolicySectionConfig:
    """Parses a `throttling` or `rate_limiting` configuration block."""
    if raw is None or raw is False:
        return PolicySectionConfig(
            enabled=False,
            default_algorithm=fallback_algorithm,
            default_behavior=fallback_behavior,
        )
    if isinstance(raw, PolicySectionConfig):
        return copy.deepcopy(raw)
    if isinstance(raw, str):
        # Shorthand string e.g. "10/s" -> applies at endpoint scope
        rule = ScopeLimitRule(
            scope=StrategyScope.ENDPOINT,
            enabled=True,
            quota=raw,
            algorithm=fallback_algorithm,
            behavior=fallback_behavior,
        )
        return PolicySectionConfig(
            enabled=True,
            default_algorithm=fallback_algorithm,
            default_behavior=fallback_behavior,
            rules={StrategyScope.ENDPOINT: rule},
        )
    if not isinstance(raw, dict):
        raise ValueError(f"Expected dict, quota string, or bool for policy section, got {type(raw)}")

    default_alg = normalize_algorithm(
        raw.get("algorithm") or raw.get("using") or raw.get("strategy"),
        fallback_algorithm,
    )
    default_beh = normalize_behavior(
        raw.get("behavior")
        or raw.get("on_limit")
        or raw.get("exceed_behavior")
        or raw.get("action"),
        default=fallback_behavior,
    )
    default_wait = float(
        raw.get("max_wait_seconds")
        if raw.get("max_wait_seconds") is not None
        else (raw.get("timeout") if raw.get("timeout") is not None else 10.0)
    )
    default_queue = int(raw.get("max_queue_size", 100))
    section_param_names = _parse_param_names(
        raw.get("param_names") or raw.get("input_params") or raw.get("input_param")
    )

    rules: Dict[StrategyScope, ScopeLimitRule] = {}

    # 1. Explicit `scopes` or `rules` dictionary/list
    scopes_block = raw.get("scopes") if "scopes" in raw else raw.get("rules")
    if isinstance(scopes_block, dict):
        for raw_scope_key, raw_rule_val in scopes_block.items():
            scope = normalize_scope(raw_scope_key)
            parsed_rule = _parse_single_scope_rule(
                scope,
                raw_rule_val,
                default_algorithm=default_alg,
                default_behavior=default_beh,
                default_max_wait_seconds=default_wait,
                default_max_queue_size=default_queue,
                default_param_names=section_param_names,
            )
            if parsed_rule is not None:
                rules[scope] = parsed_rule
    elif isinstance(scopes_block, list):
        for item in scopes_block:
            if not isinstance(item, dict) or "scope" not in item:
                raise ValueError(f"List-formatted scope rules must be dicts with 'scope': {item!r}")
            scope = normalize_scope(item["scope"])
            parsed_rule = _parse_single_scope_rule(
                scope,
                item,
                default_algorithm=default_alg,
                default_behavior=default_beh,
                default_max_wait_seconds=default_wait,
                default_max_queue_size=default_queue,
                default_param_names=section_param_names,
            )
            if parsed_rule is not None:
                rules[scope] = parsed_rule

    # 2. Direct scope keys placed directly at top-level of `throttling` / `rate_limiting`
    for k, v in raw.items():
        norm_k = str(k).strip().lower().replace(" ", "")
        if norm_k in SCOPE_ALIASES and k not in ("scope",):
            scope = SCOPE_ALIASES[norm_k]
            parsed_rule = _parse_single_scope_rule(
                scope,
                v,
                default_algorithm=default_alg,
                default_behavior=default_beh,
                default_max_wait_seconds=default_wait,
                default_max_queue_size=default_queue,
                default_param_names=section_param_names,
            )
            if parsed_rule is not None:
                rules[scope] = parsed_rule

    # 3. Single flat rule at top-level (e.g. {"scope": "endpoint*user_id", "quota": "10/m", ...}
    #    or {"quota": "10/m"} without explicit scope -> defaults to `endpoint`)
    has_top_quota = any(
        raw.get(field_name) is not None
        for field_name in ("quota", "rate", "limit", "max_requests", "requests")
    )
    if has_top_quota:
        raw_target_scopes = raw.get("scope")
        if isinstance(raw_target_scopes, list):
            target_scopes = [normalize_scope(s) for s in raw_target_scopes]
        elif raw_target_scopes is not None:
            target_scopes = [normalize_scope(raw_target_scopes)]
        elif not rules:
            target_scopes = [StrategyScope.ENDPOINT]
        else:
            target_scopes = []

        for target_scope in target_scopes:
            parsed_rule = _parse_single_scope_rule(
                target_scope,
                raw,
                default_algorithm=default_alg,
                default_behavior=default_beh,
                default_max_wait_seconds=default_wait,
                default_max_queue_size=default_queue,
                default_param_names=section_param_names,
            )
            if parsed_rule is not None:
                rules[target_scope] = parsed_rule

    enabled = bool(raw["enabled"]) if "enabled" in raw else bool(rules)
    return PolicySectionConfig(
        enabled=enabled,
        default_algorithm=default_alg,
        default_behavior=default_beh,
        default_max_wait_seconds=default_wait,
        default_max_queue_size=default_queue,
        rules=rules,
    )


def parse_idempotency_config(raw: Any) -> IdempotencyConfig:
    """Parses an `idempotency` configuration block."""
    if raw is None or raw is False:
        return IdempotencyConfig(enabled=False)
    if isinstance(raw, IdempotencyConfig):
        return copy.deepcopy(raw)
    if raw is True:
        return IdempotencyConfig(
            enabled=True,
            scopes=[StrategyScope.ENDPOINT_USER_PARAM],
            write_only=True,
        )
    if not isinstance(raw, dict):
        raise ValueError(f"Expected bool or dict for 'idempotency', got {type(raw)}")

    enabled = bool(raw.get("enabled", True))
    ttl_raw = (
        raw.get("ttl_seconds")
        if raw.get("ttl_seconds") is not None
        else (raw.get("ttl") if raw.get("ttl") is not None else raw.get("window_seconds"))
    )
    ttl_seconds = parse_window_seconds(ttl_raw) if ttl_raw is not None else 300.0
    assert ttl_seconds is not None

    raw_scopes = raw.get("scopes") if "scopes" in raw else raw.get("scope")
    scopes: List[StrategyScope] = []
    param_names = _parse_param_names(
        raw.get("param_names")
        or raw.get("input_params")
        or raw.get("input_param")
        or raw.get("params")
    )

    if isinstance(raw_scopes, dict):
        for sk, sv in raw_scopes.items():
            if sv is False:
                continue
            sc = normalize_scope(sk)
            scopes.append(sc)
            if isinstance(sv, dict) and param_names is None:
                param_names = _parse_param_names(
                    sv.get("param_names") or sv.get("input_params") or sv.get("input_param")
                )
    elif isinstance(raw_scopes, (list, tuple, set)):
        scopes = [normalize_scope(s) for s in raw_scopes]
    elif isinstance(raw_scopes, str):
        scopes = [normalize_scope(raw_scopes)]
    else:
        # Check for direct scope keys on the idempotency dict
        for k, v in raw.items():
            norm_k = str(k).strip().lower().replace(" ", "")
            if norm_k in SCOPE_ALIASES and v is not False:
                scopes.append(SCOPE_ALIASES[norm_k])
                if isinstance(v, dict) and param_names is None:
                    param_names = _parse_param_names(
                        v.get("param_names") or v.get("input_params") or v.get("input_param")
                    )

    if not scopes:
        scopes = [StrategyScope.ENDPOINT_USER_PARAM]

    if "write_only" in raw:
        write_only = bool(raw["write_only"])
    elif raw.get("apply_to_readonly") is True:
        write_only = False
    else:
        write_only = True

    methods = (
        [str(m).upper() for m in raw["methods"]]
        if isinstance(raw.get("methods"), (list, tuple, set))
        else None
    )

    dup_raw = str(
        raw.get("duplicate_behavior")
        or raw.get("on_duplicate")
        or raw.get("behavior")
        or "return_cached"
    ).strip().lower()
    if dup_raw in ("return_cached", "replay", "cache", "cached"):
        dup_beh = IdempotencyDuplicateBehavior.RETURN_CACHED.value
    elif dup_raw in ("409", "conflict"):
        dup_beh = IdempotencyDuplicateBehavior.DENY_409.value
    elif dup_raw in ("429", "deny", "reject", "error"):
        dup_beh = IdempotencyDuplicateBehavior.DENY_429.value
    else:
        raise ValueError(f"Unsupported idempotency duplicate_behavior '{dup_raw}'.")

    inflight_raw = str(
        raw.get("in_flight_behavior") or raw.get("on_in_flight") or "wait_and_retry"
    ).strip().lower()
    if inflight_raw in ("wait_and_retry", "wait", "queue", "retry"):
        inflight_beh = IdempotencyInFlightBehavior.WAIT.value
    elif inflight_raw in ("409", "conflict"):
        inflight_beh = IdempotencyInFlightBehavior.DENY_409.value
    elif inflight_raw in ("429", "deny", "reject", "error"):
        inflight_beh = IdempotencyInFlightBehavior.DENY_429.value
    else:
        raise ValueError(f"Unsupported idempotency in_flight_behavior '{inflight_raw}'.")

    max_wait_seconds = float(
        raw.get("max_wait_seconds")
        if raw.get("max_wait_seconds") is not None
        else (raw.get("timeout") if raw.get("timeout") is not None else 15.0)
    )
    cache_errors = bool(raw.get("cache_errors", False))

    return IdempotencyConfig(
        enabled=enabled,
        ttl_seconds=ttl_seconds,
        scopes=scopes,
        param_names=param_names,
        write_only=write_only,
        methods=methods,
        duplicate_behavior=dup_beh,
        in_flight_behavior=inflight_beh,
        max_wait_seconds=max_wait_seconds,
        cache_errors=cache_errors,
    )


def merge_policy_sections(
    base: PolicySectionConfig,
    override: Optional[PolicySectionConfig],
) -> PolicySectionConfig:
    """Merges an override `PolicySectionConfig` onto `base` at per-scope granularity."""
    if override is None:
        return copy.deepcopy(base)
    if not override.enabled and not override.rules:
        # Explicit disable (`{"enabled": false}` with no rules) overrides an enabled base
        return copy.deepcopy(base) if not base.enabled else PolicySectionConfig(
            enabled=False,
            default_algorithm=override.default_algorithm,
            default_behavior=override.default_behavior,
            default_max_wait_seconds=override.default_max_wait_seconds,
            default_max_queue_size=override.default_max_queue_size,
            rules={},
        )

    merged_rules = copy.deepcopy(base.rules)
    for scope, rule in override.rules.items():
        merged_rules[scope] = copy.deepcopy(rule)

    return PolicySectionConfig(
        enabled=override.enabled or base.enabled,
        default_algorithm=override.default_algorithm or base.default_algorithm,
        default_behavior=override.default_behavior or base.default_behavior,
        default_max_wait_seconds=override.default_max_wait_seconds,
        default_max_queue_size=override.default_max_queue_size,
        rules=merged_rules,
    )


@dataclass
class _UrlPatternEntry:
    method: Optional[str]
    url_pattern: str
    regex: re.Pattern[str]
    path_regex: Optional[re.Pattern[str]]
    policy: EndpointGatewayPolicy
    explicit_sections: Tuple[bool, bool, bool]  # (has_throttling, has_rate_limiting, has_idempotency)


class GatewayConfigManager:
    """
    Central configuration manager for MCP endpoint `throttling`, `rate_limiting`,
    and `idempotency` strategies.

    Supports:
    - Tool-level definitions (`throttling`, `rate_limiting`, `idempotency` blocks on tools
      loaded from JSON files like `currency_convertor.json` or `ToolRegistry`).
    - Separated gateway configuration files (JSON/YAML) or dictionaries (`defaults`,
      `tools`, `endpoints`), allowing clean separation of traffic policies from tool definitions.
    - Programmatic rule registration and dynamic runtime resolution.
    """

    def __init__(
        self,
        config: Optional[Union[str, os.PathLike, Dict[str, Any]]] = None,
        tools: Optional[Iterable[Dict[str, Any]]] = None,
    ) -> None:
        self.default_throttling = PolicySectionConfig(
            enabled=False,
            default_algorithm=RateLimiterType.TOKEN_BUCKET.value,
            default_behavior=ExceedBehavior.WAIT_AND_RETRY,
        )
        self.default_rate_limiting = PolicySectionConfig(
            enabled=False,
            default_algorithm=RateLimiterType.SLIDING_WINDOW.value,
            default_behavior=ExceedBehavior.DENY_429,
        )
        self.default_idempotency = IdempotencyConfig(enabled=False)

        # Tool-level strategies extracted from tool definitions
        self._tool_policies: Dict[str, Tuple[EndpointGatewayPolicy, Tuple[bool, bool, bool]]] = {}
        self._tool_url_entries: List[_UrlPatternEntry] = []

        # Separated config overrides (by tool_name and by endpoint/URL pattern)
        self._override_tool_policies: Dict[
            str, Tuple[EndpointGatewayPolicy, Tuple[bool, bool, bool]]
        ] = {}
        self._override_endpoint_entries: List[_UrlPatternEntry] = []

        if tools is not None:
            self.register_tools(tools)
        if config is not None:
            self.load_config(config)

    # ------------------------------------------------------------------
    # Tool-level normalization & registration
    # ------------------------------------------------------------------
    @staticmethod
    def extract_raw_tool_sections(
        tool_def: Dict[str, Any],
    ) -> Tuple[Any, Any, Any]:
        """Extracts raw `(throttling, rate_limiting, idempotency)` from a tool dict."""
        annotations = tool_def.get("annotations") if isinstance(tool_def.get("annotations"), dict) else {}
        gateway_block = tool_def.get("gateway") if isinstance(tool_def.get("gateway"), dict) else {}

        raw_throttling = (
            tool_def.get("throttling")
            if "throttling" in tool_def
            else (
                gateway_block.get("throttling")
                if "throttling" in gateway_block
                else annotations.get("throttling")
            )
        )
        raw_rate_limiting = (
            tool_def.get("rate_limiting")
            if "rate_limiting" in tool_def
            else (
                tool_def.get("rateLimiting")
                if "rateLimiting" in tool_def
                else (
                    gateway_block.get("rate_limiting")
                    if "rate_limiting" in gateway_block
                    else annotations.get("rate_limiting")
                )
            )
        )
        raw_idempotency = (
            tool_def.get("idempotency")
            if "idempotency" in tool_def
            else (
                gateway_block.get("idempotency")
                if "idempotency" in gateway_block
                else annotations.get("idempotency")
            )
        )
        return raw_throttling, raw_rate_limiting, raw_idempotency

    @classmethod
    def normalize_tool_strategies(cls, tool_def: Dict[str, Any]) -> Dict[str, Any]:
        """
        Ensures `throttling`, `rate_limiting`, and `idempotency` strategy dicts exist
        and are normalized on a tool definition (parallel to `ToolRegistry._normalize`
        for `annotations`).
        """
        raw_thr, raw_rl, raw_idem = cls.extract_raw_tool_sections(tool_def)
        thr_cfg = parse_policy_section(
            raw_thr,
            fallback_algorithm=RateLimiterType.TOKEN_BUCKET.value,
            fallback_behavior=ExceedBehavior.WAIT_AND_RETRY,
        )
        rl_cfg = parse_policy_section(
            raw_rl,
            fallback_algorithm=RateLimiterType.SLIDING_WINDOW.value,
            fallback_behavior=ExceedBehavior.DENY_429,
        )
        idem_cfg = parse_idempotency_config(raw_idem)

        tool_def["throttling"] = thr_cfg.to_dict()
        tool_def["rate_limiting"] = rl_cfg.to_dict()
        tool_def["idempotency"] = idem_cfg.to_dict()
        return tool_def

    def register_tool(self, tool_def: Dict[str, Any]) -> Optional[EndpointGatewayPolicy]:
        """Registers a tool definition and extracts any tool-level gateway strategies."""
        if not isinstance(tool_def, dict):
            return None
        ident = tool_def.get("identity", {})
        conn = tool_def.get("connection", {})
        annotations = tool_def.get("annotations", {})

        tool_name = ident.get("name")
        method = str(conn.get("method", "GET")).upper()
        url_pattern = conn.get("url", "")
        is_write = bool(
            annotations.get("writeHint")
            if "writeHint" in annotations
            else (method in WRITE_HTTP_METHODS)
        )

        raw_thr, raw_rl, raw_idem = self.extract_raw_tool_sections(tool_def)
        explicit_flags = (
            raw_thr is not None,
            raw_rl is not None,
            raw_idem is not None,
        )

        policy = EndpointGatewayPolicy(
            endpoint_id=canonicalize_endpoint_id(method, url_pattern, tool_name=tool_name),
            tool_name=tool_name,
            method=method,
            url_pattern=url_pattern or None,
            is_write_action=is_write,
            throttling=parse_policy_section(
                raw_thr,
                fallback_algorithm=RateLimiterType.TOKEN_BUCKET.value,
                fallback_behavior=ExceedBehavior.WAIT_AND_RETRY,
            ),
            rate_limiting=parse_policy_section(
                raw_rl,
                fallback_algorithm=RateLimiterType.SLIDING_WINDOW.value,
                fallback_behavior=ExceedBehavior.DENY_429,
            ),
            idempotency=parse_idempotency_config(raw_idem),
        )

        if tool_name:
            self._tool_policies[tool_name] = (policy, explicit_flags)
            self._tool_policies[tool_name.lower()] = (policy, explicit_flags)

        if url_pattern:
            entry = self._build_url_entry(method, url_pattern, policy, explicit_flags)
            self._tool_url_entries.append(entry)

        return policy

    def register_tools(self, tools: Iterable[Dict[str, Any]]) -> None:
        """Registers multiple tool definitions."""
        for tool in tools:
            self.register_tool(tool)

    # ------------------------------------------------------------------
    # Separated Gateway Config Loading & Programmatic Updates
    # ------------------------------------------------------------------
    @staticmethod
    def _read_raw_config(config: Union[str, os.PathLike, Dict[str, Any]]) -> Dict[str, Any]:
        if isinstance(config, dict):
            return dict(config)
        if isinstance(config, (str, os.PathLike)):
            text = os.fspath(config).strip()
            if "\n" not in text and os.path.isfile(text):
                with open(text, "r", encoding="utf-8") as f:
                    content = f.read()
            else:
                content = text
            trimmed = content.strip()
            if trimmed.startswith("{"):
                return json.loads(trimmed)
            if yaml is not None:
                loaded = yaml.safe_load(trimmed)
                if isinstance(loaded, dict):
                    return loaded
            return json.loads(trimmed)
        raise ValueError(f"Unsupported gateway config type: {type(config)}")

    def load_config(self, config: Union[str, os.PathLike, Dict[str, Any]]) -> None:
        """
        Loads a separated gateway configuration (from JSON/YAML file, string, or dict).

        Supported structure:
        {
          "defaults": {
            "throttling": { ... },
            "rate_limiting": { ... },
            "idempotency": { ... }
          },
          "tools": {
            "get_exchange_rate": {
              "throttling": { ... },
              "rate_limiting": { ... },
              "idempotency": { ... }
            }
          },
          "endpoints": {
            "GET https://api.frankfurter.app/{currency_date}": {
              "throttling": { ... },
              "rate_limiting": { ... }
            },
            "POST /v1/identities": { ... }
          }
        }
        (`endpoints` may also be a list of dicts containing `endpoint` or `method` + `url` / `tool_name`.)
        """
        data = self._read_raw_config(config)
        # Unwrap nested `gateway` or `gateway_config` wrapper if passed full server_config
        if (
            "defaults" not in data
            and "endpoints" not in data
            and "tools" not in data
            and ("gateway" in data or "gateway_config" in data)
        ):
            sub = data.get("gateway") or data.get("gateway_config")
            if isinstance(sub, (dict, str, os.PathLike)):
                data = self._read_raw_config(sub)

        defaults_block = data.get("defaults")
        if isinstance(defaults_block, dict):
            self.set_defaults(
                throttling=defaults_block.get("throttling"),
                rate_limiting=defaults_block.get("rate_limiting"),
                idempotency=defaults_block.get("idempotency"),
            )

        tools_block = data.get("tools")
        if isinstance(tools_block, dict):
            for t_name, t_cfg in tools_block.items():
                if not isinstance(t_cfg, dict):
                    continue
                self.set_tool_policy(
                    tool_name=t_name,
                    throttling=t_cfg.get("throttling") if "throttling" in t_cfg else None,
                    rate_limiting=t_cfg.get("rate_limiting") if "rate_limiting" in t_cfg else None,
                    idempotency=t_cfg.get("idempotency") if "idempotency" in t_cfg else None,
                    method=t_cfg.get("method"),
                    url_pattern=t_cfg.get("url") or t_cfg.get("url_pattern"),
                    is_write_action=t_cfg.get("is_write_action"),
                )
        elif isinstance(tools_block, list):
            # Also accept a tool library array (`{"tools": [{"identity": ...}]}`)
            self.register_tools(tools_block)

        endpoints_block = data.get("endpoints")
        if isinstance(endpoints_block, dict):
            for ep_key, ep_cfg in endpoints_block.items():
                if not isinstance(ep_cfg, dict):
                    continue
                method, url_pat = self._split_endpoint_key(ep_key, ep_cfg.get("method"))
                self.set_endpoint_policy(
                    url_pattern=url_pat,
                    method=method,
                    tool_name=ep_cfg.get("tool_name"),
                    throttling=ep_cfg.get("throttling") if "throttling" in ep_cfg else None,
                    rate_limiting=ep_cfg.get("rate_limiting") if "rate_limiting" in ep_cfg else None,
                    idempotency=ep_cfg.get("idempotency") if "idempotency" in ep_cfg else None,
                    is_write_action=ep_cfg.get("is_write_action"),
                )
        elif isinstance(endpoints_block, list):
            for ep_cfg in endpoints_block:
                if not isinstance(ep_cfg, dict):
                    continue
                ep_spec = ep_cfg.get("endpoint") or ep_cfg.get("url") or ep_cfg.get("path") or ""
                method, url_pat = self._split_endpoint_key(str(ep_spec), ep_cfg.get("method"))
                if ep_cfg.get("tool_name") and not url_pat:
                    self.set_tool_policy(
                        tool_name=ep_cfg["tool_name"],
                        throttling=ep_cfg.get("throttling") if "throttling" in ep_cfg else None,
                        rate_limiting=ep_cfg.get("rate_limiting") if "rate_limiting" in ep_cfg else None,
                        idempotency=ep_cfg.get("idempotency") if "idempotency" in ep_cfg else None,
                        method=method,
                        is_write_action=ep_cfg.get("is_write_action"),
                    )
                else:
                    self.set_endpoint_policy(
                        url_pattern=url_pat,
                        method=method,
                        tool_name=ep_cfg.get("tool_name"),
                        throttling=ep_cfg.get("throttling") if "throttling" in ep_cfg else None,
                        rate_limiting=ep_cfg.get("rate_limiting") if "rate_limiting" in ep_cfg else None,
                        idempotency=ep_cfg.get("idempotency") if "idempotency" in ep_cfg else None,
                        is_write_action=ep_cfg.get("is_write_action"),
                    )

    @staticmethod
    def _split_endpoint_key(
        endpoint_key: str,
        explicit_method: Optional[str] = None,
    ) -> Tuple[Optional[str], str]:
        trimmed = endpoint_key.strip()
        parts = trimmed.split(None, 1)
        if len(parts) == 2 and parts[0].upper() in (
            "GET",
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
            "HEAD",
            "OPTIONS",
            "*",
            "ANY",
        ):
            m = None if parts[0].upper() in ("*", "ANY") else parts[0].upper()
            return (explicit_method.upper() if explicit_method else m), parts[1].strip()
        norm_explicit = (
            None
            if (explicit_method is None or explicit_method.upper() in ("*", "ANY"))
            else explicit_method.upper()
        )
        return norm_explicit, trimmed

    def _build_url_entry(
        self,
        method: Optional[str],
        url_pattern: str,
        policy: EndpointGatewayPolicy,
        explicit_sections: Tuple[bool, bool, bool],
    ) -> _UrlPatternEntry:
        regex = _url_pattern_to_regex(url_pattern)
        path_regex: Optional[re.Pattern[str]] = None
        if url_pattern.startswith(("http://", "https://")):
            parsed = urlparse(url_pattern)
            if parsed.path:
                path_regex = _url_pattern_to_regex(parsed.path)
        elif url_pattern.startswith("/"):
            path_regex = regex
        return _UrlPatternEntry(
            method=method.upper() if method else None,
            url_pattern=url_pattern,
            regex=regex,
            path_regex=path_regex,
            policy=policy,
            explicit_sections=explicit_sections,
        )

    def set_defaults(
        self,
        throttling: Any = None,
        rate_limiting: Any = None,
        idempotency: Any = None,
    ) -> None:
        """Sets global default gateway strategies applied when not overridden."""
        if throttling is not None:
            self.default_throttling = parse_policy_section(
                throttling,
                fallback_algorithm=RateLimiterType.TOKEN_BUCKET.value,
                fallback_behavior=ExceedBehavior.WAIT_AND_RETRY,
            )
        if rate_limiting is not None:
            self.default_rate_limiting = parse_policy_section(
                rate_limiting,
                fallback_algorithm=RateLimiterType.SLIDING_WINDOW.value,
                fallback_behavior=ExceedBehavior.DENY_429,
            )
        if idempotency is not None:
            self.default_idempotency = parse_idempotency_config(idempotency)

    def set_tool_policy(
        self,
        tool_name: str,
        throttling: Any = None,
        rate_limiting: Any = None,
        idempotency: Any = None,
        method: Optional[str] = None,
        url_pattern: Optional[str] = None,
        is_write_action: Optional[bool] = None,
    ) -> EndpointGatewayPolicy:
        """Defines or overrides gateway strategies for a named MCP tool."""
        explicit_flags = (
            throttling is not None,
            rate_limiting is not None,
            idempotency is not None,
        )
        policy = EndpointGatewayPolicy(
            endpoint_id=canonicalize_endpoint_id(method or "GET", url_pattern or "", tool_name=tool_name),
            tool_name=tool_name,
            method=method.upper() if method else None,
            url_pattern=url_pattern,
            is_write_action=is_write_action,
            throttling=parse_policy_section(
                throttling,
                fallback_algorithm=RateLimiterType.TOKEN_BUCKET.value,
                fallback_behavior=ExceedBehavior.WAIT_AND_RETRY,
            ),
            rate_limiting=parse_policy_section(
                rate_limiting,
                fallback_algorithm=RateLimiterType.SLIDING_WINDOW.value,
                fallback_behavior=ExceedBehavior.DENY_429,
            ),
            idempotency=parse_idempotency_config(idempotency),
        )
        self._override_tool_policies[tool_name] = (policy, explicit_flags)
        self._override_tool_policies[tool_name.lower()] = (policy, explicit_flags)
        if url_pattern:
            self._override_endpoint_entries.append(
                self._build_url_entry(method, url_pattern, policy, explicit_flags)
            )
        return policy

    def set_endpoint_policy(
        self,
        url_pattern: str,
        method: Optional[str] = None,
        tool_name: Optional[str] = None,
        throttling: Any = None,
        rate_limiting: Any = None,
        idempotency: Any = None,
        is_write_action: Optional[bool] = None,
    ) -> EndpointGatewayPolicy:
        """Defines or overrides gateway strategies for an HTTP method + URL/path pattern."""
        explicit_flags = (
            throttling is not None,
            rate_limiting is not None,
            idempotency is not None,
        )
        policy = EndpointGatewayPolicy(
            endpoint_id=canonicalize_endpoint_id(method or "ANY", url_pattern, tool_name=tool_name),
            tool_name=tool_name,
            method=method.upper() if method else None,
            url_pattern=url_pattern,
            is_write_action=is_write_action,
            throttling=parse_policy_section(
                throttling,
                fallback_algorithm=RateLimiterType.TOKEN_BUCKET.value,
                fallback_behavior=ExceedBehavior.WAIT_AND_RETRY,
            ),
            rate_limiting=parse_policy_section(
                rate_limiting,
                fallback_algorithm=RateLimiterType.SLIDING_WINDOW.value,
                fallback_behavior=ExceedBehavior.DENY_429,
            ),
            idempotency=parse_idempotency_config(idempotency),
        )
        if tool_name:
            self._override_tool_policies[tool_name] = (policy, explicit_flags)
            self._override_tool_policies[tool_name.lower()] = (policy, explicit_flags)
        if url_pattern:
            self._override_endpoint_entries.append(
                self._build_url_entry(method, url_pattern, policy, explicit_flags)
            )
        return policy

    # ------------------------------------------------------------------
    # Policy Resolution
    # ------------------------------------------------------------------
    @staticmethod
    def _match_url_entries(
        entries: List[_UrlPatternEntry],
        method: str,
        url: str,
    ) -> List[Tuple[EndpointGatewayPolicy, Tuple[bool, bool, bool]]]:
        norm_method = (method or "GET").upper()
        clean_url = (url or "").split("?", 1)[0].strip()
        url_path = urlparse(clean_url).path if clean_url.startswith(("http://", "https://")) else clean_url

        matches: List[Tuple[EndpointGatewayPolicy, Tuple[bool, bool, bool]]] = []
        for entry in entries:
            if entry.method and entry.method != norm_method:
                continue
            if entry.regex.match(clean_url):
                matches.append((entry.policy, entry.explicit_sections))
            elif (
                not entry.url_pattern.startswith(("http://", "https://"))
                and entry.path_regex is not None
                and url_path
                and entry.path_regex.match(url_path)
            ):
                matches.append((entry.policy, entry.explicit_sections))
        return matches

    @staticmethod
    def _apply_layer(
        thr: PolicySectionConfig,
        rl: PolicySectionConfig,
        idem: IdempotencyConfig,
        layer_policy: EndpointGatewayPolicy,
        explicit_flags: Tuple[bool, bool, bool],
    ) -> Tuple[PolicySectionConfig, PolicySectionConfig, IdempotencyConfig]:
        has_thr, has_rl, has_idem = explicit_flags
        if has_thr:
            thr = merge_policy_sections(thr, layer_policy.throttling)
        if has_rl:
            rl = merge_policy_sections(rl, layer_policy.rate_limiting)
        if has_idem:
            idem = copy.deepcopy(layer_policy.idempotency)
        return thr, rl, idem

    def resolve_policy(
        self,
        method: str,
        url: str,
        *,
        tool_name: Optional[str] = None,
        tool_def: Optional[Dict[str, Any]] = None,
        is_write_action: Optional[bool] = None,
    ) -> EndpointGatewayPolicy:
        """
        Resolves the effective `EndpointGatewayPolicy` for an incoming MCP call by
        layering:
        1. Global `defaults`
        2. Registered tool-level strategies (from `ToolRegistry`)
        3. Inline `tool_def` strategies (when `call_from_config` passes an inline config)
        4. Separated gateway config overrides (`tools` & `endpoints`)
        """
        norm_method = (method or "GET").upper()
        thr = copy.deepcopy(self.default_throttling)
        rl = copy.deepcopy(self.default_rate_limiting)
        idem = copy.deepcopy(self.default_idempotency)

        matched_tool_name = tool_name
        matched_url_template: Optional[str] = None
        resolved_is_write = is_write_action

        # Layer 2: Registered tool-level policy (by tool_name or URL template)
        if tool_name and (tool_name in self._tool_policies or tool_name.lower() in self._tool_policies):
            reg_policy, reg_flags = (
                self._tool_policies.get(tool_name) or self._tool_policies[tool_name.lower()]
            )
            thr, rl, idem = self._apply_layer(thr, rl, idem, reg_policy, reg_flags)
            matched_url_template = matched_url_template or reg_policy.url_pattern
            if resolved_is_write is None and reg_policy.is_write_action is not None:
                resolved_is_write = reg_policy.is_write_action
        else:
            for url_pol, url_flags in self._match_url_entries(self._tool_url_entries, norm_method, url):
                thr, rl, idem = self._apply_layer(thr, rl, idem, url_pol, url_flags)
                matched_tool_name = matched_tool_name or url_pol.tool_name
                matched_url_template = matched_url_template or url_pol.url_pattern
                if resolved_is_write is None and url_pol.is_write_action is not None:
                    resolved_is_write = url_pol.is_write_action

        # Layer 3: Inline `tool_def` passed directly in `call_from_config(config=...)`
        if isinstance(tool_def, dict):
            inline_ident = tool_def.get("identity", {})
            inline_conn = tool_def.get("connection", {})
            inline_ann = tool_def.get("annotations", {})
            matched_tool_name = matched_tool_name or inline_ident.get("name")
            matched_url_template = matched_url_template or inline_conn.get("url")
            if resolved_is_write is None and "writeHint" in inline_ann:
                resolved_is_write = bool(inline_ann["writeHint"])

            raw_thr, raw_rl, raw_idem = self.extract_raw_tool_sections(tool_def)
            inline_flags = (raw_thr is not None, raw_rl is not None, raw_idem is not None)
            if any(inline_flags):
                inline_pol = EndpointGatewayPolicy(
                    endpoint_id="inline",
                    throttling=parse_policy_section(
                        raw_thr,
                        fallback_algorithm=RateLimiterType.TOKEN_BUCKET.value,
                        fallback_behavior=ExceedBehavior.WAIT_AND_RETRY,
                    ),
                    rate_limiting=parse_policy_section(
                        raw_rl,
                        fallback_algorithm=RateLimiterType.SLIDING_WINDOW.value,
                        fallback_behavior=ExceedBehavior.DENY_429,
                    ),
                    idempotency=parse_idempotency_config(raw_idem),
                )
                thr, rl, idem = self._apply_layer(thr, rl, idem, inline_pol, inline_flags)

        # Layer 4: Separated gateway config overrides (tool_name & endpoint URL patterns)
        if matched_tool_name and (
            matched_tool_name in self._override_tool_policies
            or matched_tool_name.lower() in self._override_tool_policies
        ):
            ov_pol, ov_flags = (
                self._override_tool_policies.get(matched_tool_name)
                or self._override_tool_policies[matched_tool_name.lower()]
            )
            thr, rl, idem = self._apply_layer(thr, rl, idem, ov_pol, ov_flags)
            matched_url_template = matched_url_template or ov_pol.url_pattern
            if ov_pol.is_write_action is not None:
                resolved_is_write = ov_pol.is_write_action

        for ep_pol, ep_flags in self._match_url_entries(self._override_endpoint_entries, norm_method, url):
            thr, rl, idem = self._apply_layer(thr, rl, idem, ep_pol, ep_flags)
            matched_tool_name = matched_tool_name or ep_pol.tool_name
            matched_url_template = matched_url_template or ep_pol.url_pattern
            if ep_pol.is_write_action is not None:
                resolved_is_write = ep_pol.is_write_action

        if resolved_is_write is None:
            resolved_is_write = norm_method in WRITE_HTTP_METHODS

        endpoint_id = canonicalize_endpoint_id(
            norm_method,
            url,
            tool_name=matched_tool_name,
            url_template=matched_url_template,
        )
        return EndpointGatewayPolicy(
            endpoint_id=endpoint_id,
            tool_name=matched_tool_name,
            method=norm_method,
            url_pattern=matched_url_template,
            is_write_action=resolved_is_write,
            throttling=thr,
            rate_limiting=rl,
            idempotency=idem,
        )

    def to_dict(self) -> Dict[str, Any]:
        """Exports the manager's separated defaults, tool policies, and endpoint overrides."""
        seen_tools: Dict[str, Dict[str, Any]] = {}
        for name, (pol, _) in self._override_tool_policies.items():
            canonical_name = pol.tool_name or name
            seen_tools[canonical_name] = pol.to_dict()

        return {
            "defaults": {
                "throttling": self.default_throttling.to_dict(),
                "rate_limiting": self.default_rate_limiting.to_dict(),
                "idempotency": self.default_idempotency.to_dict(),
            },
            "tools": seen_tools,
            "endpoints": [entry.policy.to_dict() for entry in self._override_endpoint_entries],
        }

    def save(self, path: Union[str, os.PathLike]) -> None:
        """Persists the gateway configuration as formatted JSON."""
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2)
