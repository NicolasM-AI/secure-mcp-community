"""
Policy Framework for Secure MCP Community (`policy.py`).

Provides declarative, multi-tier security policies checked before `call_api`
and `call_from_config` (`call_api_from_config`):
- `Policy` (Abstract Base Class)
- `GlobalPolicy` (Server-wide constraints: registry-only mode, disabling/restricting call_api,
  mandatory authentication, global rate limits, etc.)
- `ToolPolicy` (Per-tool constraints: custom inputs, headers, HITL validation triggers,
  masking, and tool-level strategy overrides)
- `PolicyBehavior` (Precedence, locked vs overridable fields, merging policies)
- `PolicyDecision` (`EXECUTE`, `DENY`, `REQUEST_VALIDATION` for Human-in-the-Loop)
- `PolicyTrigger` (Conditional rule triggers on headers and inputs)
- `PolicyStore` (Multi-backend persistent policy tables: memory, redis, postgres, mongodb, firestore)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import copy
from dataclasses import dataclass, field
from enum import Enum
import fnmatch
import json
import logging
import os
import re
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union
import uuid

logger = logging.getLogger("secure-mcp.policy")

DEFAULT_SENSITIVE_KEYS: List[str] = [
    "authorization",
    "password",
    "secret",
    "api_key",
    "api_secret",
    "token",
    "access_token",
    "refresh_token",
    "client_secret",
    "agent_token",
    "ssn",
    "credit_card",
    "private_key",
]


class PolicyDecision(str, Enum):
    """Decision outcomes produced by policy evaluations."""

    EXECUTE = "execute"
    DENY = "deny"
    REQUEST_VALIDATION = "request_validation"


def mask_sensitive_data(
    data: Any,
    sensitive_keys: Optional[Iterable[str]] = None,
    mask_value: str = "***REDACTED***",
    max_depth: int = 10,
) -> Any:
    """
    Recursively redacts sensitive keys and secret values from dictionaries, lists,
    and headers for safe logging, observability, and debugging.
    """
    if max_depth <= 0:
        return data

    keys_to_match = {
        str(k).strip().lower() for k in (sensitive_keys or DEFAULT_SENSITIVE_KEYS)
    }

    if isinstance(data, dict):
        masked: Dict[str, Any] = {}
        for k, v in data.items():
            k_lower = str(k).strip().lower()
            if any(s in k_lower for s in keys_to_match):
                masked[k] = mask_value
            elif isinstance(v, (dict, list)):
                masked[k] = mask_sensitive_data(
                    v, sensitive_keys=keys_to_match, mask_value=mask_value, max_depth=max_depth - 1
                )
            elif isinstance(v, str) and (
                v.lower().startswith("bearer ") or v.lower().startswith("basic ")
            ):
                masked[k] = mask_value
            else:
                masked[k] = v
        return masked

    if isinstance(data, list):
        return [
            mask_sensitive_data(
                item, sensitive_keys=keys_to_match, mask_value=mask_value, max_depth=max_depth - 1
            )
            for item in data
        ]

    return data


@dataclass
class PolicyTrigger:
    """
    Conditional trigger evaluated against inbound headers and inputs.
    Can trigger DENY, REQUEST_VALIDATION (HITL approval), or EXECUTE.
    """

    name: str
    condition_type: str  # e.g. "header_present", "header_absent", "header_equals", "header_matches",
    # "input_present", "input_absent", "input_equals", "input_matches",
    # "input_greater_than", "input_less_than"
    target_field: str
    target_value: Any = None
    decision: PolicyDecision = PolicyDecision.REQUEST_VALIDATION
    reason: Optional[str] = None
    action_override: Optional[Dict[str, Any]] = None

    def evaluate(
        self, headers: Dict[str, Any], inputs: Dict[str, Any]
    ) -> Tuple[bool, Optional[PolicyDecision], Optional[str]]:
        norm_headers = {str(k).lower(): v for k, v in (headers or {}).items()}
        target_f = str(self.target_field or "").strip()
        target_f_lower = target_f.lower()

        # Helper to retrieve nested values by dot notation (e.g. "order.amount")
        def _get_nested(obj: Any, path: str) -> Tuple[bool, Any]:
            if not isinstance(obj, dict):
                return False, None
            parts = path.split(".")
            curr = obj
            for p in parts:
                if isinstance(curr, dict) and p in curr:
                    curr = curr[p]
                else:
                    return False, None
            return True, curr

        ctype = self.condition_type.strip().lower()

        if ctype == "header_present":
            if target_f_lower in norm_headers and norm_headers[target_f_lower] not in (None, ""):
                return True, self.decision, self.reason or f"Header '{target_f}' is present."
            return False, None, None

        if ctype == "header_absent":
            if target_f_lower not in norm_headers or norm_headers[target_f_lower] in (None, ""):
                return True, self.decision, self.reason or f"Header '{target_f}' is absent."
            return False, None, None

        if ctype == "header_equals":
            if target_f_lower in norm_headers and str(norm_headers[target_f_lower]) == str(
                self.target_value
            ):
                return True, self.decision, self.reason or f"Header '{target_f}' equals '{self.target_value}'."
            return False, None, None

        if ctype == "header_matches":
            if target_f_lower in norm_headers:
                val = str(norm_headers[target_f_lower])
                if re.search(str(self.target_value), val):
                    return True, self.decision, self.reason or f"Header '{target_f}' matches pattern."
            return False, None, None

        if ctype == "input_present":
            found, _ = _get_nested(inputs, target_f)
            if found:
                return True, self.decision, self.reason or f"Input field '{target_f}' is present."
            return False, None, None

        if ctype == "input_absent":
            found, _ = _get_nested(inputs, target_f)
            if not found:
                return True, self.decision, self.reason or f"Input field '{target_f}' is absent."
            return False, None, None

        if ctype == "input_equals":
            found, val = _get_nested(inputs, target_f)
            if found and val == self.target_value:
                return True, self.decision, self.reason or f"Input '{target_f}' equals '{self.target_value}'."
            return False, None, None

        if ctype == "input_matches":
            found, val = _get_nested(inputs, target_f)
            if found and re.search(str(self.target_value), str(val)):
                return True, self.decision, self.reason or f"Input '{target_f}' matches pattern."
            return False, None, None

        if ctype in ("input_greater_than", "input_gt"):
            found, val = _get_nested(inputs, target_f)
            try:
                if found and float(val) > float(self.target_value):
                    return True, self.decision, self.reason or f"Input '{target_f}' ({val}) exceeds {self.target_value}."
            except (ValueError, TypeError):
                pass
            return False, None, None

        if ctype in ("input_less_than", "input_lt"):
            found, val = _get_nested(inputs, target_f)
            try:
                if found and float(val) < float(self.target_value):
                    return True, self.decision, self.reason or f"Input '{target_f}' ({val}) is below {self.target_value}."
            except (ValueError, TypeError):
                pass
            return False, None, None

        return False, None, None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "condition_type": self.condition_type,
            "target_field": self.target_field,
            "target_value": self.target_value,
            "decision": self.decision.value,
            "reason": self.reason,
            "action_override": self.action_override,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> PolicyTrigger:
        dec = data.get("decision", PolicyDecision.REQUEST_VALIDATION.value)
        if isinstance(dec, PolicyDecision):
            dec_enum = dec
        else:
            try:
                dec_enum = PolicyDecision(str(dec).lower())
            except ValueError:
                dec_enum = PolicyDecision.REQUEST_VALIDATION
        return cls(
            name=str(data.get("name") or "trigger"),
            condition_type=str(data.get("condition_type") or "input_present"),
            target_field=str(data.get("target_field") or ""),
            target_value=data.get("target_value"),
            decision=dec_enum,
            reason=data.get("reason"),
            action_override=data.get("action_override"),
        )


@dataclass
class PolicyEvaluationResult:
    """Outcome of evaluating policies against an inbound tool request."""

    decision: PolicyDecision
    allowed: bool
    status_code: int = 200
    reason: str = "allowed"
    details: Dict[str, Any] = field(default_factory=dict)
    approval_id: Optional[str] = None
    masked_inputs: Optional[Dict[str, Any]] = None
    masked_headers: Optional[Dict[str, Any]] = None
    logging_behavior: Optional[Dict[str, Any]] = None
    effective_rate_limiting: Optional[Dict[str, Any]] = None
    effective_throttling: Optional[Dict[str, Any]] = None
    effective_idempotency: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        out = {
            "decision": self.decision.value,
            "allowed": self.allowed,
            "status_code": self.status_code,
            "reason": self.reason,
            "details": copy.deepcopy(self.details),
        }
        if self.approval_id:
            out["approval_id"] = self.approval_id
        if self.masked_inputs is not None:
            out["masked_inputs"] = self.masked_inputs
        if self.logging_behavior is not None:
            out["logging_behavior"] = self.logging_behavior
        return out

    def to_error_response(self) -> Dict[str, Any]:
        resp: Dict[str, Any] = {
            "error": self.reason,
            "error_code": self.reason,
            "status_code": self.status_code,
            "http_code": self.status_code,
            "decision": self.decision.value,
            "details": copy.deepcopy(self.details),
            "data": None,
            "result": None,
            "headers": {},
            "success": False,
        }
        if self.approval_id:
            resp["approval_id"] = self.approval_id
            resp["status"] = "pending_human_approval"
        return resp


class Policy(ABC):
    """
    Abstract base class for policies governing tool calls.
    Sets constraints on headers, inputs, schema_control, throttling,
    rate_limiting, idempotency, tool_calls, authentication, scope,
    token_control, and data filtering/masking.
    """

    def __init__(
        self,
        name: str,
        *,
        policy_id: Optional[str] = None,
        description: str = "",
        enabled: bool = True,
        headers: Optional[Dict[str, Any]] = None,
        inputs: Optional[Dict[str, Any]] = None,
        schema_control: Optional[Dict[str, Any]] = None,
        throttling: Optional[Dict[str, Any]] = None,
        rate_limiting: Optional[Dict[str, Any]] = None,
        idempotency: Optional[Dict[str, Any]] = None,
        tool_calls: Optional[Dict[str, Any]] = None,
        authentication: Optional[Dict[str, Any]] = None,
        scope: Optional[Dict[str, Any]] = None,
        token_control: Optional[Dict[str, Any]] = None,
        data_filtering: Optional[Dict[str, Any]] = None,
        logging_behavior: Optional[Dict[str, Any]] = None,
        triggers: Optional[Sequence[Union[PolicyTrigger, Dict[str, Any]]]] = None,
        default_action: PolicyDecision = PolicyDecision.EXECUTE,
        **kwargs: Any,
    ) -> None:
        self.policy_id = policy_id or f"pol_{uuid.uuid4().hex[:12]}"
        self.name = name
        self.description = description
        self.enabled = enabled
        self.headers = headers or {}
        self.inputs = inputs or {}
        self.schema_control = schema_control or {}
        self.throttling = throttling or {}
        self.rate_limiting = rate_limiting or {}
        self.idempotency = idempotency or {}
        self.tool_calls = tool_calls or {}
        self.authentication = authentication or {}
        self.scope = scope or {}
        self.token_control = token_control or {}
        self.data_filtering = data_filtering or {}
        self.logging_behavior = logging_behavior or {}
        self.default_action = default_action

        norm_triggers: List[PolicyTrigger] = []
        for t in triggers or []:
            if isinstance(t, PolicyTrigger):
                norm_triggers.append(t)
            elif isinstance(t, dict):
                norm_triggers.append(PolicyTrigger.from_dict(t))
        self.triggers = norm_triggers

    @abstractmethod
    def to_dict(self) -> Dict[str, Any]:
        """Serializes the policy into a JSON-serializable dictionary."""
        pass

    @classmethod
    @abstractmethod
    def from_dict(cls, data: Dict[str, Any]) -> Policy:
        """Instantiates a policy from a dictionary."""
        pass


class GlobalPolicy(Policy):
    """
    Server-wide security policy applied to all inbound MCP tool calls.

    Key default constraints:
    - `registry_only`: `call_from_config` strictly rejects inline configs and file paths;
      only pre-registered tools can be called.
    - `disable_call_api`: Completely turns off `call_api` if set to True.
    - `allow_call_api`: If False or if `call_api_restricted_to_registry` is True, `call_api`
      refuses arbitrary external URLs that do not match registered tool endpoints.
    - `require_authentication`: Mandatory agent identity + token verification on every tool call.
    """

    def __init__(
        self,
        name: str = "default_global_policy",
        *,
        policy_id: Optional[str] = None,
        description: str = "Global server-wide security policy",
        enabled: bool = True,
        registry_only: bool = True,
        disable_call_api: bool = False,
        allow_call_api: bool = True,
        call_api_restricted_to_registry: bool = True,
        require_authentication: bool = True,
        allowed_hosts: Optional[Sequence[str]] = None,
        blocked_hosts: Optional[Sequence[str]] = None,
        headers: Optional[Dict[str, Any]] = None,
        inputs: Optional[Dict[str, Any]] = None,
        schema_control: Optional[Dict[str, Any]] = None,
        throttling: Optional[Dict[str, Any]] = None,
        rate_limiting: Optional[Dict[str, Any]] = None,
        idempotency: Optional[Dict[str, Any]] = None,
        tool_calls: Optional[Dict[str, Any]] = None,
        authentication: Optional[Dict[str, Any]] = None,
        scope: Optional[Dict[str, Any]] = None,
        token_control: Optional[Dict[str, Any]] = None,
        data_filtering: Optional[Dict[str, Any]] = None,
        logging_behavior: Optional[Dict[str, Any]] = None,
        triggers: Optional[Sequence[Union[PolicyTrigger, Dict[str, Any]]]] = None,
        default_action: PolicyDecision = PolicyDecision.EXECUTE,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            name=name,
            policy_id=policy_id,
            description=description,
            enabled=enabled,
            headers=headers,
            inputs=inputs,
            schema_control=schema_control,
            throttling=throttling,
            rate_limiting=rate_limiting,
            idempotency=idempotency,
            tool_calls=tool_calls,
            authentication=authentication,
            scope=scope,
            token_control=token_control,
            data_filtering=data_filtering,
            logging_behavior=logging_behavior,
            triggers=triggers,
            default_action=default_action,
        )
        self.registry_only = registry_only
        self.disable_call_api = disable_call_api
        self.allow_call_api = allow_call_api
        self.call_api_restricted_to_registry = call_api_restricted_to_registry
        self.require_authentication = require_authentication
        self.allowed_hosts = list(allowed_hosts or [])
        self.blocked_hosts = list(blocked_hosts or [])
        self.extra_fields = kwargs

        # Ensure authentication dict mirrors require_authentication
        if "require_authentication" not in self.authentication:
            self.authentication["require_authentication"] = require_authentication

    def to_dict(self) -> Dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "type": "global",
            "name": self.name,
            "description": self.description,
            "enabled": self.enabled,
            "registry_only": self.registry_only,
            "disable_call_api": self.disable_call_api,
            "allow_call_api": self.allow_call_api,
            "call_api_restricted_to_registry": self.call_api_restricted_to_registry,
            "require_authentication": self.require_authentication,
            "allowed_hosts": self.allowed_hosts,
            "blocked_hosts": self.blocked_hosts,
            "headers": copy.deepcopy(self.headers),
            "inputs": copy.deepcopy(self.inputs),
            "schema_control": copy.deepcopy(self.schema_control),
            "throttling": copy.deepcopy(self.throttling),
            "rate_limiting": copy.deepcopy(self.rate_limiting),
            "idempotency": copy.deepcopy(self.idempotency),
            "tool_calls": copy.deepcopy(self.tool_calls),
            "authentication": copy.deepcopy(self.authentication),
            "scope": copy.deepcopy(self.scope),
            "token_control": copy.deepcopy(self.token_control),
            "data_filtering": copy.deepcopy(self.data_filtering),
            "logging_behavior": copy.deepcopy(self.logging_behavior),
            "triggers": [t.to_dict() for t in self.triggers],
            "default_action": self.default_action.value,
            **({"registry_only": self.registry_only} if self.registry_only is not None else {}),
            **({"disable_call_api": self.disable_call_api} if self.disable_call_api is not None else {}),
            **({"require_authentication": self.require_authentication} if self.require_authentication is not None else {}),
            **copy.deepcopy(self.extra_fields),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> GlobalPolicy:
        dec = data.get("default_action", PolicyDecision.EXECUTE.value)
        if not isinstance(dec, PolicyDecision):
            try:
                dec = PolicyDecision(str(dec).lower())
            except ValueError:
                dec = PolicyDecision.EXECUTE

        return cls(
            name=str(data.get("name") or "global_policy"),
            policy_id=data.get("policy_id"),
            description=str(data.get("description") or ""),
            enabled=bool(data.get("enabled", True)),
            registry_only=bool(data.get("registry_only", True)),
            disable_call_api=bool(data.get("disable_call_api", False)),
            allow_call_api=bool(data.get("allow_call_api", True)),
            call_api_restricted_to_registry=bool(data.get("call_api_restricted_to_registry", True)),
            require_authentication=bool(data.get("require_authentication", True)),
            allowed_hosts=data.get("allowed_hosts") or [],
            blocked_hosts=data.get("blocked_hosts") or [],
            headers=data.get("headers"),
            inputs=data.get("inputs"),
            schema_control=data.get("schema_control"),
            throttling=data.get("throttling"),
            rate_limiting=data.get("rate_limiting"),
            idempotency=data.get("idempotency"),
            tool_calls=data.get("tool_calls"),
            authentication=data.get("authentication"),
            scope=data.get("scope"),
            token_control=data.get("token_control"),
            data_filtering=data.get("data_filtering"),
            logging_behavior=data.get("logging_behavior"),
            triggers=data.get("triggers"),
            default_action=dec,
        )


class ToolPolicy(Policy):
    """
    Granular policy associated with a specific tool in the tool registry.
    Can customize rate limits, inputs, headers, masking, or HITL approval triggers.
    """

    def __init__(
        self,
        tool_name: str,
        *,
        policy_id: Optional[str] = None,
        endpoint: Optional[str] = None,
        description: str = "",
        enabled: bool = True,
        is_empty: bool = False,
        require_hitl: Optional[bool] = None,
        headers: Optional[Dict[str, Any]] = None,
        inputs: Optional[Dict[str, Any]] = None,
        schema_control: Optional[Dict[str, Any]] = None,
        throttling: Optional[Dict[str, Any]] = None,
        rate_limiting: Optional[Dict[str, Any]] = None,
        idempotency: Optional[Dict[str, Any]] = None,
        tool_calls: Optional[Dict[str, Any]] = None,
        authentication: Optional[Dict[str, Any]] = None,
        scope: Optional[Dict[str, Any]] = None,
        token_control: Optional[Dict[str, Any]] = None,
        data_filtering: Optional[Dict[str, Any]] = None,
        logging_behavior: Optional[Dict[str, Any]] = None,
        triggers: Optional[Sequence[Union[PolicyTrigger, Dict[str, Any]]]] = None,
        default_action: PolicyDecision = PolicyDecision.EXECUTE,
        registry_only: Optional[bool] = None,
        disable_call_api: Optional[bool] = None,
        require_authentication: Optional[bool] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            name=f"policy_{tool_name}",
            policy_id=policy_id or f"tpol_{tool_name}",
            description=description,
            enabled=enabled,
            headers=headers,
            inputs=inputs,
            schema_control=schema_control,
            throttling=throttling,
            rate_limiting=rate_limiting,
            idempotency=idempotency,
            tool_calls=tool_calls,
            authentication=authentication,
            scope=scope,
            token_control=token_control,
            data_filtering=data_filtering,
            logging_behavior=logging_behavior,
            triggers=triggers,
            default_action=default_action,
        )
        self.tool_name = tool_name
        self.endpoint = endpoint
        self.is_empty = is_empty
        self.require_hitl = require_hitl
        self.registry_only = registry_only
        self.disable_call_api = disable_call_api
        self.require_authentication = require_authentication
        self.extra_fields = kwargs

    def to_dict(self) -> Dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "type": "tool",
            "tool_name": self.tool_name,
            "endpoint": self.endpoint,
            "name": self.name,
            "description": self.description,
            "enabled": self.enabled,
            "is_empty": self.is_empty,
            "require_hitl": self.require_hitl,
            "headers": copy.deepcopy(self.headers),
            "inputs": copy.deepcopy(self.inputs),
            "schema_control": copy.deepcopy(self.schema_control),
            "throttling": copy.deepcopy(self.throttling),
            "rate_limiting": copy.deepcopy(self.rate_limiting),
            "idempotency": copy.deepcopy(self.idempotency),
            "tool_calls": copy.deepcopy(self.tool_calls),
            "authentication": copy.deepcopy(self.authentication),
            "scope": copy.deepcopy(self.scope),
            "token_control": copy.deepcopy(self.token_control),
            "data_filtering": copy.deepcopy(self.data_filtering),
            "logging_behavior": copy.deepcopy(self.logging_behavior),
            "triggers": [t.to_dict() for t in self.triggers],
            "default_action": self.default_action.value,
            **({"registry_only": self.registry_only} if self.registry_only is not None else {}),
            **({"disable_call_api": self.disable_call_api} if self.disable_call_api is not None else {}),
            **({"require_authentication": self.require_authentication} if self.require_authentication is not None else {}),
            **copy.deepcopy(self.extra_fields),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ToolPolicy:
        dec = data.get("default_action", PolicyDecision.EXECUTE.value)
        if not isinstance(dec, PolicyDecision):
            try:
                dec = PolicyDecision(str(dec).lower())
            except ValueError:
                dec = PolicyDecision.EXECUTE

        return cls(
            tool_name=str(data.get("tool_name") or data.get("name") or "unknown_tool"),
            policy_id=data.get("policy_id"),
            endpoint=data.get("endpoint"),
            description=str(data.get("description") or ""),
            enabled=bool(data.get("enabled", True)),
            is_empty=bool(data.get("is_empty", False)),
            require_hitl=data.get("require_hitl"),
            headers=data.get("headers"),
            inputs=data.get("inputs"),
            schema_control=data.get("schema_control"),
            throttling=data.get("throttling"),
            rate_limiting=data.get("rate_limiting"),
            idempotency=data.get("idempotency"),
            tool_calls=data.get("tool_calls"),
            authentication=data.get("authentication"),
            scope=data.get("scope"),
            token_control=data.get("token_control"),
            data_filtering=data.get("data_filtering"),
            logging_behavior=data.get("logging_behavior"),
            triggers=data.get("triggers"),
            default_action=dec,
        )


class PolicyBehavior:
    """
    Defines how policies apply, precedence rules, and field-level override permissions.

    Invariants:
    - Tool policy supersedes global policy by default for `allowed_override_fields`
      (e.g. throttling, rate_limiting, idempotency, custom inputs, headers, masking).
    - If a global policy has a locked security constraint (e.g. `require_authentication=True`,
      `registry_only=True`, `disable_call_api=True`), the tool policy CANNOT relax or supersede it!
    """

    DEFAULT_ALLOWED_OVERRIDE_FIELDS: Set[str] = {
        "throttling",
        "rate_limiting",
        "idempotency",
        "headers",
        "inputs",
        "schema_control",
        "data_filtering",
        "logging_behavior",
        "triggers",
        "scope",
        "require_hitl",
    }

    DEFAULT_LOCKED_FIELDS: Set[str] = {
        "require_authentication",
        "registry_only",
        "disable_call_api",
        "allow_call_api",
        "call_api_restricted_to_registry",
        "token_control",
        "blocked_hosts",
    }

    def __init__(
        self,
        *,
        tool_supersedes_global: bool = True,
        allowed_override_fields: Optional[Iterable[str]] = None,
        locked_fields: Optional[Iterable[str]] = None,
    ) -> None:
        self.tool_supersedes_global = tool_supersedes_global
        self.allowed_override_fields = set(
            allowed_override_fields or self.DEFAULT_ALLOWED_OVERRIDE_FIELDS
        )
        self.locked_fields = set(locked_fields or self.DEFAULT_LOCKED_FIELDS)

    def can_override(self, field_name: str, global_val: Any) -> bool:
        """
        Determines whether a tool policy can override a specific field given the global value.
        """
        clean = field_name.strip().lower()
        if clean in self.locked_fields:
            # If global policy enforces strict security, tool policy cannot relax it
            if clean == "require_authentication" and bool(global_val):
                return False
            if clean in ("registry_only", "disable_call_api", "call_api_restricted_to_registry") and bool(global_val):
                return False
            if clean in ("allow_call_api",) and not bool(global_val):
                return False
            return False

        if not self.tool_supersedes_global:
            return False

        return clean in self.allowed_override_fields

    def merge(
        self,
        global_policy: GlobalPolicy,
        tool_policy: Optional[ToolPolicy],
    ) -> Dict[str, Any]:
        """
        Merges a GlobalPolicy and an optional ToolPolicy into an effective policy dictionary
        according to override and locked field constraints.
        """
        eff: Dict[str, Any] = global_policy.to_dict()

        if tool_policy is None or not tool_policy.enabled or tool_policy.is_empty:
            return eff

        tool_dict = tool_policy.to_dict()

        # Merge overridable strategy fields
        for fld in (
            "throttling",
            "rate_limiting",
            "idempotency",
            "schema_control",
            "logging_behavior",
            "data_filtering",
            "scope",
        ):
            if self.can_override(fld, global_policy.to_dict().get(fld)):
                t_val = tool_dict.get(fld)
                if t_val and isinstance(t_val, dict):
                    # Merge dictionaries: tool policy updates global policy
                    base = copy.deepcopy(eff.get(fld) or {})
                    base.update(copy.deepcopy(t_val))
                    eff[fld] = base

        # Merge headers (tool headers augment global headers)
        if self.can_override("headers", global_policy.headers):
            t_hdr = tool_dict.get("headers") or {}
            if t_hdr:
                base_hdr = copy.deepcopy(eff.get("headers") or {})
                base_hdr.update(copy.deepcopy(t_hdr))
                eff["headers"] = base_hdr

        # Merge inputs
        if self.can_override("inputs", global_policy.inputs):
            t_inp = tool_dict.get("inputs") or {}
            if t_inp:
                base_inp = copy.deepcopy(eff.get("inputs") or {})
                base_inp.update(copy.deepcopy(t_inp))
                eff["inputs"] = base_inp

        # Merge triggers (both global and tool triggers are preserved)
        eff_triggers = list(eff.get("triggers") or [])
        tool_triggers = list(tool_dict.get("triggers") or [])
        eff["triggers"] = eff_triggers + tool_triggers

        # Handle require_hitl override
        if tool_policy.require_hitl is not None and self.can_override("require_hitl", None):
            eff["require_hitl"] = tool_policy.require_hitl

        # Re-enforce locked fields strictly from global policy!
        eff["require_authentication"] = global_policy.require_authentication
        eff["registry_only"] = global_policy.registry_only
        eff["disable_call_api"] = global_policy.disable_call_api
        eff["allow_call_api"] = global_policy.allow_call_api
        eff["call_api_restricted_to_registry"] = global_policy.call_api_restricted_to_registry

        return eff


class PolicyStore:
    """
    Multi-backend persistence store for `GlobalPolicy` and `ToolPolicy`.
    Supports `"memory"`, `"redis"`, `"postgres"`, `"mongodb"`, and `"firestore"`.
    """

    def __init__(
        self,
        backend: str = "memory",
        *,
        redis_client: Any = None,
        redis_url: Optional[str] = None,
        postgres_conn: Any = None,
        postgres_dsn: Optional[str] = None,
        mongo_collection: Any = None,
        mongo_client: Any = None,
        firestore_collection: Any = None,
        firestore_client: Any = None,
        global_table_name: str = "global_policies",
        tool_table_name: str = "tool_policies",
        default_global_policy: Optional[GlobalPolicy] = None,
    ) -> None:
        self.backend = str(backend or "memory").strip().lower()
        self.global_table_name = global_table_name
        self.tool_table_name = tool_table_name
        self._lock = threading.RLock()

        # In-memory stores
        self._global_policy: GlobalPolicy = (
            default_global_policy
            if default_global_policy is not None
            else GlobalPolicy(
                name="default_global_policy",
                registry_only=True,
                disable_call_api=False,
                call_api_restricted_to_registry=True,
                require_authentication=True,
            )
        )
        self._tool_policies: Dict[str, ToolPolicy] = {}

        # Backend clients
        self._redis = redis_client
        if self.backend == "redis" and self._redis is None and redis_url:
            import redis

            self._redis = redis.from_url(redis_url, decode_responses=True)

        self._postgres_conn = postgres_conn
        if self.backend in ("postgres", "postgresql") and self._postgres_conn is None and postgres_dsn:
            import psycopg2

            self._postgres_conn = psycopg2.connect(postgres_dsn)
            self._ensure_postgres_tables()

        self._mongo_col = mongo_collection
        if self.backend in ("mongo", "mongodb") and self._mongo_col is None and mongo_client:
            db = mongo_client.get_default_database()
            self._mongo_col = db[self.tool_table_name]

        self._firestore_col = firestore_collection

    def _ensure_postgres_tables(self) -> None:
        if self._postgres_conn is None:
            return
        try:
            with self._postgres_conn.cursor() as cur:
                cur.execute(
                    f"""
                    CREATE TABLE IF NOT EXISTS {self.global_table_name} (
                        policy_id VARCHAR(128) PRIMARY KEY,
                        definition JSONB NOT NULL,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE IF NOT EXISTS {self.tool_table_name} (
                        tool_name VARCHAR(128) PRIMARY KEY,
                        definition JSONB NOT NULL,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    """
                )
            self._postgres_conn.commit()
        except Exception as exc:
            logger.warning("Could not auto-create postgres policy tables: %s", exc)

    # --------------------------------------------------------- Global Policy
    def get_global_policy(self) -> GlobalPolicy:
        with self._lock:
            if self.backend == "redis" and self._redis is not None:
                raw = self._redis.get(f"{self.global_table_name}:active")
                if raw:
                    try:
                        return GlobalPolicy.from_dict(json.loads(raw))
                    except Exception:
                        pass

            if self.backend in ("postgres", "postgresql") and self._postgres_conn is not None:
                try:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(
                            f"SELECT definition FROM {self.global_table_name} LIMIT 1;"
                        )
                        row = cur.fetchone()
                        if row and row[0]:
                            raw_def = row[0] if isinstance(row[0], dict) else json.loads(row[0])
                            return GlobalPolicy.from_dict(raw_def)
                except Exception:
                    pass

            return self._global_policy

    def set_global_policy(self, policy: GlobalPolicy) -> None:
        with self._lock:
            self._global_policy = policy

            if self.backend == "redis" and self._redis is not None:
                serialized = json.dumps(policy.to_dict(), default=str)
                self._redis.set(f"{self.global_table_name}:active", serialized)

            if self.backend in ("postgres", "postgresql") and self._postgres_conn is not None:
                try:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(
                            f"""
                            INSERT INTO {self.global_table_name} (policy_id, definition, updated_at)
                            VALUES (%s, %s, CURRENT_TIMESTAMP)
                            ON CONFLICT (policy_id) DO UPDATE SET definition = EXCLUDED.definition, updated_at = CURRENT_TIMESTAMP;
                            """,
                            (policy.policy_id, json.dumps(policy.to_dict(), default=str)),
                        )
                    self._postgres_conn.commit()
                except Exception as exc:
                    logger.warning("Failed to store global policy in postgres: %s", exc)

    # ----------------------------------------------------------- Tool Policy
    def get_tool_policy(self, tool_name: str) -> Optional[ToolPolicy]:
        clean_name = str(tool_name or "").strip()
        if not clean_name:
            return None

        with self._lock:
            if self.backend == "redis" and self._redis is not None:
                raw = self._redis.hget(self.tool_table_name, clean_name)
                if raw:
                    try:
                        return ToolPolicy.from_dict(json.loads(raw))
                    except Exception:
                        pass

            if self.backend in ("postgres", "postgresql") and self._postgres_conn is not None:
                try:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(
                            f"SELECT definition FROM {self.tool_table_name} WHERE tool_name = %s;",
                            (clean_name,),
                        )
                        row = cur.fetchone()
                        if row and row[0]:
                            raw_def = row[0] if isinstance(row[0], dict) else json.loads(row[0])
                            return ToolPolicy.from_dict(raw_def)
                except Exception:
                    pass

            return self._tool_policies.get(clean_name)

    def set_tool_policy(self, policy: ToolPolicy) -> None:
        clean_name = str(policy.tool_name).strip()
        with self._lock:
            self._tool_policies[clean_name] = policy

            if self.backend == "redis" and self._redis is not None:
                serialized = json.dumps(policy.to_dict(), default=str)
                try:
                    self._redis.hset(self.tool_table_name, clean_name, serialized)
                except TypeError:
                    self._redis.hset(self.tool_table_name, mapping={clean_name: serialized})

            if self.backend in ("postgres", "postgresql") and self._postgres_conn is not None:
                try:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(
                            f"""
                            INSERT INTO {self.tool_table_name} (tool_name, definition, updated_at)
                            VALUES (%s, %s, CURRENT_TIMESTAMP)
                            ON CONFLICT (tool_name) DO UPDATE SET definition = EXCLUDED.definition, updated_at = CURRENT_TIMESTAMP;
                            """,
                            (clean_name, json.dumps(policy.to_dict(), default=str)),
                        )
                    self._postgres_conn.commit()
                except Exception as exc:
                    logger.warning("Failed to store tool policy in postgres: %s", exc)

    def ensure_tool_policy(
        self, tool_name: str, default_if_missing: Optional[ToolPolicy] = None
    ) -> ToolPolicy:
        """
        Ensures that an associated empty or default policy item exists in the `tool_policy` table.
        Called automatically when a tool is defined in the tool registry.
        """
        clean_name = str(tool_name or "").strip()
        existing = self.get_tool_policy(clean_name)
        if existing is not None:
            return existing

        new_policy = (
            default_if_missing
            if default_if_missing is not None
            else ToolPolicy(tool_name=clean_name, is_empty=True)
        )
        self.set_tool_policy(new_policy)
        return new_policy

    def list_tool_policies(self) -> List[ToolPolicy]:
        with self._lock:
            if self.backend == "redis" and self._redis is not None:
                all_raw = self._redis.hgetall(self.tool_table_name)
                res: List[ToolPolicy] = []
                for _, raw in all_raw.items():
                    try:
                        res.append(ToolPolicy.from_dict(json.loads(raw)))
                    except Exception:
                        pass
                return res

            return list(self._tool_policies.values())

    def delete_tool_policy(self, tool_name: str) -> bool:
        clean_name = str(tool_name or "").strip()
        with self._lock:
            existed = clean_name in self._tool_policies
            self._tool_policies.pop(clean_name, None)
            if self.backend == "redis" and self._redis is not None:
                self._redis.hdel(self.tool_table_name, clean_name)
            return existed


class PolicyManager:
    """
    Evaluates policies before tool dispatch (`call_api` and `call_from_config`).
    Applies precedence, triggers, authentication checks, registry-only constraints,
    HITL validation, and data masking.
    """

    def __init__(
        self,
        store: Optional[PolicyStore] = None,
        behavior: Optional[PolicyBehavior] = None,
    ) -> None:
        self.store = store or PolicyStore()
        self.behavior = behavior or PolicyBehavior()
        self._pending_approvals: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.RLock()

    def evaluate_request(
        self,
        *,
        tool_name: Optional[str] = None,
        method: str = "GET",
        url: str = "",
        headers: Optional[Dict[str, Any]] = None,
        inputs: Optional[Dict[str, Any]] = None,
        is_inline_config: bool = False,
        is_file_path: bool = False,
        is_registered_tool: bool = False,
        authenticated: bool = False,
        agent_id: Optional[str] = None,
        agent_token: Optional[str] = None,
        approval_id: Optional[str] = None,
        is_call_api: bool = False,
    ) -> PolicyEvaluationResult:
        """
        Validates the inbound tool request against global and tool policies.
        """
        req_headers = dict(headers or {})
        req_inputs = dict(inputs or {})

        global_pol = self.store.get_global_policy()
        tool_pol: Optional[ToolPolicy] = None
        if tool_name:
            tool_pol = self.store.get_tool_policy(tool_name)

        eff = self.behavior.merge(global_pol, tool_pol)

        # 1. Registry-Only Enforcement (call_from_config & call_api)
        if eff.get("registry_only"):
            if is_inline_config or is_file_path:
                return PolicyEvaluationResult(
                    decision=PolicyDecision.DENY,
                    allowed=False,
                    status_code=400,
                    reason="registry_only_violation",
                    details={
                        "error": (
                            "Registry-only execution is enforced by server policy. "
                            "Inline configurations and local file paths are forbidden; "
                            "supply an authorized tool_name from the database registry."
                        )
                    },
                )
            if not is_registered_tool and tool_name:
                return PolicyEvaluationResult(
                    decision=PolicyDecision.DENY,
                    allowed=False,
                    status_code=404,
                    reason="unregistered_tool",
                    details={
                        "error": f"Tool '{tool_name}' is not registered in the database registry."
                    },
                )

        # 2. call_api Restrictions
        if is_call_api or not tool_name:  # Directly invoked via call_api
            if eff.get("disable_call_api"):
                return PolicyEvaluationResult(
                    decision=PolicyDecision.DENY,
                    allowed=False,
                    status_code=403,
                    reason="call_api_disabled",
                    details={"error": "Direct call_api execution is disabled by global server policy."},
                )
            if eff.get("call_api_restricted_to_registry") and not is_registered_tool:
                return PolicyEvaluationResult(
                    decision=PolicyDecision.DENY,
                    allowed=False,
                    status_code=403,
                    reason="call_api_unregistered_endpoint",
                    details={
                        "error": (
                            f"call_api to unregistered endpoint '{url}' is blocked by policy. "
                            "Only registered tools in the database registry may be invoked."
                        )
                    },
                )

        # 3. Mandatory Authentication Enforcement
        if eff.get("require_authentication"):
            if not authenticated:
                return PolicyEvaluationResult(
                    decision=PolicyDecision.DENY,
                    allowed=False,
                    status_code=401,
                    reason="unauthenticated_call",
                    details={
                        "error": "Authentication is required by policy. Supply a valid agent or user session credentials."
                    },
                )
            # Verify token presence if agent_id is provided and token is required
            auth_cfg = eff.get("authentication") or {}
            if agent_id and auth_cfg.get("require_agent_token", True) and not str(agent_token or "").strip():
                return PolicyEvaluationResult(
                    decision=PolicyDecision.DENY,
                    allowed=False,
                    status_code=401,
                    reason="missing_agent_token",
                    details={"error": "Missing required agent_token for authenticated agent."},
                )

        # 4. Input Constraints in Policy
        inp_rules = eff.get("inputs") or {}
        required_inputs = inp_rules.get("required") or []
        for req_f in required_inputs:
            if req_f not in req_inputs or req_inputs[req_f] is None:
                return PolicyEvaluationResult(
                    decision=PolicyDecision.DENY,
                    allowed=False,
                    status_code=400,
                    reason="missing_required_input",
                    details={"error": f"Required input field '{req_f}' missing according to policy."},
                )
        forbidden_inputs = inp_rules.get("forbidden") or []
        for forb_f in forbidden_inputs:
            if forb_f in req_inputs:
                return PolicyEvaluationResult(
                    decision=PolicyDecision.DENY,
                    allowed=False,
                    status_code=400,
                    reason="forbidden_input_present",
                    details={"error": f"Forbidden input field '{forb_f}' present according to policy."},
                )

        # 5. Header Constraints in Policy
        hdr_rules = eff.get("headers") or {}
        required_headers = hdr_rules.get("required") or []
        norm_req_headers = {str(k).lower(): v for k, v in req_headers.items()}
        for req_h in required_headers:
            if str(req_h).lower() not in norm_req_headers:
                return PolicyEvaluationResult(
                    decision=PolicyDecision.DENY,
                    allowed=False,
                    status_code=400,
                    reason="missing_required_header",
                    details={"error": f"Required header '{req_h}' missing according to policy."},
                )

        # 6. HITL Gating (Human Approval Required)
        if eff.get("require_hitl"):
            if approval_id and self.is_approved(approval_id):
                logger.info("HITL approval %s verified for tool %s", approval_id, tool_name or url)
            else:
                new_approval_id = f"appr_{uuid.uuid4().hex[:16]}"
                with self._lock:
                    self._pending_approvals[new_approval_id] = {
                        "approval_id": new_approval_id,
                        "tool_name": tool_name,
                        "method": method,
                        "url": url,
                        "inputs": copy.deepcopy(req_inputs),
                        "headers": copy.deepcopy(req_headers),
                        "agent_id": agent_id,
                        "created_at": time.time(),
                        "status": "pending_human_approval",
                    }
                return PolicyEvaluationResult(
                    decision=PolicyDecision.REQUEST_VALIDATION,
                    allowed=False,
                    status_code=202,
                    reason="human_approval_required",
                    approval_id=new_approval_id,
                    details={
                        "status": "pending_human_approval",
                        "approval_id": new_approval_id,
                        "message": (
                            f"Execution of tool '{tool_name or url}' requires Human-in-the-Loop (HITL) "
                            f"approval before outbound dispatch. Approval ID: '{new_approval_id}'."
                        ),
                    },
                )

        # 7. Evaluate Conditional Triggers
        triggers = eff.get("triggers") or []
        for raw_t in triggers:
            trig = raw_t if isinstance(raw_t, PolicyTrigger) else PolicyTrigger.from_dict(raw_t)
            matched, dec, reason = trig.evaluate(req_headers, req_inputs)
            if matched and dec is not None:
                if dec == PolicyDecision.DENY:
                    return PolicyEvaluationResult(
                        decision=PolicyDecision.DENY,
                        allowed=False,
                        status_code=403,
                        reason=reason or "policy_trigger_denied",
                        details={"error": reason or f"Denied by policy trigger '{trig.name}'."},
                    )
                if dec == PolicyDecision.REQUEST_VALIDATION:
                    if approval_id and self.is_approved(approval_id):
                        logger.info("HITL trigger approval %s verified for trigger %s", approval_id, trig.name)
                        continue
                    new_approval_id = f"appr_{uuid.uuid4().hex[:16]}"
                    with self._lock:
                        self._pending_approvals[new_approval_id] = {
                            "approval_id": new_approval_id,
                            "trigger_name": trig.name,
                            "tool_name": tool_name,
                            "method": method,
                            "url": url,
                            "inputs": copy.deepcopy(req_inputs),
                            "headers": copy.deepcopy(req_headers),
                            "agent_id": agent_id,
                            "created_at": time.time(),
                            "status": "pending_human_approval",
                        }
                    return PolicyEvaluationResult(
                        decision=PolicyDecision.REQUEST_VALIDATION,
                        allowed=False,
                        status_code=202,
                        reason=reason or "trigger_human_approval_required",
                        approval_id=new_approval_id,
                        details={
                            "status": "pending_human_approval",
                            "approval_id": new_approval_id,
                            "trigger": trig.name,
                            "message": (
                                f"Trigger '{trig.name}' matched. Human approval required before "
                                f"execution. Approval ID: '{new_approval_id}'."
                            ),
                        },
                    )

        # 8. Data Filtering / Masking Preparation for Logging & Observability
        df_cfg = eff.get("data_filtering") or {}
        sensitive_keys = df_cfg.get("sensitive_keys") or DEFAULT_SENSITIVE_KEYS
        masked_inputs = mask_sensitive_data(req_inputs, sensitive_keys=sensitive_keys)
        masked_headers = mask_sensitive_data(req_headers, sensitive_keys=sensitive_keys)

        return PolicyEvaluationResult(
            decision=PolicyDecision.EXECUTE,
            allowed=True,
            status_code=200,
            reason="policy_passed",
            masked_inputs=masked_inputs,
            masked_headers=masked_headers,
            logging_behavior=eff.get("logging_behavior"),
            effective_rate_limiting=eff.get("rate_limiting"),
            effective_throttling=eff.get("throttling"),
            effective_idempotency=eff.get("idempotency"),
        )

    def is_approved(self, approval_id: str) -> bool:
        """Checks if a request has been approved by a human."""
        if not approval_id:
            return False
        with self._lock:
            rec = self._pending_approvals.get(approval_id)
            return bool(rec and rec.get("status") == "approved")

    def approve_request(self, approval_id: str, approver: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Approves a pending HITL request, allowing outbound execution."""
        with self._lock:
            rec = self._pending_approvals.get(approval_id)
            if rec:
                rec["status"] = "approved"
                rec["approved_at"] = time.time()
                if approver:
                    rec["approver"] = approver
                return copy.deepcopy(rec)
        return None

    def reject_request(self, approval_id: str, reason: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Rejects a pending HITL request."""
        with self._lock:
            rec = self._pending_approvals.get(approval_id)
            if rec:
                rec["status"] = "rejected"
                rec["rejected_at"] = time.time()
                if reason:
                    rec["rejection_reason"] = reason
                return copy.deepcopy(rec)
        return None

    def get_pending_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._pending_approvals.get(approval_id))

    def list_pending_approvals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            res = list(self._pending_approvals.values())
            if status:
                res = [
                    r
                    for r in res
                    if r.get("status") == status
                    or (status == "pending" and r.get("status") == "pending_human_approval")
                ]
            return copy.deepcopy(res)
