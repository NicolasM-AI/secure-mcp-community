"""
Policy Framework for Secure MCP Community (`policy.py`).

Provides declarative, multi-tier security policy structures checked before
`call_api` and `call_from_config` (`call_api_from_config`):
- `Policy` (Abstract Base Class)
- `GlobalPolicy` (Server-wide constraints: registry-only mode, disabling/restricting call_api,
  mandatory authentication, global rate limits, HITL configuration, etc.)
- `ToolPolicy` (Per-tool constraints: custom inputs, headers, HITL validation triggers,
  HITL policy config, masking, and tool-level strategy overrides)
- `HITLConfig` (Configuration model defining how Human-in-the-Loop execution is conducted)
- `PolicyBehavior` (Precedence, locked vs overridable fields, merging policies)
- `PolicyDecision` (`EXECUTE`, `DENY`, `REQUEST_VALIDATION` for Human-in-the-Loop)
- `PolicyTrigger` (Conditional rule triggers on headers and inputs)
- `PolicyEvaluationResult` (Structured outcome of policy pre-flight checks)

Re-Exports:
- `HITLManager`, `ApprovalRecord`, `ApprovalStatus` (from `hitl.py`)
- `PolicyStore` (from `policy_store.py`)
- `PolicyManager` (from `policy_manager.py`)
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


def _get_nested(data: Dict[str, Any], path: str) -> Tuple[bool, Any]:
    """Retrieves a nested value using dot notation (e.g., 'user.id')."""
    if not isinstance(data, dict) or not path:
        return False, None
    parts = path.split(".")
    curr: Any = data
    for p in parts:
        if isinstance(curr, dict) and p in curr:
            curr = curr[p]
        else:
            return False, None
    return True, curr


@dataclass
class HITLConfig:
    """
    Configuration model specifying how Human-in-the-Loop (HITL) execution is conducted.

    Can be specified in GlobalPolicy (default rules) and overridden/extended in ToolPolicy.
    """

    enabled: bool = True
    timeout_seconds: Optional[float] = 3600.0
    required_roles: List[str] = field(default_factory=list)
    min_approvals: int = 1
    allow_self_approval: bool = False
    notification_channels: List[str] = field(default_factory=list)
    auto_action_on_timeout: str = "expire"  # "expire", "reject", "deny"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "timeout_seconds": self.timeout_seconds,
            "required_roles": list(self.required_roles),
            "min_approvals": self.min_approvals,
            "allow_self_approval": self.allow_self_approval,
            "notification_channels": list(self.notification_channels),
            "auto_action_on_timeout": self.auto_action_on_timeout,
            "metadata": copy.deepcopy(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> HITLConfig:
        return cls(
            enabled=bool(data.get("enabled", True)),
            timeout_seconds=(
                float(data["timeout_seconds"])
                if data.get("timeout_seconds") is not None
                else 3600.0
            ),
            required_roles=list(data.get("required_roles") or []),
            min_approvals=int(data.get("min_approvals", 1)),
            allow_self_approval=bool(data.get("allow_self_approval", False)),
            notification_channels=list(data.get("notification_channels") or []),
            auto_action_on_timeout=str(data.get("auto_action_on_timeout", "expire")),
            metadata=copy.deepcopy(data.get("metadata") or {}),
        )


class PolicyTrigger:
    """
    Evaluates dynamic conditional rules against request headers and inputs.
    Triggers can enforce human validation (HITL) or immediate denials.
    """

    def __init__(
        self,
        name: str,
        condition_type: str,
        target_field: str,
        target_value: Any = None,
        decision: PolicyDecision = PolicyDecision.REQUEST_VALIDATION,
        reason: Optional[str] = None,
        action_override: Optional[str] = None,
    ) -> None:
        self.name = name
        self.condition_type = condition_type.strip().lower()
        self.target_field = target_field
        self.target_value = target_value
        self.decision = decision
        self.reason = reason
        self.action_override = action_override

    def evaluate(
        self,
        headers: Dict[str, Any],
        inputs: Dict[str, Any],
    ) -> Tuple[bool, Optional[PolicyDecision], Optional[str]]:
        """
        Evaluates whether this trigger matches the request.
        Returns: (matched: bool, decision: Optional[PolicyDecision], reason: Optional[str])
        """
        ctype = self.condition_type
        target_f = self.target_field

        if ctype == "header_present":
            norm_headers = {str(k).lower(): v for k, v in headers.items()}
            if target_f.lower() in norm_headers:
                return True, self.decision, self.reason or f"Header '{target_f}' is present."
            return False, None, None

        if ctype == "header_equals":
            norm_headers = {str(k).lower(): str(v) for k, v in headers.items()}
            if norm_headers.get(target_f.lower()) == str(self.target_value):
                return (
                    True,
                    self.decision,
                    self.reason or f"Header '{target_f}' matches '{self.target_value}'.",
                )
            return False, None, None

        if ctype == "input_present":
            found, _ = _get_nested(inputs, target_f)
            if found:
                return True, self.decision, self.reason or f"Input '{target_f}' is present."
            return False, None, None

        if ctype == "input_equals":
            found, val = _get_nested(inputs, target_f)
            if found and str(val) == str(self.target_value):
                return (
                    True,
                    self.decision,
                    self.reason or f"Input '{target_f}' equals '{self.target_value}'.",
                )
            return False, None, None

        if ctype in ("input_regex", "regex_match"):
            found, val = _get_nested(inputs, target_f)
            if found and re.search(str(self.target_value), str(val)):
                return (
                    True,
                    self.decision,
                    self.reason or f"Input '{target_f}' matched regex pattern.",
                )
            return False, None, None

        if ctype in ("input_greater_than", "input_gt"):
            found, val = _get_nested(inputs, target_f)
            try:
                if found and float(val) > float(self.target_value):
                    return (
                        True,
                        self.decision,
                        self.reason or f"Input '{target_f}' ({val}) exceeds threshold {self.target_value}.",
                    )
            except (ValueError, TypeError):
                pass
            return False, None, None

        if ctype in ("input_less_than", "input_lt"):
            found, val = _get_nested(inputs, target_f)
            try:
                if found and float(val) < float(self.target_value):
                    return (
                        True,
                        self.decision,
                        self.reason or f"Input '{target_f}' ({val}) is below {self.target_value}.",
                    )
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
    token_control, data filtering/masking, and HITL execution.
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
        require_hitl: Optional[bool] = None,
        hitl_config: Optional[Union[HITLConfig, Dict[str, Any]]] = None,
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
        self.require_hitl = require_hitl
        if isinstance(hitl_config, HITLConfig):
            self.hitl_config: Optional[HITLConfig] = hitl_config
        elif isinstance(hitl_config, dict):
            self.hitl_config = HITLConfig.from_dict(hitl_config)
        else:
            self.hitl_config = None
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
    - `require_hitl`: Server-wide mandatory HITL gate if True.
    - `hitl_config`: Default HITL operational parameters (approvers, timeout, auto-action).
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
        require_hitl: Optional[bool] = None,
        hitl_config: Optional[Union[HITLConfig, Dict[str, Any]]] = None,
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
            require_hitl=require_hitl,
            hitl_config=hitl_config,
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

        if "require_authentication" not in self.authentication:
            self.authentication["require_authentication"] = require_authentication

    def to_dict(self) -> Dict[str, Any]:
        out = {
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
        }
        if self.require_hitl is not None:
            out["require_hitl"] = self.require_hitl
        if self.hitl_config is not None:
            out["hitl_config"] = (
                self.hitl_config.to_dict()
                if hasattr(self.hitl_config, "to_dict")
                else self.hitl_config
            )
        out.update(copy.deepcopy(self.extra_fields))
        return out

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
            require_hitl=data.get("require_hitl"),
            hitl_config=data.get("hitl_config"),
            triggers=data.get("triggers"),
            default_action=dec,
        )


class ToolPolicy(Policy):
    """
    Granular policy associated with a specific tool in the tool registry.
    Can customize rate limits, inputs, headers, masking, HITL approval triggers,
    and tool-specific HITL policy configurations.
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
        hitl_config: Optional[Union[HITLConfig, Dict[str, Any]]] = None,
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
            require_hitl=require_hitl,
            hitl_config=hitl_config,
            triggers=triggers,
            default_action=default_action,
        )
        self.tool_name = tool_name
        self.endpoint = endpoint
        self.is_empty = is_empty
        self.registry_only = registry_only
        self.disable_call_api = disable_call_api
        self.require_authentication = require_authentication
        self.extra_fields = kwargs

    def to_dict(self) -> Dict[str, Any]:
        out = {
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
        }
        if self.hitl_config is not None:
            out["hitl_config"] = (
                self.hitl_config.to_dict()
                if hasattr(self.hitl_config, "to_dict")
                else self.hitl_config
            )
        if self.registry_only is not None:
            out["registry_only"] = self.registry_only
        if self.disable_call_api is not None:
            out["disable_call_api"] = self.disable_call_api
        if self.require_authentication is not None:
            out["require_authentication"] = self.require_authentication
        out.update(copy.deepcopy(self.extra_fields))
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any], *, tool_name: Optional[str] = None) -> ToolPolicy:
        dec = data.get("default_action", PolicyDecision.EXECUTE.value)
        if not isinstance(dec, PolicyDecision):
            try:
                dec = PolicyDecision(str(dec).lower())
            except ValueError:
                dec = PolicyDecision.EXECUTE

        resolved_tool_name = str(
            tool_name or data.get("tool_name") or data.get("name") or "unknown_tool"
        )
        return cls(
            tool_name=resolved_tool_name,
            policy_id=data.get("policy_id"),
            endpoint=data.get("endpoint"),
            description=str(data.get("description") or ""),
            enabled=bool(data.get("enabled", True)),
            is_empty=bool(data.get("is_empty", False)),
            require_hitl=data.get("require_hitl"),
            hitl_config=data.get("hitl_config"),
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
      (e.g. throttling, rate_limiting, idempotency, custom inputs, headers, masking, HITL config).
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
        "hitl_config",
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
        override_strategy: str = "merge_prefer_tool",
    ) -> None:
        self.tool_supersedes_global = tool_supersedes_global
        self.override_strategy = override_strategy
        self.allowed_override_fields = set(
            allowed_override_fields or self.DEFAULT_ALLOWED_OVERRIDE_FIELDS
        )
        self.locked_fields = set(locked_fields or self.DEFAULT_LOCKED_FIELDS)

    def configure_precedence(
        self,
        *,
        tool_supersedes_global: Optional[bool] = None,
        override_strategy: Optional[str] = None,
        allowed_override_fields: Optional[Iterable[str]] = None,
        locked_fields: Optional[Iterable[str]] = None,
    ) -> Dict[str, Any]:
        """
        Dynamically configures how policies supersede each other.
        """
        if tool_supersedes_global is not None:
            self.tool_supersedes_global = bool(tool_supersedes_global)
        if allowed_override_fields is not None:
            self.allowed_override_fields = {
                str(f).strip().lower() for f in allowed_override_fields
            }
        if locked_fields is not None:
            self.locked_fields = {str(f).strip().lower() for f in locked_fields}
        if override_strategy:
            strat = str(override_strategy).strip().lower()
            self.override_strategy = strat
            if strat == "strict_global":
                self.tool_supersedes_global = False
            elif strat == "strict_tool":
                self.tool_supersedes_global = True
                self.locked_fields = set()
            elif strat == "merge_prefer_tool":
                self.tool_supersedes_global = True

        return self.get_precedence_config()

    def get_precedence_config(self) -> Dict[str, Any]:
        """Returns the active precedence and superseding configuration."""
        return {
            "tool_supersedes_global": self.tool_supersedes_global,
            "override_strategy": self.override_strategy,
            "allowed_override_fields": sorted(list(self.allowed_override_fields)),
            "locked_fields": sorted(list(self.locked_fields)),
        }

    def can_override(self, field_name: str, global_val: Any) -> bool:
        """
        Determines whether a tool policy can override a specific field given the global value.
        """
        clean = field_name.strip().lower()
        if clean in self.locked_fields:
            if clean == "require_authentication" and bool(global_val):
                return False
            if clean in (
                "registry_only",
                "disable_call_api",
                "call_api_restricted_to_registry",
            ) and bool(global_val):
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
                    base = copy.deepcopy(eff.get(fld) or {})
                    base.update(copy.deepcopy(t_val))
                    eff[fld] = base

        # Merge headers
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

        # Merge triggers
        eff_triggers = list(eff.get("triggers") or [])
        tool_triggers = list(tool_dict.get("triggers") or [])
        eff["triggers"] = eff_triggers + tool_triggers

        # Handle require_hitl override
        if tool_policy.require_hitl is not None and self.can_override("require_hitl", None):
            eff["require_hitl"] = tool_policy.require_hitl

        # Handle hitl_config merge
        if self.can_override("hitl_config", None):
            t_hitl = tool_dict.get("hitl_config")
            if t_hitl and isinstance(t_hitl, dict):
                base_hitl = copy.deepcopy(eff.get("hitl_config") or {})
                base_hitl.update(copy.deepcopy(t_hitl))
                eff["hitl_config"] = base_hitl

        # Re-enforce locked fields strictly from global policy!
        eff["require_authentication"] = global_policy.require_authentication
        eff["registry_only"] = global_policy.registry_only
        eff["disable_call_api"] = global_policy.disable_call_api
        eff["allow_call_api"] = global_policy.allow_call_api
        eff["call_api_restricted_to_registry"] = global_policy.call_api_restricted_to_registry

        return eff


# ---------------------------------------------------------------------------
# Re-Exports for Seamless Compatibility
# ---------------------------------------------------------------------------

try:
    from hitl import ApprovalRecord, ApprovalStatus, HITLManager
except ImportError:
    from .hitl import ApprovalRecord, ApprovalStatus, HITLManager

try:
    from policy_store import PolicyStore
except ImportError:
    from .policy_store import PolicyStore

try:
    from policy_manager import PolicyManager
except ImportError:
    from .policy_manager import PolicyManager
