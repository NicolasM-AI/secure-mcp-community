"""
Policy Manager for Secure MCP (`policy_manager.py`).

Coordinates policy evaluation, policy storage, hierarchy/precedence rules (superseding),
and Human-in-the-Loop (HITL) approval execution before tool dispatch.
"""

from __future__ import annotations

import copy
import logging
from pathlib import Path
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union

from hitl import ApprovalRecord, ApprovalStatus, HITLManager
from policy import (
    DEFAULT_SENSITIVE_KEYS,
    GlobalPolicy,
    PolicyBehavior,
    PolicyDecision,
    PolicyEvaluationResult,
    PolicyTrigger,
    ToolPolicy,
    mask_sensitive_data,
)
from policy_store import PolicyStore

logger = logging.getLogger("secure-mcp.policy_manager")


class PolicyManager:
    """
    Central Policy Manager for Secure MCP.

    Coordinates:
    1. `PolicyStore`: Multi-backend storage for global and tool policies.
    2. `PolicyBehavior`: Precedence, override rules, and policy merging (how policies supersede each other).
    3. `HITLManager`: Human-in-the-Loop approval lifecycle, timeouts, and review checks.
    4. Pre-flight tool request evaluation (`evaluate_request`).
    """

    def __init__(
        self,
        store: Optional[PolicyStore] = None,
        behavior: Optional[PolicyBehavior] = None,
        hitl_manager: Optional[HITLManager] = None,
    ) -> None:
        self.store = store or PolicyStore()
        self.behavior = behavior or PolicyBehavior()
        self.hitl_manager = hitl_manager or HITLManager()
        self._lock = threading.RLock()

    @property
    def hitl(self) -> HITLManager:
        """Shorthand accessor for the dedicated HITLManager."""
        return self.hitl_manager

    @property
    def _pending_approvals(self) -> Dict[str, Dict[str, Any]]:
        """Direct access to HITL manager approvals for backwards compatibility."""
        return self.hitl_manager._pending_approvals

    # =========================================================================
    # Policy Precedence & Superseding Configuration
    # =========================================================================

    def configure_precedence(
        self,
        *,
        tool_supersedes_global: Optional[bool] = None,
        override_strategy: Optional[str] = None,
        allowed_override_fields: Optional[Iterable[str]] = None,
        locked_fields: Optional[Iterable[str]] = None,
    ) -> Dict[str, Any]:
        """
        Configures how policies supersede each other in this server instance.
        """
        return self.behavior.configure_precedence(
            tool_supersedes_global=tool_supersedes_global,
            override_strategy=override_strategy,
            allowed_override_fields=allowed_override_fields,
            locked_fields=locked_fields,
        )

    def get_precedence_config(self) -> Dict[str, Any]:
        """Returns the active precedence and superseding configuration."""
        return self.behavior.get_precedence_config()

    # =========================================================================
    # Policy CRUD Convenience Methods
    # =========================================================================

    def get_global_policy(self) -> GlobalPolicy:
        """Retrieves the current server-wide global policy."""
        return self.store.get_global_policy()

    def set_global_policy(self, policy: Union[GlobalPolicy, Dict[str, Any]]) -> None:
        """Saves the global policy into the underlying policy store."""
        self.store.set_global_policy(policy)

    def get_tool_policy(self, tool_name: str) -> Optional[ToolPolicy]:
        """Retrieves a specific tool's policy, if configured."""
        return self.store.get_tool_policy(tool_name)

    def set_tool_policy(
        self,
        policy: Union[ToolPolicy, Dict[str, Any]],
        tool_name: Optional[str] = None,
    ) -> None:
        """Saves or updates a tool policy."""
        self.store.set_tool_policy(policy, tool_name=tool_name)

    def delete_tool_policy(self, tool_name: str) -> bool:
        """Deletes a tool policy."""
        return self.store.delete_tool_policy(tool_name)

    def list_tool_policies(self) -> List[ToolPolicy]:
        """Lists all tool policies from the store."""
        return self.store.list_tool_policies()

    def load_policies_file(self, path: Union[str, Path], overwrite: bool = True) -> Dict[str, int]:
        """Loads and imports policies from a JSON or YAML file."""
        return self.store.load_from_file(path, overwrite=overwrite)

    def export_policies_file(self, path: Union[str, Path], fmt: Optional[str] = None) -> None:
        """Exports all policies to a JSON or YAML file."""
        self.store.save_to_file(path, fmt=fmt)

    # =========================================================================
    # Human-in-the-Loop (HITL) Execution Delegation
    # =========================================================================

    def register_pending_approval(
        self,
        tool_name: Optional[str] = None,
        *,
        method: Optional[str] = None,
        url: Optional[str] = None,
        inputs: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, Any]] = None,
        agent_id: Optional[str] = None,
        user_id: Optional[str] = None,
        reason: Optional[str] = None,
        trigger_name: Optional[str] = None,
        hitl_config: Optional[Dict[str, Any]] = None,
        timeout_seconds: Optional[float] = None,
    ) -> str:
        """Explicitly registers a pending approval request via HITLManager."""
        record = self.hitl_manager.create_approval_request(
            tool_name=tool_name,
            method=method,
            url=url,
            inputs=inputs,
            headers=headers,
            agent_id=agent_id,
            user_id=user_id,
            reason=reason,
            trigger_name=trigger_name,
            hitl_config=hitl_config,
            timeout_seconds=timeout_seconds,
        )
        return record.approval_id

    def is_approved(self, approval_id: str) -> bool:
        """Checks if a request has been approved by a human and is valid."""
        return self.hitl_manager.is_approved(approval_id)

    def approve_request(
        self,
        approval_id: str,
        approver: Optional[str] = None,
        role: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Approves a pending HITL request, allowing outbound execution."""
        return self.hitl_manager.approve_request(
            approval_id, approver=approver, role=role, notes=notes
        )

    def reject_request(
        self,
        approval_id: str,
        reason: Optional[str] = None,
        rejected_by: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Rejects a pending HITL request."""
        return self.hitl_manager.reject_request(
            approval_id, reason=reason, rejected_by=rejected_by
        )

    def get_pending_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        """Returns details of a pending or completed approval request."""
        return self.hitl_manager.get_pending_approval(approval_id)

    def list_pending_approvals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        """Lists pending or historical approvals."""
        return self.hitl_manager.list_pending_approvals(status=status)

    # =========================================================================
    # Request Evaluation Pipeline
    # =========================================================================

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
        Applies precedence, triggers, authentication checks, registry-only constraints,
        HITL validation, and data masking.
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
        if is_call_api or not tool_name:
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
                hitl_cfg = eff.get("hitl_config") or {}
                record = self.hitl_manager.create_approval_request(
                    tool_name=tool_name,
                    method=method,
                    url=url,
                    inputs=req_inputs,
                    headers=req_headers,
                    agent_id=agent_id,
                    reason="human_approval_required",
                    hitl_config=hitl_cfg,
                )
                new_approval_id = record.approval_id
                return PolicyEvaluationResult(
                    decision=PolicyDecision.REQUEST_VALIDATION,
                    allowed=False,
                    status_code=202,
                    reason="human_approval_required",
                    approval_id=new_approval_id,
                    details={
                        "status": "pending_human_approval",
                        "approval_id": new_approval_id,
                        "hitl_config": copy.deepcopy(hitl_cfg),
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

                    record = self.hitl_manager.create_approval_request(
                        tool_name=tool_name,
                        method=method,
                        url=url,
                        inputs=req_inputs,
                        headers=req_headers,
                        agent_id=agent_id,
                        trigger_name=trig.name,
                        reason=reason or "trigger_human_approval_required",
                        hitl_config=eff.get("hitl_config"),
                    )
                    new_approval_id = record.approval_id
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
