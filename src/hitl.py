"""
Human-in-the-Loop (HITL) Execution Engine (`hitl.py`).

Provides lifecycle management, validation, tracking, and execution of
human approval gates for sensitive MCP tool dispatches and security policy triggers.

Components:
- `ApprovalStatus`: State enumeration for approval requests.
- `ApprovalRecord`: Structured model representing a pending or resolved approval.
- `HITLManager`: Thread-safe manager responsible for creating, tracking, approving,
  rejecting, and verifying human-in-the-loop requests, guided by policy HITL configurations.
"""

from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field
from enum import Enum
import logging
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Union
import uuid

logger = logging.getLogger("secure-mcp.hitl")


class ApprovalStatus(str, Enum):
    """Lifecycle status of a Human-in-the-Loop approval request."""

    PENDING = "pending_human_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


@dataclass
class ApprovalRecord:
    """Detailed record of a Human-in-the-Loop approval request."""

    approval_id: str
    tool_name: Optional[str] = None
    trigger_name: Optional[str] = None
    method: Optional[str] = None
    url: Optional[str] = None
    inputs: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, Any] = field(default_factory=dict)
    agent_id: Optional[str] = None
    user_id: Optional[str] = None
    reason: Optional[str] = None
    created_at: float = field(default_factory=time.time)
    expires_at: Optional[float] = None
    status: str = ApprovalStatus.PENDING.value
    approver: Optional[str] = None
    reviewed_by: Optional[str] = None
    approved_at: Optional[float] = None
    rejected_at: Optional[float] = None
    rejection_reason: Optional[str] = None
    hitl_config: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def is_expired(self, current_time: Optional[float] = None) -> bool:
        """Determines whether this approval request has exceeded its expiration window."""
        now = current_time or time.time()
        return bool(self.expires_at and now > self.expires_at)

    def to_dict(self) -> Dict[str, Any]:
        """Serializes the approval record into a clean dictionary."""
        data = asdict(self)
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ApprovalRecord:
        """Deserializes a dictionary into an ApprovalRecord instance."""
        valid_fields = {
            "approval_id",
            "tool_name",
            "trigger_name",
            "method",
            "url",
            "inputs",
            "headers",
            "agent_id",
            "user_id",
            "reason",
            "created_at",
            "expires_at",
            "status",
            "approver",
            "reviewed_by",
            "approved_at",
            "rejected_at",
            "rejection_reason",
            "hitl_config",
            "metadata",
        }
        kwargs = {k: copy.deepcopy(v) for k, v in data.items() if k in valid_fields}
        if "approval_id" not in kwargs:
            kwargs["approval_id"] = f"appr_{uuid.uuid4().hex[:16]}"
        return cls(**kwargs)


class HITLManager:
    """
    Execution engine for Human-in-the-Loop approvals.

    Coordinates the lifecycle of pending approval requests, enforces policy-defined
    HITL rules (such as timeout expiration, role validation, and self-approval restrictions),
    and records review audit metadata.
    """

    def __init__(self, default_timeout_seconds: float = 3600.0) -> None:
        self.default_timeout_seconds = default_timeout_seconds
        self._pending_approvals: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.RLock()

    def create_approval_request(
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
        metadata: Optional[Dict[str, Any]] = None,
    ) -> ApprovalRecord:
        """
        Creates and stores a new pending human approval request.
        Calculates expiration window if specified in parameters or policy HITL config.
        """
        cfg = dict(hitl_config or {})
        eff_timeout = timeout_seconds
        if eff_timeout is None and "timeout_seconds" in cfg:
            try:
                eff_timeout = float(cfg["timeout_seconds"])
            except (ValueError, TypeError):
                eff_timeout = None

        if eff_timeout is None:
            eff_timeout = self.default_timeout_seconds

        now = time.time()
        expires_at = now + eff_timeout if (eff_timeout and eff_timeout > 0) else None
        new_approval_id = f"appr_{uuid.uuid4().hex[:16]}"

        record = ApprovalRecord(
            approval_id=new_approval_id,
            tool_name=tool_name,
            trigger_name=trigger_name,
            method=method,
            url=url,
            inputs=copy.deepcopy(inputs or {}),
            headers=copy.deepcopy(headers or {}),
            agent_id=agent_id,
            user_id=user_id,
            reason=reason,
            created_at=now,
            expires_at=expires_at,
            status=ApprovalStatus.PENDING.value,
            hitl_config=cfg,
            metadata=copy.deepcopy(metadata or {}),
        )

        with self._lock:
            self._pending_approvals[new_approval_id] = record.to_dict()

        logger.info(
            "Created HITL approval request %s for tool=%s (timeout=%.1fs, expires_at=%s)",
            new_approval_id,
            tool_name or url,
            eff_timeout or 0,
            expires_at,
        )
        return record

    def is_approved(self, approval_id: str) -> bool:
        """
        Checks whether an approval request has been approved by a human
        and has not expired.
        """
        if not approval_id:
            return False

        with self._lock:
            rec = self._pending_approvals.get(approval_id)
            if not rec:
                return False

            # Check expiration
            expires_at = rec.get("expires_at")
            if expires_at and time.time() > float(expires_at):
                if rec.get("status") == ApprovalStatus.PENDING.value:
                    rec["status"] = ApprovalStatus.EXPIRED.value
                    logger.warning("HITL approval request %s has expired.", approval_id)
                return False

            return bool(rec.get("status") == ApprovalStatus.APPROVED.value)

    def approve_request(
        self,
        approval_id: str,
        approver: Optional[str] = None,
        role: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Approves a pending HITL request, validating against policy-defined constraints
        (such as required roles or self-approval bans).
        """
        with self._lock:
            rec = self._pending_approvals.get(approval_id)
            if not rec:
                return None

            # Check expiration
            expires_at = rec.get("expires_at")
            if expires_at and time.time() > float(expires_at):
                rec["status"] = ApprovalStatus.EXPIRED.value
                logger.warning("Attempted to approve expired request %s.", approval_id)
                return None

            hitl_cfg = rec.get("hitl_config") or {}

            # Self-approval restriction check
            allow_self = hitl_cfg.get("allow_self_approval", False)
            if not allow_self and approver:
                if approver == rec.get("agent_id") or approver == rec.get("user_id"):
                    logger.warning(
                        "Self-approval denied for approval_id %s by %s.",
                        approval_id,
                        approver,
                    )
                    return None

            # Role restriction check
            required_roles = hitl_cfg.get("required_roles") or []
            if required_roles and role:
                if role not in required_roles:
                    logger.warning(
                        "Approval denied for %s: role '%s' not in required roles %s.",
                        approval_id,
                        role,
                        required_roles,
                    )
                    return None

            now = time.time()
            rec["status"] = ApprovalStatus.APPROVED.value
            rec["approved_at"] = now
            if approver:
                rec["approver"] = approver
                rec["reviewed_by"] = approver
            if role:
                rec["approver_role"] = role
            if notes:
                rec["approval_notes"] = notes

            logger.info("HITL approval request %s approved by %s.", approval_id, approver or "system")
            return copy.deepcopy(rec)

    def reject_request(
        self,
        approval_id: str,
        reason: Optional[str] = None,
        rejected_by: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Rejects a pending HITL request."""
        with self._lock:
            rec = self._pending_approvals.get(approval_id)
            if not rec:
                return None

            now = time.time()
            rec["status"] = ApprovalStatus.REJECTED.value
            rec["rejected_at"] = now
            if reason:
                rec["rejection_reason"] = reason
            if rejected_by:
                rec["rejected_by"] = rejected_by
                rec["reviewed_by"] = rejected_by

            logger.info(
                "HITL approval request %s rejected by %s: %s",
                approval_id,
                rejected_by or "system",
                reason,
            )
            return copy.deepcopy(rec)

    def cancel_request(self, approval_id: str, reason: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Cancels a pending HITL request."""
        with self._lock:
            rec = self._pending_approvals.get(approval_id)
            if not rec:
                return None

            rec["status"] = ApprovalStatus.CANCELLED.value
            rec["cancelled_at"] = time.time()
            if reason:
                rec["cancel_reason"] = reason
            return copy.deepcopy(rec)

    def get_pending_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        """Returns the current state of an approval request."""
        with self._lock:
            rec = self._pending_approvals.get(approval_id)
            if not rec:
                return None
            # Update status if expired
            expires_at = rec.get("expires_at")
            if (
                expires_at
                and time.time() > float(expires_at)
                and rec.get("status") == ApprovalStatus.PENDING.value
            ):
                rec["status"] = ApprovalStatus.EXPIRED.value
            return copy.deepcopy(rec)

    def list_pending_approvals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        """Lists approval requests, optionally filtered by status."""
        now = time.time()
        with self._lock:
            # Check and update expirations
            for rec in self._pending_approvals.values():
                exp = rec.get("expires_at")
                if exp and now > float(exp) and rec.get("status") == ApprovalStatus.PENDING.value:
                    rec["status"] = ApprovalStatus.EXPIRED.value

            results = list(self._pending_approvals.values())
            if status:
                norm_status = status.strip().lower()
                if norm_status in ("pending", "pending_human_approval"):
                    results = [
                        r for r in results if r.get("status") == ApprovalStatus.PENDING.value
                    ]
                else:
                    results = [
                        r for r in results if str(r.get("status", "")).lower() == norm_status
                    ]

            return copy.deepcopy(results)

    def cleanup_expired(self) -> int:
        """Marks all overdue pending approvals as expired. Returns count of expired requests."""
        now = time.time()
        count = 0
        with self._lock:
            for rec in self._pending_approvals.values():
                exp = rec.get("expires_at")
                if exp and now > float(exp) and rec.get("status") == ApprovalStatus.PENDING.value:
                    rec["status"] = ApprovalStatus.EXPIRED.value
                    count += 1
        return count
