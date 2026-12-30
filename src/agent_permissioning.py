"""
Agent Permissioning, Permission Controller, and Permission Request Handler (`agent_permissioning.py`).

Provides:
1. `AgentPermissioning` (aliased as `AgentPermissionning`): Enables the MCP server to:
   - Approve permissions an agent asked for during onboarding or runtime requests,
   - Add more permissions (`add_permissions`),
   - Remove specific permissions (`remove_permissions`),
   - Add all permissions (`add_all_permissions`),
   - Remove all permissions (`remove_all_permissions`).
2. `PermissionController`: Validates incoming MCP / API requests against an agent's
   onboarding status, token/IP bindings, and currently granted permissions.
3. `PermissionRequestHandler`: Enables onboarded agents to dynamically request new
   endpoint or tool permissions and tracks approval/rejection lifecycle.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from enum import Enum
import fnmatch
import hmac
import ipaddress
import logging
import re
import secrets
import threading
import time
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Set, Tuple, Union
from urllib.parse import urlparse

if TYPE_CHECKING:
    from agent_onboarding import AgentOnboarding, AgentRecord

logger = logging.getLogger("secure-mcp.agent_permissioning")

WILDCARD_ALL = "*"
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "*"})
DISCOVERY_MCP_TOOLS = frozenset({"list_tools", "filter_tools", "search_tools"})


# ---------------------------------------------------------------------------
# Permission Normalization & Request Matching Helpers
# ---------------------------------------------------------------------------


def _extract_path(url_or_path: str) -> str:
    """Extracts and normalizes the URL path from a full URL or relative path."""
    raw = url_or_path.strip()
    if not raw:
        return "/"
    # Normalize multi-brace templates `{{param}}` -> `{param}` before urlparse
    normalized_braces = re.sub(r"\{+([a-zA-Z0-9_.\-]+)\}+", r"{\1}", raw)
    if normalized_braces.startswith(("http://", "https://")):
        parsed = urlparse(normalized_braces)
        path = parsed.path or "/"
    else:
        path = normalized_braces.split("?", 1)[0]
        if not path.startswith("/"):
            path = "/" + path
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return path


def normalize_permission(raw: str) -> str:
    """
    Normalizes a permission descriptor into a canonical representation:
    - `"*"` / `"all"` -> `"*"`
    - `"GET https://api.example.com/v1/users/{{id}}"` -> `"GET /v1/users/{id}"`
    - `"/v1/users/"` -> `"/v1/users"`
    - `"https://api.example.com/v1/users"` -> `"/v1/users"`
    - `"get_exchange_rate"` -> `"get_exchange_rate"` (tool name)
    """
    val = str(raw or "").strip()
    if not val:
        raise ValueError("Permission entry cannot be an empty string.")
    if val == "*" or val.lower() in ("all", "*/*", "* *"):
        return WILDCARD_ALL

    # Check `"METHOD /path"` or `"METHOD https://..."`
    parts = val.split(None, 1)
    if len(parts) == 2 and parts[0].upper() in HTTP_METHODS:
        method_part = parts[0].upper()
        target_part = parts[1].strip()
        if target_part == "*":
            return f"{method_part} *"
        if target_part.startswith(("/", "http://", "https://")):
            return f"{method_part} {_extract_path(target_part)}"
        return f"{method_part} {target_part}"

    if val.startswith(("http://", "https://", "/")):
        return _extract_path(val)

    return val


def _path_pattern_matches(pattern_path: str, candidate_path: str) -> bool:
    """
    Matches `pattern_path` (which may contain `{param}` placeholders or `*` globs)
    against `candidate_path` (concrete path or template path).
    """
    if pattern_path == "*" or pattern_path == "/*" and candidate_path == "/":
        return True
    if pattern_path == candidate_path:
        return True

    # Convert `{param}` segments and `*` wildcards into a regex
    # Escape everything first, then restore `\{[^}]+\}` and `\*`
    escaped = re.escape(pattern_path)
    regex_str = re.sub(r"\\\{[a-zA-Z0-9_.\\\-]+\\\}", r"[^/]+", escaped)
    regex_str = regex_str.replace(r"\*", r".*")
    try:
        if re.fullmatch(regex_str, candidate_path):
            return True
    except re.error:
        pass

    return fnmatch.fnmatch(candidate_path, pattern_path)


def permission_matches_request(
    granted_permission: str,
    *,
    method: Optional[str] = None,
    url: Optional[str] = None,
    tool_name: Optional[str] = None,
    url_template: Optional[str] = None,
) -> bool:
    """
    Evaluates whether a single canonical `granted_permission` authorizes a request
    described by `(method, url, tool_name, url_template)`.
    """
    perm = normalize_permission(granted_permission)
    if perm == WILDCARD_ALL:
        return True

    req_method = (method or "").strip().upper()
    req_tool = (tool_name or "").strip()

    # 1. Direct or wildcard tool name match (when permission is not a path or METHOD+path)
    if req_tool:
        if perm == req_tool or perm.lower() == req_tool.lower():
            return True
        if " " not in perm and not perm.startswith("/") and "*" in perm:
            if fnmatch.fnmatch(req_tool.lower(), perm.lower()):
                return True

    candidate_paths: List[str] = []
    if url:
        candidate_paths.append(_extract_path(url))
    if url_template:
        tmpl_path = _extract_path(url_template)
        if tmpl_path not in candidate_paths:
            candidate_paths.append(tmpl_path)

    # 2. `"METHOD target"` permission
    parts = perm.split(None, 1)
    if len(parts) == 2 and parts[0] in HTTP_METHODS:
        perm_method, perm_target = parts[0], parts[1]
        if perm_method != "*" and req_method and perm_method != req_method:
            return False
        if perm_target == "*":
            return bool(req_method or candidate_paths or req_tool)
        if perm_target.startswith("/"):
            return any(_path_pattern_matches(perm_target, cp) for cp in candidate_paths)
        if req_tool and fnmatch.fnmatch(req_tool.lower(), perm_target.lower()):
            return True
        return False

    # 3. Path-only permission (applies to any HTTP method on that path)
    if perm.startswith("/"):
        return any(_path_pattern_matches(perm, cp) for cp in candidate_paths)

    return False


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


class PermissionRequestStatus(str, Enum):
    """Lifecycle states of a permission request handled by `PermissionRequestHandler`."""

    PENDING = "pending"
    APPROVED = "approved"
    PARTIALLY_APPROVED = "partially_approved"
    REJECTED = "rejected"
    CANCELLED = "cancelled"


@dataclass
class AgentPermissionState:
    """Tracks granted, pending, and historical permissions for a single agent."""

    agent_id: str
    granted_permissions: List[str] = field(default_factory=list)
    pending_permissions: List[str] = field(default_factory=list)
    rejected_permissions: List[str] = field(default_factory=list)
    has_all_permissions: bool = False
    updated_at: float = field(default_factory=time.time)
    audit_log: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "has_all_permissions": self.has_all_permissions or (WILDCARD_ALL in self.granted_permissions),
            "granted_permissions": list(self.granted_permissions),
            "pending_permissions": list(self.pending_permissions),
            "rejected_permissions": list(self.rejected_permissions),
            "updated_at": self.updated_at,
            "audit_log": copy.deepcopy(self.audit_log),
        }


@dataclass
class PermissionCheckResult:
    """Result returned by `PermissionController.check_request`."""

    allowed: bool
    agent_id: Optional[str] = None
    status_code: int = 200
    reason: str = "permitted"
    matched_permission: Optional[str] = None
    pending_approval: bool = False
    target: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "allowed": self.allowed,
            "status_code": self.status_code,
            "http_code": self.status_code,
            "reason": self.reason,
        }
        if self.agent_id:
            out["agent_id"] = self.agent_id
        if self.matched_permission:
            out["matched_permission"] = self.matched_permission
        if self.pending_approval:
            out["pending_approval"] = True
        if self.target:
            out["target"] = self.target
        if self.details:
            out["details"] = dict(self.details)
        if not self.allowed:
            out["error"] = self.details.get("message") or f"Agent permission check failed: {self.reason}"
            out["success"] = False
        return out


@dataclass
class PermissionRequest:
    """Represents a runtime request by an agent for additional MCP permissions."""

    request_id: str
    agent_id: str
    requested_permissions: List[str]
    reason: Optional[str] = None
    status: PermissionRequestStatus = PermissionRequestStatus.PENDING
    approved_permissions: List[str] = field(default_factory=list)
    rejected_permissions: List[str] = field(default_factory=list)
    already_granted_permissions: List[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    resolved_at: Optional[float] = None
    resolved_by: Optional[str] = None
    resolution_note: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "agent_id": self.agent_id,
            "requested_permissions": list(self.requested_permissions),
            "reason": self.reason,
            "status": self.status.value,
            "approved_permissions": list(self.approved_permissions),
            "rejected_permissions": list(self.rejected_permissions),
            "already_granted_permissions": list(self.already_granted_permissions),
            "created_at": self.created_at,
            "resolved_at": self.resolved_at,
            "resolved_by": self.resolved_by,
            "resolution_note": self.resolution_note,
        }


# ---------------------------------------------------------------------------
# 1. AgentPermissioning
# ---------------------------------------------------------------------------


class AgentPermissioning:
    """
    Manages endpoint and tool permissions for onboarded agents.

    Capabilities:
    - Queue requested permissions (`register_requested_permissions`)
    - Approve permissions the agent is asking (`approve_permissions`)
    - Reject pending permissions (`reject_permissions`)
    - Add more permissions (`add_permissions`)
    - Remove specific permissions (`remove_permissions`)
    - Add all permissions (`add_all_permissions`)
    - Remove all permissions (`remove_all_permissions`)
    """

    def __init__(
        self,
        *,
        known_endpoints_provider: Optional[Any] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._states: Dict[str, AgentPermissionState] = {}
        self._known_endpoints_provider = known_endpoints_provider

    def _get_or_create_state(self, agent_id: str) -> AgentPermissionState:
        aid = str(agent_id or "").strip()
        if not aid:
            raise ValueError("agent_id must be a non-empty string.")
        state = self._states.get(aid)
        if state is None:
            state = AgentPermissionState(agent_id=aid)
            self._states[aid] = state
        return state

    @staticmethod
    def _normalize_list(permissions: Union[str, Iterable[str]]) -> List[str]:
        if isinstance(permissions, str):
            raw_items = [permissions]
        else:
            raw_items = list(permissions)
        normalized: List[str] = []
        for item in raw_items:
            if item is None or str(item).strip() == "":
                continue
            canon = normalize_permission(str(item))
            if canon not in normalized:
                normalized.append(canon)
        return normalized

    def _record_audit(
        self,
        state: AgentPermissionState,
        action: str,
        permissions: List[str],
        actor: str = "server",
        note: Optional[str] = None,
    ) -> None:
        now = time.time()
        state.updated_at = now
        entry: Dict[str, Any] = {
            "timestamp": now,
            "action": action,
            "permissions": list(permissions),
            "actor": actor,
        }
        if note:
            entry["note"] = note
        state.audit_log.append(entry)

    def _collect_known_catalog(
        self,
        available_endpoints: Optional[Iterable[str]] = None,
    ) -> List[str]:
        catalog: List[str] = []
        if available_endpoints is not None:
            catalog.extend(self._normalize_list(available_endpoints))
        if self._known_endpoints_provider is not None:
            tools_attr = getattr(self._known_endpoints_provider, "tools", None)
            if isinstance(tools_attr, list):
                for tool in tools_attr:
                    if not isinstance(tool, dict):
                        continue
                    t_name = tool.get("identity", {}).get("name")
                    if t_name:
                        canon_name = normalize_permission(t_name)
                        if canon_name not in catalog:
                            catalog.append(canon_name)
                    conn = tool.get("connection", {})
                    t_url = conn.get("url")
                    t_method = conn.get("method", "GET")
                    if t_url:
                        canon_ep = normalize_permission(f"{t_method} {t_url}")
                        if canon_ep not in catalog:
                            catalog.append(canon_ep)
        return catalog

    def register_requested_permissions(
        self,
        agent_id: str,
        permissions: Union[str, Iterable[str]],
        *,
        actor: str = "agent",
    ) -> Dict[str, List[str]]:
        """
        Records permissions an agent is asking for (e.g. during onboarding or via
        `PermissionRequestHandler`). Returns `{"newly_pending": [...], "already_granted": [...]}`.
        """
        norm_perms = self._normalize_list(permissions)
        with self._lock:
            state = self._get_or_create_state(agent_id)
            newly_pending: List[str] = []
            already_granted: List[str] = []

            for perm in norm_perms:
                if state.has_all_permissions or perm in state.granted_permissions:
                    already_granted.append(perm)
                    continue
                if perm in state.rejected_permissions:
                    state.rejected_permissions.remove(perm)
                if perm not in state.pending_permissions:
                    state.pending_permissions.append(perm)
                newly_pending.append(perm)

            if newly_pending:
                self._record_audit(state, "requested", newly_pending, actor=actor)
            return {
                "newly_pending": newly_pending,
                "already_granted": already_granted,
            }

    def approve_permissions(
        self,
        agent_id: str,
        permissions: Optional[Union[str, Iterable[str]]] = None,
        *,
        approved_by: str = "server",
        note: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Approves permissions the agent is asking for.
        If `permissions` is None, approves ALL currently pending permissions for `agent_id`.
        Otherwise, approves the specified permissions (moving them from pending to granted).
        """
        with self._lock:
            state = self._get_or_create_state(agent_id)
            targets = (
                list(state.pending_permissions)
                if permissions is None
                else self._normalize_list(permissions)
            )
            approved: List[str] = []
            for perm in targets:
                if perm in state.pending_permissions:
                    state.pending_permissions.remove(perm)
                if perm in state.rejected_permissions:
                    state.rejected_permissions.remove(perm)
                if perm == WILDCARD_ALL:
                    state.has_all_permissions = True
                if perm not in state.granted_permissions:
                    state.granted_permissions.append(perm)
                approved.append(perm)

            if approved:
                self._record_audit(
                    state, "approved", approved, actor=approved_by, note=note
                )
            return state.to_dict()

    approve_requested_permissions = approve_permissions

    def reject_permissions(
        self,
        agent_id: str,
        permissions: Optional[Union[str, Iterable[str]]] = None,
        *,
        rejected_by: str = "server",
        reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Rejects pending permissions (all pending if `permissions` is None, or a specific list)."""
        with self._lock:
            state = self._get_or_create_state(agent_id)
            targets = (
                list(state.pending_permissions)
                if permissions is None
                else self._normalize_list(permissions)
            )
            rejected: List[str] = []
            for perm in targets:
                if perm in state.pending_permissions:
                    state.pending_permissions.remove(perm)
                if perm not in state.rejected_permissions and perm not in state.granted_permissions:
                    state.rejected_permissions.append(perm)
                rejected.append(perm)

            if rejected:
                self._record_audit(
                    state, "rejected", rejected, actor=rejected_by, note=reason
                )
            return state.to_dict()

    reject_requested_permissions = reject_permissions

    def add_permissions(
        self,
        agent_id: str,
        permissions: Union[str, Iterable[str]],
        *,
        added_by: str = "server",
        note: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Directly grants one or more additional permissions to `agent_id`."""
        norm_perms = self._normalize_list(permissions)
        with self._lock:
            state = self._get_or_create_state(agent_id)
            added: List[str] = []
            for perm in norm_perms:
                if perm == WILDCARD_ALL:
                    state.has_all_permissions = True
                if perm in state.pending_permissions:
                    state.pending_permissions.remove(perm)
                if perm in state.rejected_permissions:
                    state.rejected_permissions.remove(perm)
                if perm not in state.granted_permissions:
                    state.granted_permissions.append(perm)
                    added.append(perm)

            if added:
                self._record_audit(state, "added", added, actor=added_by, note=note)
            return state.to_dict()

    def add_permission(
        self,
        agent_id: str,
        permission: str,
        *,
        added_by: str = "server",
    ) -> Dict[str, Any]:
        """Convenience wrapper to grant a single permission."""
        return self.add_permissions(agent_id, [permission], added_by=added_by)

    def remove_permissions(
        self,
        agent_id: str,
        permissions: Union[str, Iterable[str]],
        *,
        removed_by: str = "server",
        note: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Removes specific granted (or pending) permissions from `agent_id`."""
        norm_perms = self._normalize_list(permissions)
        with self._lock:
            state = self._get_or_create_state(agent_id)
            removed: List[str] = []
            for perm in norm_perms:
                if perm == WILDCARD_ALL and state.has_all_permissions:
                    state.has_all_permissions = False
                    if WILDCARD_ALL not in removed:
                        removed.append(WILDCARD_ALL)
                if perm in state.granted_permissions:
                    state.granted_permissions.remove(perm)
                    if perm not in removed:
                        removed.append(perm)
                if perm in state.pending_permissions:
                    state.pending_permissions.remove(perm)

            if removed:
                self._record_audit(state, "removed", removed, actor=removed_by, note=note)
            return state.to_dict()

    def remove_permission(
        self,
        agent_id: str,
        permission: str,
        *,
        removed_by: str = "server",
    ) -> Dict[str, Any]:
        """Convenience wrapper to remove a single permission."""
        return self.remove_permissions(agent_id, [permission], removed_by=removed_by)

    def add_all_permissions(
        self,
        agent_id: str,
        *,
        available_endpoints: Optional[Iterable[str]] = None,
        added_by: str = "server",
        note: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Grants ALL permissions (`"*"` wildcard plus any known endpoints/tools from
        `available_endpoints` or the attached `ToolRegistry`) and clears pending items.
        """
        with self._lock:
            state = self._get_or_create_state(agent_id)
            state.has_all_permissions = True
            if WILDCARD_ALL not in state.granted_permissions:
                state.granted_permissions.insert(0, WILDCARD_ALL)

            catalog = self._collect_known_catalog(available_endpoints)
            for item in list(state.pending_permissions) + catalog:
                if item not in state.granted_permissions:
                    state.granted_permissions.append(item)

            state.pending_permissions.clear()
            state.rejected_permissions.clear()
            self._record_audit(
                state,
                "added_all",
                [WILDCARD_ALL] + catalog,
                actor=added_by,
                note=note,
            )
            return state.to_dict()

    grant_all_permissions = add_all_permissions

    def remove_all_permissions(
        self,
        agent_id: str,
        *,
        clear_pending: bool = True,
        removed_by: str = "server",
        note: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Revokes ALL granted permissions (including wildcard `"*"`) for `agent_id`."""
        with self._lock:
            state = self._get_or_create_state(agent_id)
            previously_granted = list(state.granted_permissions)
            state.has_all_permissions = False
            state.granted_permissions.clear()
            if clear_pending:
                state.pending_permissions.clear()
            self._record_audit(
                state,
                "removed_all",
                previously_granted or [WILDCARD_ALL],
                actor=removed_by,
                note=note,
            )
            return state.to_dict()

    revoke_all_permissions = remove_all_permissions

    def find_matching_permission(
        self,
        agent_id: str,
        *,
        method: Optional[str] = None,
        url: Optional[str] = None,
        tool_name: Optional[str] = None,
        url_template: Optional[str] = None,
    ) -> Optional[str]:
        """Returns the granted permission string authorizing the target request, or `None`."""
        with self._lock:
            state = self._states.get(str(agent_id or "").strip())
            if state is None:
                return None
            if state.has_all_permissions:
                return WILDCARD_ALL
            for perm in state.granted_permissions:
                if permission_matches_request(
                    perm,
                    method=method,
                    url=url,
                    tool_name=tool_name,
                    url_template=url_template,
                ):
                    return perm
            return None

    def is_permission_pending(
        self,
        agent_id: str,
        *,
        method: Optional[str] = None,
        url: Optional[str] = None,
        tool_name: Optional[str] = None,
        url_template: Optional[str] = None,
    ) -> bool:
        """Returns True if the target request matches one of the agent's pending permissions."""
        with self._lock:
            state = self._states.get(str(agent_id or "").strip())
            if state is None:
                return False
            return any(
                permission_matches_request(
                    perm,
                    method=method,
                    url=url,
                    tool_name=tool_name,
                    url_template=url_template,
                )
                for perm in state.pending_permissions
            )

    def has_permission(
        self,
        agent_id: str,
        *,
        method: Optional[str] = None,
        url: Optional[str] = None,
        tool_name: Optional[str] = None,
        url_template: Optional[str] = None,
    ) -> bool:
        """Boolean check whether `agent_id` has an active granted permission for the request."""
        return (
            self.find_matching_permission(
                agent_id,
                method=method,
                url=url,
                tool_name=tool_name,
                url_template=url_template,
            )
            is not None
        )

    def get_permissions(self, agent_id: str) -> Dict[str, Any]:
        """Returns a dictionary snapshot of `agent_id`'s permission state."""
        with self._lock:
            state = self._states.get(str(agent_id or "").strip())
            if state is None:
                return AgentPermissionState(agent_id=str(agent_id)).to_dict()
            return state.to_dict()

    def list_all_permissions(self) -> Dict[str, Dict[str, Any]]:
        """Returns permission snapshots keyed by `agent_id`."""
        with self._lock:
            return {aid: st.to_dict() for aid, st in self._states.items()}


# Spelling alias matching prompt spelling (`agent permissionning`)
AgentPermissionning = AgentPermissioning


# ---------------------------------------------------------------------------
# 2. PermissionController
# ---------------------------------------------------------------------------


class PermissionController:
    """
    Checks incoming MCP/API requests against onboarded agent status and existing
    agent permissions managed by `AgentPermissioning`.
    """

    def __init__(
        self,
        permissioning: AgentPermissioning,
        onboarding: Optional["AgentOnboarding"] = None,
        *,
        enforce_for_all_requests: bool = False,
        require_agent_token: bool = False,
        require_ip_match: bool = False,
        protect_discovery_tools: bool = False,
        exempt_tools: Optional[Iterable[str]] = None,
    ) -> None:
        self.permissioning = permissioning
        self.onboarding = onboarding
        self.enforce_for_all_requests = enforce_for_all_requests
        self.require_agent_token = require_agent_token
        self.require_ip_match = require_ip_match
        self.protect_discovery_tools = protect_discovery_tools
        self.exempt_tools: Set[str] = set(exempt_tools or ())

    @property
    def agent_registration(self) -> bool:
        """Alias for `self.enforce_for_all_requests`."""
        return self.enforce_for_all_requests

    @agent_registration.setter
    def agent_registration(self, value: bool) -> None:
        self.enforce_for_all_requests = bool(value)

    @property
    def require_agent_registration(self) -> bool:
        """Alias for `self.enforce_for_all_requests`."""
        return self.enforce_for_all_requests

    @require_agent_registration.setter
    def require_agent_registration(self, value: bool) -> None:
        self.enforce_for_all_requests = bool(value)

    def _describe_target(
        self,
        method: Optional[str],
        url: Optional[str],
        tool_name: Optional[str],
    ) -> str:
        if tool_name and url:
            return f"{tool_name} ({(method or 'GET').upper()} {_extract_path(url)})"
        if tool_name:
            return tool_name
        if url:
            return f"{(method or 'GET').upper()} {_extract_path(url)}"
        return method or "unknown_target"

    def check_request(
        self,
        request_or_agent_id: Optional[Union[str, Dict[str, Any], Any]] = None,
        *,
        agent_id: Optional[str] = None,
        agent_token: Optional[str] = None,
        client_ip: Optional[str] = None,
        method: Optional[str] = None,
        url: Optional[str] = None,
        tool_name: Optional[str] = None,
        url_template: Optional[str] = None,
    ) -> PermissionCheckResult:
        """
        Checks an incoming request against onboarding status and existing agent permissions.

        Accepts either:
        - `check_request(agent_id, method=..., url=..., tool_name=...)`
        - `check_request({"agent_id": ..., "method": ..., "url": ..., "tool_name": ...})`
        - `check_request(gateway_request_obj, agent_id=...)`
        """
        eff_agent_id = agent_id
        eff_token = agent_token
        eff_ip = client_ip
        eff_method = method
        eff_url = url
        eff_tool = tool_name
        eff_template = url_template

        if isinstance(request_or_agent_id, str):
            eff_agent_id = eff_agent_id or request_or_agent_id
        elif isinstance(request_or_agent_id, dict):
            eff_agent_id = eff_agent_id or request_or_agent_id.get("agent_id")
            eff_token = eff_token or request_or_agent_id.get("agent_token")
            eff_ip = eff_ip or request_or_agent_id.get("client_ip") or request_or_agent_id.get("ip")
            eff_method = eff_method or request_or_agent_id.get("method")
            eff_url = eff_url or request_or_agent_id.get("url") or request_or_agent_id.get("endpoint")
            eff_tool = eff_tool or request_or_agent_id.get("tool_name")
            eff_template = eff_template or request_or_agent_id.get("url_template")
        elif request_or_agent_id is not None:
            eff_agent_id = eff_agent_id or getattr(request_or_agent_id, "agent_id", None)
            eff_ip = eff_ip or getattr(request_or_agent_id, "ip", None)
            eff_method = eff_method or getattr(request_or_agent_id, "method", None)
            eff_url = eff_url or getattr(request_or_agent_id, "url", None)
            eff_tool = eff_tool or getattr(request_or_agent_id, "tool_name", None)
            eff_template = eff_template or getattr(request_or_agent_id, "url_template", None)

        target_desc = self._describe_target(eff_method, eff_url, eff_tool)

        # Exempt discovery / explicitly exempted tools when configured
        if eff_tool and eff_tool in self.exempt_tools:
            return PermissionCheckResult(
                allowed=True,
                agent_id=eff_agent_id,
                reason="exempt_tool",
                target=target_desc,
            )
        if (
            eff_tool in DISCOVERY_MCP_TOOLS
            and not self.protect_discovery_tools
            and not eff_url
        ):
            return PermissionCheckResult(
                allowed=True,
                agent_id=eff_agent_id,
                reason="discovery_tool_allowed",
                target=target_desc,
            )

        cleaned_agent_id = str(eff_agent_id or "").strip()
        if not cleaned_agent_id:
            if not self.enforce_for_all_requests:
                return PermissionCheckResult(
                    allowed=True,
                    reason="agent_permissioning_not_required_for_anonymous_call",
                    target=target_desc,
                )
            return PermissionCheckResult(
                allowed=False,
                status_code=401,
                reason="missing_agent_id",
                target=target_desc,
                details={
                    "message": (
                        "Agent onboarding is required to access this MCP server. "
                        "Connect to '/agents/onboard' first and supply 'agent_id'."
                    )
                },
            )

        # 1. Validate onboarding record if `AgentOnboarding` is attached
        if self.onboarding is not None:
            record: Optional["AgentRecord"] = self.onboarding.get_agent(cleaned_agent_id)
            if record is None:
                return PermissionCheckResult(
                    allowed=False,
                    agent_id=cleaned_agent_id,
                    status_code=403,
                    reason="agent_not_onboarded",
                    target=target_desc,
                    details={
                        "message": f"Agent '{cleaned_agent_id}' is not onboarded on this MCP server."
                    },
                )
            if not record.access_validated:
                return PermissionCheckResult(
                    allowed=False,
                    agent_id=cleaned_agent_id,
                    status_code=403,
                    reason=f"agent_status_{record.status.value}",
                    target=target_desc,
                    details={
                        "message": (
                            f"Agent '{cleaned_agent_id}' access is not active "
                            f"(status='{record.status.value}')."
                        )
                    },
                )

            # Verify agent_token when required or explicitly supplied
            if self.require_agent_token or eff_token is not None:
                provided_tok = str(eff_token or "")
                if not provided_tok or not hmac.compare_digest(
                    provided_tok, record.agent_token
                ):
                    return PermissionCheckResult(
                        allowed=False,
                        agent_id=cleaned_agent_id,
                        status_code=401,
                        reason="invalid_agent_token",
                        target=target_desc,
                        details={
                            "message": f"Invalid or missing agent_token for agent '{cleaned_agent_id}'."
                        },
                    )

            # Verify IP binding when required
            if self.require_ip_match and eff_ip:
                registered_ip = record.agent_identity.agent_ip_address
                if not _ip_matches_registered(eff_ip, registered_ip):
                    return PermissionCheckResult(
                        allowed=False,
                        agent_id=cleaned_agent_id,
                        status_code=403,
                        reason="agent_ip_mismatch",
                        target=target_desc,
                        details={
                            "message": (
                                f"Request IP '{eff_ip}' does not match onboarded agent IP "
                                f"'{registered_ip}'."
                            )
                        },
                    )

        # 2. Check permissions in `AgentPermissioning`
        matched = self.permissioning.find_matching_permission(
            cleaned_agent_id,
            method=eff_method,
            url=eff_url,
            tool_name=eff_tool,
            url_template=eff_template,
        )
        if matched is not None:
            return PermissionCheckResult(
                allowed=True,
                agent_id=cleaned_agent_id,
                status_code=200,
                reason="permitted",
                matched_permission=matched,
                target=target_desc,
            )

        is_pending = self.permissioning.is_permission_pending(
            cleaned_agent_id,
            method=eff_method,
            url=eff_url,
            tool_name=eff_tool,
            url_template=eff_template,
        )
        if is_pending:
            return PermissionCheckResult(
                allowed=False,
                agent_id=cleaned_agent_id,
                status_code=403,
                reason="permission_pending_approval",
                pending_approval=True,
                target=target_desc,
                details={
                    "message": (
                        f"Agent '{cleaned_agent_id}' requested permission for '{target_desc}', "
                        "but server approval is still pending."
                    )
                },
            )

        return PermissionCheckResult(
            allowed=False,
            agent_id=cleaned_agent_id,
            status_code=403,
            reason="permission_denied",
            target=target_desc,
            details={
                "message": (
                    f"Agent '{cleaned_agent_id}' does not hold permission for '{target_desc}'. "
                    "Submit a new permission request via PermissionRequestHandler "
                    "('/agents/permissions/request')."
                )
            },
        )


def _ip_matches_registered(request_ip: str, registered_ip_or_cidr: str) -> bool:
    try:
        req_addr = ipaddress.ip_address(request_ip.strip())
        if "/" in registered_ip_or_cidr:
            net = ipaddress.ip_network(registered_ip_or_cidr.strip(), strict=False)
            return req_addr in net
        reg_addr = ipaddress.ip_address(registered_ip_or_cidr.strip())
        return req_addr == reg_addr
    except ValueError:
        return request_ip.strip() == registered_ip_or_cidr.strip()


# ---------------------------------------------------------------------------
# 3. PermissionRequestHandler
# ---------------------------------------------------------------------------


class PermissionRequestHandler:
    """
    Handles runtime requests from onboarded agents asking for new endpoint or tool
    permissions, coordinating approval or rejection with `AgentPermissioning`.
    """

    def __init__(
        self,
        permissioning: AgentPermissioning,
        onboarding: Optional["AgentOnboarding"] = None,
        *,
        auto_approve: bool = False,
        require_agent_token: bool = False,
    ) -> None:
        self.permissioning = permissioning
        self.onboarding = onboarding
        self.auto_approve = auto_approve
        self.require_agent_token = require_agent_token
        self._lock = threading.RLock()
        self._requests: Dict[str, PermissionRequest] = {}

    def submit_request(
        self,
        agent_id: str,
        requested_permissions: Union[str, Iterable[str]],
        *,
        reason: Optional[str] = None,
        agent_token: Optional[str] = None,
        auto_approve: Optional[bool] = None,
    ) -> PermissionRequest:
        """
        Submits a request from `agent_id` for one or more new permissions.
        Validates that the agent is onboarded and active when `AgentOnboarding` is attached.
        """
        cleaned_id = str(agent_id or "").strip()
        if not cleaned_id:
            raise ValueError("agent_id must be a non-empty string.")

        if self.onboarding is not None:
            record = self.onboarding.get_agent(cleaned_id)
            if record is None:
                raise PermissionError(
                    f"Agent '{cleaned_id}' is not onboarded and cannot request permissions."
                )
            if not record.access_validated:
                raise PermissionError(
                    f"Agent '{cleaned_id}' access is not active (status='{record.status.value}')."
                )
            if self.require_agent_token or agent_token is not None:
                if not agent_token or not hmac.compare_digest(
                    str(agent_token), record.agent_token
                ):
                    raise PermissionError(
                        f"Invalid or missing agent_token for agent '{cleaned_id}'."
                    )

            norm_candidates = self.permissioning._normalize_list(requested_permissions)
            disallowed = self.onboarding.policy.find_disallowed_endpoints(norm_candidates)
            if disallowed:
                raise PermissionError(
                    f"Requested permissions violate server endpoint policy: {disallowed}."
                )
        else:
            norm_candidates = self.permissioning._normalize_list(requested_permissions)

        if not norm_candidates:
            raise ValueError("requested_permissions must contain at least one permission.")

        with self._lock:
            reg_info = self.permissioning.register_requested_permissions(
                cleaned_id,
                norm_candidates,
                actor=f"agent:{cleaned_id}",
            )
            req_id = f"perm_req_{secrets.token_hex(8)}"
            perm_req = PermissionRequest(
                request_id=req_id,
                agent_id=cleaned_id,
                requested_permissions=norm_candidates,
                reason=reason,
                already_granted_permissions=list(reg_info["already_granted"]),
            )
            self._requests[req_id] = perm_req

            eff_auto = self.auto_approve if auto_approve is None else bool(auto_approve)
            if eff_auto or not reg_info["newly_pending"]:
                return self.approve_request(
                    req_id,
                    approved_by="auto_policy" if eff_auto else "already_granted",
                    note="Auto-approved by policy" if eff_auto else "Permissions already granted",
                )

            return perm_req

    request_permissions = submit_request
    handle_permission_request = submit_request

    def approve_request(
        self,
        request_id: str,
        *,
        permissions: Optional[Union[str, Iterable[str]]] = None,
        approved_by: str = "server",
        note: Optional[str] = None,
    ) -> PermissionRequest:
        """
        Approves a pending `PermissionRequest` (either in full when `permissions` is None,
        or partially for the specified `permissions` subset) and grants them in `AgentPermissioning`.
        """
        with self._lock:
            req = self._requests.get(str(request_id).strip())
            if req is None:
                raise KeyError(f"Permission request '{request_id}' not found.")
            if req.status in (
                PermissionRequestStatus.REJECTED,
                PermissionRequestStatus.CANCELLED,
            ):
                raise ValueError(
                    f"Cannot approve permission request '{request_id}' in state '{req.status.value}'."
                )

            if permissions is None:
                to_approve = list(req.requested_permissions)
                to_reject: List[str] = []
            else:
                norm_subset = self.permissioning._normalize_list(permissions)
                to_approve = [p for p in req.requested_permissions if p in norm_subset]
                # Also allow server to approve extra permissions passed alongside the request
                for extra in norm_subset:
                    if extra not in to_approve:
                        to_approve.append(extra)
                to_reject = [p for p in req.requested_permissions if p not in to_approve]

            if to_approve:
                self.permissioning.approve_permissions(
                    req.agent_id,
                    to_approve,
                    approved_by=approved_by,
                    note=note or f"Approved via {req.request_id}",
                )
            if to_reject:
                self.permissioning.reject_permissions(
                    req.agent_id,
                    to_reject,
                    rejected_by=approved_by,
                    reason=note or f"Not approved in {req.request_id}",
                )

            req.approved_permissions = to_approve
            req.rejected_permissions = to_reject
            req.status = (
                PermissionRequestStatus.PARTIALLY_APPROVED
                if (to_approve and to_reject)
                else (
                    PermissionRequestStatus.APPROVED
                    if to_approve
                    else PermissionRequestStatus.REJECTED
                )
            )
            req.resolved_at = time.time()
            req.resolved_by = approved_by
            req.resolution_note = note
            return req

    def reject_request(
        self,
        request_id: str,
        *,
        rejected_by: str = "server",
        reason: Optional[str] = None,
    ) -> PermissionRequest:
        """Rejects a pending `PermissionRequest` and clears its ungranted pending items."""
        with self._lock:
            req = self._requests.get(str(request_id).strip())
            if req is None:
                raise KeyError(f"Permission request '{request_id}' not found.")

            ungranted = [
                p
                for p in req.requested_permissions
                if p not in req.already_granted_permissions
            ]
            if ungranted:
                self.permissioning.reject_permissions(
                    req.agent_id,
                    ungranted,
                    rejected_by=rejected_by,
                    reason=reason or f"Rejected via {req.request_id}",
                )
            req.rejected_permissions = ungranted
            req.approved_permissions = []
            req.status = PermissionRequestStatus.REJECTED
            req.resolved_at = time.time()
            req.resolved_by = rejected_by
            req.resolution_note = reason
            return req

    def cancel_request(
        self,
        request_id: str,
        *,
        agent_id: Optional[str] = None,
    ) -> PermissionRequest:
        """Allows an agent (or server) to cancel a pending permission request."""
        with self._lock:
            req = self._requests.get(str(request_id).strip())
            if req is None:
                raise KeyError(f"Permission request '{request_id}' not found.")
            if agent_id and req.agent_id != agent_id:
                raise PermissionError(
                    f"Agent '{agent_id}' cannot cancel request belonging to '{req.agent_id}'."
                )
            if req.status != PermissionRequestStatus.PENDING:
                raise ValueError(
                    f"Only pending requests can be cancelled (current status: '{req.status.value}')."
                )
            ungranted = [
                p
                for p in req.requested_permissions
                if p not in req.already_granted_permissions
            ]
            if ungranted:
                self.permissioning.remove_permissions(
                    req.agent_id,
                    ungranted,
                    removed_by=f"agent:{req.agent_id}",
                    note=f"Cancelled {req.request_id}",
                )
            req.status = PermissionRequestStatus.CANCELLED
            req.resolved_at = time.time()
            req.resolved_by = f"agent:{req.agent_id}"
            return req

    def get_request(self, request_id: str) -> Optional[PermissionRequest]:
        with self._lock:
            return self._requests.get(str(request_id).strip())

    def list_requests(
        self,
        *,
        agent_id: Optional[str] = None,
        status: Optional[Union[str, PermissionRequestStatus]] = None,
    ) -> List[PermissionRequest]:
        target_status: Optional[str] = None
        if status is not None:
            target_status = (
                status.value
                if isinstance(status, PermissionRequestStatus)
                else str(status).strip().lower()
            )
        with self._lock:
            results: List[PermissionRequest] = []
            for req in self._requests.values():
                if agent_id and req.agent_id != agent_id:
                    continue
                if target_status and req.status.value != target_status:
                    continue
                results.append(req)
            return results
