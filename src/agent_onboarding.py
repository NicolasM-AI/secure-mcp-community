"""
Agent Onboarding & MCP Access Validation (`agent_onboarding.py`).

Validates whether an AI agent is authorized to connect to and access the MCP server
based on its submitted `agent_identity`:
- `agent_provider`
- `agent_author_organization`
- `agent_role`
- `agent_client`
- `endpoints` (endpoints / tools the agent wants to access)
- `agent_ip_address`
- `agent_primary_language`
- `agent_llm`
- `agent_name`

Coordinates with `AgentPermissioning`, `PermissionController`, and
`PermissionRequestHandler` (`agent_permissioning.py`) so that once an agent's MCP
access is validated, its requested permissions can be queued for server approval
(or auto-approved by policy), expanded, narrowed, revoked, or checked per request.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from enum import Enum
import hmac
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

try:
    import yaml
except ImportError:
    yaml = None

try:
    from agent_permissioning import (
        AgentPermissioning,
        AgentPermissionning,
        PermissionCheckResult,
        PermissionController,
        PermissionRequest,
        PermissionRequestHandler,
        normalize_permission,
        permission_matches_request,
    )
except ImportError:
    from .agent_permissioning import (
        AgentPermissioning,
        AgentPermissionning,
        PermissionCheckResult,
        PermissionController,
        PermissionRequest,
        PermissionRequestHandler,
        normalize_permission,
        permission_matches_request,
    )

logger = logging.getLogger("secure-mcp.agent_onboarding")


class OnboardingStatus(str, Enum):
    """Lifecycle status of an agent's MCP onboarding record."""

    APPROVED = "approved"
    REJECTED = "rejected"
    SUSPENDED = "suspended"
    REVOKED = "revoked"


class AgentOnboardingError(Exception):
    """Raised when agent onboarding payload or policy validation fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 400,
        errors: Optional[List[str]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.errors: List[str] = errors or [message]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "access_granted": False,
            "status": OnboardingStatus.REJECTED.value,
            "status_code": self.status_code,
            "http_code": self.status_code,
            "error": self.message,
            "errors": list(self.errors),
            "success": False,
        }


# ---------------------------------------------------------------------------
# AgentIdentity Model
# ---------------------------------------------------------------------------


def _validate_ip_or_network(value: str) -> str:
    cleaned = str(value or "").strip()
    if not cleaned:
        raise ValueError("agent_ip_address must be a non-empty IPv4 or IPv6 address.")
    try:
        if "/" in cleaned:
            return str(ipaddress.ip_network(cleaned, strict=False))
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ValueError(
            f"Invalid agent_ip_address '{cleaned}': expected a valid IPv4/IPv6 address or CIDR."
        ) from exc


@dataclass
class AgentIdentity:
    """
    Structured identity metadata provided by an agent when connecting to the MCP
    onboarding endpoint.
    """

    agent_provider: str
    agent_author_organization: str
    agent_role: str
    agent_client: str
    endpoints: List[str]
    agent_ip_address: str
    agent_primary_language: str
    agent_llm: str
    agent_name: str
    agent_id: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def requested_endpoints(self) -> List[str]:
        """Alias for `self.endpoints` (endpoints/tools the agent wants to access)."""
        return self.endpoints

    @classmethod
    def from_dict(
        cls,
        raw: Union[Dict[str, Any], "AgentIdentity"],
        *,
        fallback_ip: Optional[str] = None,
    ) -> "AgentIdentity":
        """
        Parses and validates an `AgentIdentity` from either `{"agent_identity": {...}}`
        or a flat dictionary.
        """
        if isinstance(raw, cls):
            return copy.deepcopy(raw)
        if not isinstance(raw, dict):
            raise AgentOnboardingError(
                f"Agent onboarding payload must be a JSON object, got {type(raw).__name__}.",
                status_code=400,
            )

        inner = (
            raw["agent_identity"]
            if isinstance(raw.get("agent_identity"), dict)
            else raw
        )
        norm = {str(k).strip().lower().replace("-", "_"): v for k, v in inner.items()}

        def _pick_str(aliases: Tuple[str, ...]) -> str:
            for key in aliases:
                val = norm.get(key)
                if val is not None and str(val).strip() != "":
                    return str(val).strip()
            return ""

        provider = _pick_str(("agent_provider", "provider"))
        author_org = _pick_str(
            (
                "agent_author_organization",
                "author_organization",
                "organization",
                "org",
                "author_org",
            )
        )
        role = _pick_str(("agent_role", "role"))
        client = _pick_str(("agent_client", "client", "client_app"))
        ip_raw = (
            _pick_str(("agent_ip_address", "ip_address", "ip", "client_ip"))
            or (str(fallback_ip).strip() if fallback_ip else "")
        )
        language = _pick_str(
            ("agent_primary_language", "primary_language", "language", "lang")
        )
        llm = _pick_str(("agent_llm", "llm", "model", "foundation_model"))
        name = _pick_str(("agent_name", "name"))
        explicit_id = _pick_str(("agent_id", "id")) or (
            str(raw.get("agent_id")).strip() if raw.get("agent_id") else None
        )

        # Parse requested endpoints (`endpoints`, `requested_endpoints`, `endpoints_to_access`)
        raw_eps: Any = None
        for ep_key in (
            "endpoints",
            "requested_endpoints",
            "endpoints_to_access",
            "tools",
            "permissions",
        ):
            if ep_key in norm and norm[ep_key] is not None:
                raw_eps = norm[ep_key]
                break

        endpoints_list: List[str] = []
        missing_errors: List[str] = []

        if raw_eps is None:
            missing_errors.append("Missing required field 'endpoints' (endpoints the agent wants to access).")
        elif isinstance(raw_eps, str):
            endpoints_list = [
                normalize_permission(part)
                for part in raw_eps.split(",")
                if part.strip()
            ]
        elif isinstance(raw_eps, (list, tuple, set)):
            for item in raw_eps:
                if item is not None and str(item).strip():
                    endpoints_list.append(normalize_permission(str(item)))
        else:
            missing_errors.append("'endpoints' must be a list of endpoint/tool strings.")

        required_map = [
            ("agent_provider", provider),
            ("agent_author_organization", author_org),
            ("agent_role", role),
            ("agent_client", client),
            ("agent_ip_address", ip_raw),
            ("agent_primary_language", language),
            ("agent_llm", llm),
            ("agent_name", name),
        ]
        for field_label, val in required_map:
            if not val:
                missing_errors.append(f"Missing required agent_identity field '{field_label}'.")

        validated_ip = ip_raw
        if ip_raw:
            try:
                validated_ip = _validate_ip_or_network(ip_raw)
            except ValueError as exc:
                missing_errors.append(str(exc))

        if missing_errors:
            raise AgentOnboardingError(
                "Invalid agent_identity: " + "; ".join(missing_errors),
                status_code=400,
                errors=missing_errors,
            )

        dedup_endpoints: List[str] = []
        for ep in endpoints_list:
            if ep not in dedup_endpoints:
                dedup_endpoints.append(ep)

        metadata = dict(norm["metadata"]) if isinstance(norm.get("metadata"), dict) else {}
        return cls(
            agent_provider=provider,
            agent_author_organization=author_org,
            agent_role=role,
            agent_client=client,
            endpoints=dedup_endpoints,
            agent_ip_address=validated_ip,
            agent_primary_language=language,
            agent_llm=llm,
            agent_name=name,
            agent_id=explicit_id or None,
            metadata=metadata,
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "agent_provider": self.agent_provider,
            "agent_author_organization": self.agent_author_organization,
            "agent_role": self.agent_role,
            "agent_client": self.agent_client,
            "endpoints": list(self.endpoints),
            "agent_ip_address": self.agent_ip_address,
            "agent_primary_language": self.agent_primary_language,
            "agent_llm": self.agent_llm,
            "agent_name": self.agent_name,
        }
        if self.agent_id:
            out["agent_id"] = self.agent_id
        if self.metadata:
            out["metadata"] = dict(self.metadata)
        return out


# ---------------------------------------------------------------------------
# AgentOnboardingPolicy
# ---------------------------------------------------------------------------


def _str_list(val: Any) -> List[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [s.strip() for s in val.split(",") if s.strip()]
    if isinstance(val, (list, tuple, set)):
        return [str(s).strip() for s in val if str(s).strip()]
    raise ValueError(f"Expected list of strings, got {type(val).__name__}.")


def _ip_in_cidr_list(ip_or_net_str: str, cidr_list: List[str]) -> bool:
    try:
        candidate = (
            ipaddress.ip_network(ip_or_net_str, strict=False)
            if "/" in ip_or_net_str
            else ipaddress.ip_address(ip_or_net_str)
        )
    except ValueError:
        return False

    for entry in cidr_list:
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if isinstance(candidate, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
                if candidate in net:
                    return True
            else:
                if candidate.version == net.version and candidate.subnet_of(net):  # type: ignore[arg-type]
                    return True
        except ValueError:
            if ip_or_net_str == entry:
                return True
    return False


@dataclass
class AgentOnboardingPolicy:
    """
    Policy rules governing which agents are permitted to onboard onto the MCP server
    and whether requested permissions are auto-approved or held for server approval.
    """

    allowed_providers: List[str] = field(default_factory=list)
    blocked_providers: List[str] = field(default_factory=list)
    allowed_organizations: List[str] = field(default_factory=list)
    blocked_organizations: List[str] = field(default_factory=list)
    allowed_roles: List[str] = field(default_factory=list)
    blocked_roles: List[str] = field(default_factory=list)
    allowed_clients: List[str] = field(default_factory=list)
    blocked_clients: List[str] = field(default_factory=list)
    allowed_llms: List[str] = field(default_factory=list)
    blocked_llms: List[str] = field(default_factory=list)
    allowed_languages: List[str] = field(default_factory=list)
    allowed_ip_ranges: List[str] = field(default_factory=list)
    blocked_ip_ranges: List[str] = field(default_factory=list)
    allowed_endpoints: List[str] = field(default_factory=list)
    disallowed_endpoints: List[str] = field(default_factory=list)
    auto_approve_permissions: bool = False
    auto_approve_permission_requests: bool = False
    enforce_agent_permissions: bool = False
    require_agent_token: bool = False
    require_ip_match: bool = False
    protect_discovery_tools: bool = False
    expose_mcp_tools: bool = False
    admin_api_key: Optional[str] = None
    admin_api_key_env: Optional[str] = None

    @property
    def agent_registration(self) -> bool:
        """Alias for `self.enforce_agent_permissions` (whether agent registration is required)."""
        return self.enforce_agent_permissions

    @agent_registration.setter
    def agent_registration(self, value: bool) -> None:
        self.enforce_agent_permissions = bool(value)

    @property
    def require_agent_registration(self) -> bool:
        """Alias for `self.enforce_agent_permissions`."""
        return self.enforce_agent_permissions

    @require_agent_registration.setter
    def require_agent_registration(self, value: bool) -> None:
        self.enforce_agent_permissions = bool(value)

    @property
    def resolved_admin_api_key(self) -> Optional[str]:
        if self.admin_api_key:
            return self.admin_api_key
        if self.admin_api_key_env:
            return os.getenv(self.admin_api_key_env) or None
        return os.getenv("AGENT_ADMIN_API_KEY") or None

    def find_disallowed_endpoints(self, endpoints: Iterable[str]) -> List[str]:
        """Returns any requested endpoints that violate `disallowed_endpoints` or `allowed_endpoints`."""
        violations: List[str] = []
        norm_disallowed = [normalize_permission(p) for p in self.disallowed_endpoints]
        norm_allowed = [normalize_permission(p) for p in self.allowed_endpoints]

        for raw_ep in endpoints:
            ep = normalize_permission(raw_ep)
            # Check explicit blocklist
            if any(
                d == ep
                or permission_matches_request(
                    d,
                    method=ep.split()[0] if " " in ep else None,
                    url=ep.split(None, 1)[1] if " " in ep else (ep if ep.startswith("/") else None),
                    tool_name=ep if (" " not in ep and not ep.startswith("/")) else None,
                )
                for d in norm_disallowed
            ):
                violations.append(ep)
                continue

            # Check explicit allowlist if configured
            if norm_allowed:
                is_allowed = any(
                    a == "*"
                    or a == ep
                    or permission_matches_request(
                        a,
                        method=ep.split()[0] if " " in ep else None,
                        url=ep.split(None, 1)[1] if " " in ep else (ep if ep.startswith("/") else None),
                        tool_name=ep if (" " not in ep and not ep.startswith("/")) else None,
                    )
                    for a in norm_allowed
                )
                if not is_allowed:
                    violations.append(ep)
        return violations

    def evaluate(self, identity: AgentIdentity) -> List[str]:
        """Evaluates `identity` against all policy rules, returning a list of rejection reasons."""
        reasons: List[str] = []

        def _check_allow_block(
            label: str,
            actual: str,
            allowed: List[str],
            blocked: List[str],
        ) -> None:
            low = actual.lower()
            if any(b.lower() == low for b in blocked):
                reasons.append(f"{label} '{actual}' is blocked by policy.")
            elif allowed and not any(a.lower() == low for a in allowed):
                reasons.append(
                    f"{label} '{actual}' is not in allowed list {allowed}."
                )

        _check_allow_block(
            "agent_provider",
            identity.agent_provider,
            self.allowed_providers,
            self.blocked_providers,
        )
        _check_allow_block(
            "agent_author_organization",
            identity.agent_author_organization,
            self.allowed_organizations,
            self.blocked_organizations,
        )
        _check_allow_block(
            "agent_role",
            identity.agent_role,
            self.allowed_roles,
            self.blocked_roles,
        )
        _check_allow_block(
            "agent_client",
            identity.agent_client,
            self.allowed_clients,
            self.blocked_clients,
        )
        _check_allow_block(
            "agent_llm",
            identity.agent_llm,
            self.allowed_llms,
            self.blocked_llms,
        )
        if self.allowed_languages and not any(
            lang.lower() == identity.agent_primary_language.lower()
            for lang in self.allowed_languages
        ):
            reasons.append(
                f"agent_primary_language '{identity.agent_primary_language}' is not in "
                f"allowed_languages {self.allowed_languages}."
            )

        if self.blocked_ip_ranges and _ip_in_cidr_list(
            identity.agent_ip_address, self.blocked_ip_ranges
        ):
            reasons.append(
                f"agent_ip_address '{identity.agent_ip_address}' falls within a blocked IP range."
            )
        elif self.allowed_ip_ranges and not _ip_in_cidr_list(
            identity.agent_ip_address, self.allowed_ip_ranges
        ):
            reasons.append(
                f"agent_ip_address '{identity.agent_ip_address}' is outside allowed_ip_ranges "
                f"{self.allowed_ip_ranges}."
            )

        bad_eps = self.find_disallowed_endpoints(identity.endpoints)
        if bad_eps:
            reasons.append(
                f"Requested endpoints are disallowed by onboarding policy: {bad_eps}."
            )

        return reasons

    @classmethod
    def from_raw(
        cls,
        raw: Optional[Union[str, os.PathLike, Dict[str, Any], "AgentOnboardingPolicy"]],
    ) -> "AgentOnboardingPolicy":
        if raw is None:
            return cls()
        if isinstance(raw, cls):
            return copy.deepcopy(raw)

        def _parse_content(content: str, source_label: str = "") -> Dict[str, Any]:
            if source_label.endswith((".yaml", ".yml")) and yaml is not None:
                parsed = yaml.safe_load(content)
            else:
                try:
                    parsed = json.loads(content)
                except Exception:
                    if yaml is not None:
                        parsed = yaml.safe_load(content)
                    else:
                        raise
            if not isinstance(parsed, dict):
                raise ValueError(f"Agent onboarding policy must be an object/dict (got {type(parsed).__name__}).")
            return parsed

        if isinstance(raw, os.PathLike):
            fpath = os.fspath(raw)
            with open(fpath, "r", encoding="utf-8") as f:
                data = _parse_content(f.read(), fpath)
        elif isinstance(raw, str):
            trimmed = raw.strip()
            if trimmed.startswith("{"):
                data = json.loads(trimmed)
            elif os.path.exists(trimmed):
                with open(trimmed, "r", encoding="utf-8") as f:
                    data = _parse_content(f.read(), trimmed)
            else:
                data = _parse_content(trimmed, "inline_string")
        elif isinstance(raw, dict):
            data = dict(raw)
        else:
            raise ValueError(f"Unsupported onboarding policy config type: {type(raw)}")

        norm = {str(k).strip().lower().replace("-", "_"): v for k, v in data.items()}
        # When an explicit policy file/dict is loaded, check for explicit agent_registration / enforce_agent_permissions flags
        enforce_val = None
        for k in (
            "agent_registration",
            "require_agent_registration",
            "agent_registration_required",
            "enforce_agent_registration",
            "enforce_agent_permissions",
        ):
            if k in norm and norm[k] is not None:
                enforce_val = norm[k]
                break
        if enforce_val is not None:
            if isinstance(enforce_val, str):
                enforce_default = enforce_val.strip().lower() in ("true", "1", "yes", "on")
            else:
                enforce_default = bool(enforce_val)
        else:
            enforce_default = True
        return cls(
            allowed_providers=_str_list(norm.get("allowed_providers")),
            blocked_providers=_str_list(norm.get("blocked_providers")),
            allowed_organizations=_str_list(norm.get("allowed_organizations")),
            blocked_organizations=_str_list(norm.get("blocked_organizations")),
            allowed_roles=_str_list(norm.get("allowed_roles")),
            blocked_roles=_str_list(norm.get("blocked_roles")),
            allowed_clients=_str_list(norm.get("allowed_clients")),
            blocked_clients=_str_list(norm.get("blocked_clients")),
            allowed_llms=_str_list(norm.get("allowed_llms")),
            blocked_llms=_str_list(norm.get("blocked_llms")),
            allowed_languages=_str_list(norm.get("allowed_languages")),
            allowed_ip_ranges=_str_list(norm.get("allowed_ip_ranges")),
            blocked_ip_ranges=_str_list(norm.get("blocked_ip_ranges")),
            allowed_endpoints=_str_list(norm.get("allowed_endpoints")),
            disallowed_endpoints=_str_list(norm.get("disallowed_endpoints")),
            auto_approve_permissions=bool(
                norm.get("auto_approve_permissions", norm.get("auto_approve", False))
            ),
            auto_approve_permission_requests=bool(
                norm.get("auto_approve_permission_requests", False)
            ),
            enforce_agent_permissions=enforce_default,
            require_agent_token=bool(norm.get("require_agent_token", False)),
            require_ip_match=bool(norm.get("require_ip_match", False)),
            protect_discovery_tools=bool(norm.get("protect_discovery_tools", False)),
            expose_mcp_tools=bool(norm.get("expose_mcp_tools", False)),
            admin_api_key=str(norm["admin_api_key"]) if norm.get("admin_api_key") else None,
            admin_api_key_env=(
                str(norm["admin_api_key_env"]) if norm.get("admin_api_key_env") else None
            ),
        )

    from_dict_or_file = from_raw
    from_file = from_raw

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed_providers": list(self.allowed_providers),
            "blocked_providers": list(self.blocked_providers),
            "allowed_organizations": list(self.allowed_organizations),
            "blocked_organizations": list(self.blocked_organizations),
            "allowed_roles": list(self.allowed_roles),
            "blocked_roles": list(self.blocked_roles),
            "allowed_clients": list(self.allowed_clients),
            "blocked_clients": list(self.blocked_clients),
            "allowed_llms": list(self.allowed_llms),
            "blocked_llms": list(self.blocked_llms),
            "allowed_languages": list(self.allowed_languages),
            "allowed_ip_ranges": list(self.allowed_ip_ranges),
            "blocked_ip_ranges": list(self.blocked_ip_ranges),
            "allowed_endpoints": list(self.allowed_endpoints),
            "disallowed_endpoints": list(self.disallowed_endpoints),
            "auto_approve_permissions": self.auto_approve_permissions,
            "auto_approve_permission_requests": self.auto_approve_permission_requests,
            "enforce_agent_permissions": self.enforce_agent_permissions,
            "agent_registration": self.enforce_agent_permissions,
            "require_agent_token": self.require_agent_token,
            "require_ip_match": self.require_ip_match,
            "protect_discovery_tools": self.protect_discovery_tools,
            "expose_mcp_tools": self.expose_mcp_tools,
        }


# ---------------------------------------------------------------------------
# Onboarding Records & Results
# ---------------------------------------------------------------------------


@dataclass
class AgentRecord:
    """Stored onboarding record for a registered agent."""

    agent_id: str
    agent_token: str
    agent_identity: AgentIdentity
    status: OnboardingStatus = OnboardingStatus.APPROVED
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    initial_permission_request_id: Optional[str] = None
    rejection_reasons: List[str] = field(default_factory=list)

    @property
    def access_validated(self) -> bool:
        return self.status == OnboardingStatus.APPROVED

    def to_dict(self, *, include_token: bool = False) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "agent_id": self.agent_id,
            "status": self.status.value,
            "access_validated": self.access_validated,
            "agent_identity": self.agent_identity.to_dict(),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        if self.initial_permission_request_id:
            out["initial_permission_request_id"] = self.initial_permission_request_id
        if self.rejection_reasons:
            out["rejection_reasons"] = list(self.rejection_reasons)
        if include_token:
            out["agent_token"] = self.agent_token
        return out


@dataclass
class OnboardingValidationResult:
    """Result of validating an `AgentIdentity` or existing `agent_id` for MCP access."""

    valid: bool
    agent_identity: Optional[AgentIdentity] = None
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "agent_identity": self.agent_identity.to_dict() if self.agent_identity else None,
            "errors": list(self.errors),
        }


@dataclass
class OnboardingResult:
    """Result returned when an agent connects to the onboarding endpoint."""

    access_granted: bool
    status: OnboardingStatus
    status_code: int
    agent_id: Optional[str] = None
    agent_token: Optional[str] = None
    agent_identity: Optional[AgentIdentity] = None
    granted_permissions: List[str] = field(default_factory=list)
    pending_permissions: List[str] = field(default_factory=list)
    permission_request_id: Optional[str] = None
    errors: List[str] = field(default_factory=list)

    def to_dict(self, *, include_token: bool = True) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "access_granted": self.access_granted,
            "status": self.status.value,
            "status_code": self.status_code,
            "http_code": self.status_code,
            "success": self.access_granted,
        }
        if self.agent_id:
            out["agent_id"] = self.agent_id
        if include_token and self.agent_token:
            out["agent_token"] = self.agent_token
        if self.agent_identity:
            out["agent_identity"] = self.agent_identity.to_dict()
        out["granted_permissions"] = list(self.granted_permissions)
        out["pending_permissions"] = list(self.pending_permissions)
        if self.permission_request_id:
            out["permission_request_id"] = self.permission_request_id
        if self.errors:
            out["errors"] = list(self.errors)
            out["error"] = "; ".join(self.errors)
        return out


# ---------------------------------------------------------------------------
# AgentOnboarding
# ---------------------------------------------------------------------------


class AgentOnboarding:
    """
    Validates agent access to the MCP server when an agent connects to the onboarding
    endpoint with its `agent_identity`, and coordinates initial & ongoing permission
    lifecycle with `AgentPermissioning`, `PermissionController`, and `PermissionRequestHandler`.
    """

    def __init__(
        self,
        policy: Optional[Union[str, os.PathLike, Dict[str, Any], AgentOnboardingPolicy]] = None,
        *,
        permissioning: Optional[AgentPermissioning] = None,
        permission_controller: Optional[PermissionController] = None,
        permission_request_handler: Optional[PermissionRequestHandler] = None,
        known_endpoints_provider: Optional[Any] = None,
    ) -> None:
        self.policy = AgentOnboardingPolicy.from_raw(policy)
        self._lock = threading.RLock()
        self._agents: Dict[str, AgentRecord] = {}

        self.permissioning = permissioning or AgentPermissioning(
            known_endpoints_provider=known_endpoints_provider
        )
        self.permission_controller = permission_controller or PermissionController(
            permissioning=self.permissioning,
            onboarding=self,
            enforce_for_all_requests=self.policy.enforce_agent_permissions,
            require_agent_token=self.policy.require_agent_token,
            require_ip_match=self.policy.require_ip_match,
            protect_discovery_tools=self.policy.protect_discovery_tools,
        )
        if self.permission_controller.onboarding is None:
            self.permission_controller.onboarding = self

        self.permission_request_handler = (
            permission_request_handler
            or PermissionRequestHandler(
                permissioning=self.permissioning,
                onboarding=self,
                auto_approve=self.policy.auto_approve_permission_requests,
                require_agent_token=self.policy.require_agent_token,
            )
        )
        if self.permission_request_handler.onboarding is None:
            self.permission_request_handler.onboarding = self

    def validate_identity(
        self,
        payload_or_identity: Union[Dict[str, Any], AgentIdentity],
        *,
        client_ip: Optional[str] = None,
    ) -> OnboardingValidationResult:
        """Validates `agent_identity` schema completeness and `AgentOnboardingPolicy` rules."""
        try:
            identity = AgentIdentity.from_dict(payload_or_identity, fallback_ip=client_ip)
        except AgentOnboardingError as exc:
            return OnboardingValidationResult(valid=False, errors=list(exc.errors))

        policy_reasons = self.policy.evaluate(identity)
        return OnboardingValidationResult(
            valid=len(policy_reasons) == 0,
            agent_identity=identity,
            errors=policy_reasons,
        )

    def onboard_agent(
        self,
        payload_or_identity: Union[Dict[str, Any], AgentIdentity],
        *,
        client_ip: Optional[str] = None,
        auto_approve: Optional[bool] = None,
    ) -> OnboardingResult:
        """
        Validates an agent's onboarding request and registers it on the MCP server.

        - If `agent_identity` is malformed -> returns `status_code=400` (`REJECTED`).
        - If `AgentOnboardingPolicy` denies the agent -> returns `status_code=403` (`REJECTED`).
        - If valid -> issues `agent_id` and `agent_token`, validates MCP access, and queues
          requested `endpoints` in `AgentPermissioning` / `PermissionRequestHandler`
          (or immediately approves them if `auto_approve` or `policy.auto_approve_permissions` is True).
        """
        try:
            identity = AgentIdentity.from_dict(payload_or_identity, fallback_ip=client_ip)
        except AgentOnboardingError as exc:
            return OnboardingResult(
                access_granted=False,
                status=OnboardingStatus.REJECTED,
                status_code=exc.status_code,
                errors=list(exc.errors),
            )

        policy_errors = self.policy.evaluate(identity)
        if policy_errors:
            logger.warning(
                "Rejected onboarding for agent '%s' (%s): %s",
                identity.agent_name,
                identity.agent_author_organization,
                policy_errors,
            )
            return OnboardingResult(
                access_granted=False,
                status=OnboardingStatus.REJECTED,
                status_code=403,
                agent_identity=identity,
                errors=policy_errors,
            )

        with self._lock:
            agent_id = identity.agent_id or f"agent_{secrets.token_hex(8)}"
            identity.agent_id = agent_id
            existing = self._agents.get(agent_id)
            agent_token = (
                existing.agent_token
                if existing is not None
                else f"agtok_{secrets.token_urlsafe(24)}"
            )

            record = AgentRecord(
                agent_id=agent_id,
                agent_token=agent_token,
                agent_identity=identity,
                status=OnboardingStatus.APPROVED,
            )
            self._agents[agent_id] = record

            eff_auto = (
                self.policy.auto_approve_permissions
                if auto_approve is None
                else bool(auto_approve)
            )
            perm_req_id: Optional[str] = None
            if identity.endpoints:
                perm_req = self.permission_request_handler.submit_request(
                    agent_id,
                    identity.endpoints,
                    reason="Initial onboarding endpoint permissions request",
                    agent_token=agent_token if self.policy.require_agent_token else None,
                    auto_approve=eff_auto,
                )
                perm_req_id = perm_req.request_id
                record.initial_permission_request_id = perm_req_id

            perm_snapshot = self.permissioning.get_permissions(agent_id)
            logger.info(
                "Onboarded agent '%s' (id=%s, org=%s, granted=%d, pending=%d)",
                identity.agent_name,
                agent_id,
                identity.agent_author_organization,
                len(perm_snapshot["granted_permissions"]),
                len(perm_snapshot["pending_permissions"]),
            )
            return OnboardingResult(
                access_granted=True,
                status=OnboardingStatus.APPROVED,
                status_code=200,
                agent_id=agent_id,
                agent_token=agent_token,
                agent_identity=identity,
                granted_permissions=perm_snapshot["granted_permissions"],
                pending_permissions=perm_snapshot["pending_permissions"],
                permission_request_id=perm_req_id,
            )

    connect_agent = onboard_agent
    validate_and_onboard = onboard_agent

    def validate_mcp_access(
        self,
        agent_id: str,
        *,
        agent_token: Optional[str] = None,
        client_ip: Optional[str] = None,
    ) -> Tuple[bool, int, str]:
        """Checks whether `agent_id` has active, validated MCP server access."""
        with self._lock:
            rec = self._agents.get(str(agent_id or "").strip())
            if rec is None:
                return False, 403, f"Agent '{agent_id}' is not onboarded."
            if not rec.access_validated:
                return (
                    False,
                    403,
                    f"Agent '{agent_id}' access status is '{rec.status.value}'.",
                )
            if self.policy.require_agent_token or agent_token is not None:
                if not agent_token or not hmac.compare_digest(
                    str(agent_token), rec.agent_token
                ):
                    return False, 401, f"Invalid agent_token for agent '{agent_id}'."
            if self.policy.require_ip_match and client_ip:
                if not _ip_in_cidr_list(client_ip, [rec.agent_identity.agent_ip_address]):
                    return (
                        False,
                        403,
                        f"Client IP '{client_ip}' does not match registered agent IP "
                        f"'{rec.agent_identity.agent_ip_address}'.",
                    )
            return True, 200, "validated"

    def get_agent(self, agent_id: str) -> Optional[AgentRecord]:
        with self._lock:
            return self._agents.get(str(agent_id or "").strip())

    def list_agents(
        self,
        *,
        status: Optional[Union[str, OnboardingStatus]] = None,
    ) -> List[AgentRecord]:
        target_status = (
            status.value
            if isinstance(status, OnboardingStatus)
            else (str(status).strip().lower() if status else None)
        )
        with self._lock:
            return [
                rec
                for rec in self._agents.values()
                if target_status is None or rec.status.value == target_status
            ]

    def suspend_agent(self, agent_id: str, *, reason: Optional[str] = None) -> AgentRecord:
        with self._lock:
            rec = self._agents.get(str(agent_id).strip())
            if rec is None:
                raise KeyError(f"Agent '{agent_id}' not found.")
            rec.status = OnboardingStatus.SUSPENDED
            rec.updated_at = time.time()
            if reason:
                rec.rejection_reasons = [reason]
            return rec

    def activate_agent(self, agent_id: str) -> AgentRecord:
        with self._lock:
            rec = self._agents.get(str(agent_id).strip())
            if rec is None:
                raise KeyError(f"Agent '{agent_id}' not found.")
            rec.status = OnboardingStatus.APPROVED
            rec.updated_at = time.time()
            rec.rejection_reasons = []
            return rec

    def revoke_agent(self, agent_id: str, *, reason: Optional[str] = None) -> AgentRecord:
        """Revokes an agent's MCP access and removes all of its granted permissions."""
        with self._lock:
            rec = self._agents.get(str(agent_id).strip())
            if rec is None:
                raise KeyError(f"Agent '{agent_id}' not found.")
            rec.status = OnboardingStatus.REVOKED
            rec.updated_at = time.time()
            if reason:
                rec.rejection_reasons = [reason]
            self.permissioning.remove_all_permissions(
                rec.agent_id,
                removed_by="server",
                note=reason or "Agent access revoked",
            )
            return rec

    def summary(self) -> Dict[str, Any]:
        """Returns secret-safe summary of onboarded agents, policy, and permissions."""
        with self._lock:
            agents_out = []
            for aid, rec in self._agents.items():
                entry = rec.to_dict(include_token=False)
                entry["permissions"] = self.permissioning.get_permissions(aid)
                agents_out.append(entry)
            return {
                "total_agents": len(agents_out),
                "policy": self.policy.to_dict(),
                "agents": agents_out,
                "pending_permission_requests": [
                    r.to_dict()
                    for r in self.permission_request_handler.list_requests(status="pending")
                ],
            }


__all__ = [
    "AgentIdentity",
    "AgentOnboarding",
    "AgentOnboardingError",
    "AgentOnboardingPolicy",
    "AgentPermissioning",
    "AgentPermissionning",
    "AgentRecord",
    "OnboardingResult",
    "OnboardingStatus",
    "OnboardingValidationResult",
    "PermissionCheckResult",
    "PermissionController",
    "PermissionRequest",
    "PermissionRequestHandler",
]
