"""
Frontend Authentication Configuration Manager (`frontend_auth_config.py`).

Loads, validates, and manages JSON configuration files describing how clients and the
MCP server connect to a third-party authentication provider of choice (such as a
company's own authentication server or enterprise IdP) when making MCP tool calls.

The JSON configuration specifies:
1. `methods`: Supported authentication methods (`oauth2`, `id_password`, `bearer_token`).
2. `endpoints`: Provider endpoints (`base_url`, `authorize`, `token`, `login`,
   `userinfo`, `introspect`, `refresh`, `revoke`, `device_authorization`, `mfa_verify`,
   plus custom endpoints) as URL strings or detailed HTTP endpoint specifications.
3. `workflow`: Authentication workflow steps, OAuth2 grant type / PKCE settings, token
   verification strategy (`cache_only`, `userinfo`, `introspect`, `none`), automatic
   token refresh, response field mappings, and MCP tool-call enforcement rules.
4. `validated_id_types` / `id_validation`: Allowed user identifier formats when
   authenticating with ID and password (`email`, `phone`, `username`, `uuid`,
   `employee_id`, `numeric_id`, or custom regex patterns).
5. `password_policy`: Password validation policy when authenticating with ID and
   password (`min_length` / `length`, `max_length`, `capital` / `uppercase`,
   `lowercase`, `numbers` / `digits`, `special_characters`, whitespace, and ID
   inclusion checks).
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from enum import Enum
import json
import logging
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

try:
    import yaml
except ImportError:
    yaml = None

logger = logging.getLogger("secure-mcp.frontend_auth_config")

DEFAULT_SPECIAL_CHARACTERS = "!@#$%^&*()_+-=[]{}|;':\",.<>/?~`\\"

DISCOVERY_MCP_TOOLS = frozenset({"list_tools", "filter_tools", "search_tools"})
EXECUTION_MCP_TOOLS = frozenset({"call_api", "call_from_config"})


class FrontendAuthMethod(str, Enum):
    """Supported frontend third-party authentication methods."""

    OAUTH2 = "oauth2"
    ID_PASSWORD = "id_password"
    BEARER_TOKEN = "bearer_token"


METHOD_ALIASES: Dict[str, FrontendAuthMethod] = {
    "oauth2": FrontendAuthMethod.OAUTH2,
    "oauth": FrontendAuthMethod.OAUTH2,
    "oidc": FrontendAuthMethod.OAUTH2,
    "openid": FrontendAuthMethod.OAUTH2,
    "openid_connect": FrontendAuthMethod.OAUTH2,
    "id_password": FrontendAuthMethod.ID_PASSWORD,
    "id-password": FrontendAuthMethod.ID_PASSWORD,
    "id_and_password": FrontendAuthMethod.ID_PASSWORD,
    "password": FrontendAuthMethod.ID_PASSWORD,
    "credentials": FrontendAuthMethod.ID_PASSWORD,
    "login": FrontendAuthMethod.ID_PASSWORD,
    "username_password": FrontendAuthMethod.ID_PASSWORD,
    "basic": FrontendAuthMethod.ID_PASSWORD,
    "bearer_token": FrontendAuthMethod.BEARER_TOKEN,
    "bearer": FrontendAuthMethod.BEARER_TOKEN,
    "token": FrontendAuthMethod.BEARER_TOKEN,
    "jwt": FrontendAuthMethod.BEARER_TOKEN,
    "access_token": FrontendAuthMethod.BEARER_TOKEN,
}


class OAuthGrantType(str, Enum):
    """Supported OAuth2 grant workflows."""

    AUTHORIZATION_CODE = "authorization_code"
    AUTHORIZATION_CODE_PKCE = "authorization_code_pkce"
    CLIENT_CREDENTIALS = "client_credentials"
    PASSWORD = "password"
    REFRESH_TOKEN = "refresh_token"
    DEVICE_CODE = "device_code"


GRANT_TYPE_ALIASES: Dict[str, OAuthGrantType] = {
    "authorization_code": OAuthGrantType.AUTHORIZATION_CODE,
    "auth_code": OAuthGrantType.AUTHORIZATION_CODE,
    "code": OAuthGrantType.AUTHORIZATION_CODE,
    "authorization_code_pkce": OAuthGrantType.AUTHORIZATION_CODE_PKCE,
    "auth_code_pkce": OAuthGrantType.AUTHORIZATION_CODE_PKCE,
    "pkce": OAuthGrantType.AUTHORIZATION_CODE_PKCE,
    "client_credentials": OAuthGrantType.CLIENT_CREDENTIALS,
    "client-credentials": OAuthGrantType.CLIENT_CREDENTIALS,
    "password": OAuthGrantType.PASSWORD,
    "ropc": OAuthGrantType.PASSWORD,
    "resource_owner_password": OAuthGrantType.PASSWORD,
    "refresh_token": OAuthGrantType.REFRESH_TOKEN,
    "refresh": OAuthGrantType.REFRESH_TOKEN,
    "device_code": OAuthGrantType.DEVICE_CODE,
    "device": OAuthGrantType.DEVICE_CODE,
    "urn:ietf:params:oauth:grant-type:device_code": OAuthGrantType.DEVICE_CODE,
}


class ValidatedIdType(str, Enum):
    """Built-in identifier types supported for ID + password authentication."""

    EMAIL = "email"
    PHONE = "phone"
    USERNAME = "username"
    UUID = "uuid"
    EMPLOYEE_ID = "employee_id"
    NUMERIC_ID = "numeric_id"


ID_TYPE_ALIASES: Dict[str, str] = {
    "email": ValidatedIdType.EMAIL.value,
    "e-mail": ValidatedIdType.EMAIL.value,
    "mail": ValidatedIdType.EMAIL.value,
    "phone": ValidatedIdType.PHONE.value,
    "phone_number": ValidatedIdType.PHONE.value,
    "mobile": ValidatedIdType.PHONE.value,
    "tel": ValidatedIdType.PHONE.value,
    "telephone": ValidatedIdType.PHONE.value,
    "msisdn": ValidatedIdType.PHONE.value,
    "username": ValidatedIdType.USERNAME.value,
    "user": ValidatedIdType.USERNAME.value,
    "login": ValidatedIdType.USERNAME.value,
    "uuid": ValidatedIdType.UUID.value,
    "guid": ValidatedIdType.UUID.value,
    "employee_id": ValidatedIdType.EMPLOYEE_ID.value,
    "employee-id": ValidatedIdType.EMPLOYEE_ID.value,
    "matricule": ValidatedIdType.EMPLOYEE_ID.value,
    "staff_id": ValidatedIdType.EMPLOYEE_ID.value,
    "badge_id": ValidatedIdType.EMPLOYEE_ID.value,
    "numeric_id": ValidatedIdType.NUMERIC_ID.value,
    "numeric": ValidatedIdType.NUMERIC_ID.value,
    "number": ValidatedIdType.NUMERIC_ID.value,
    "account_id": ValidatedIdType.NUMERIC_ID.value,
}


class TokenVerificationStrategy(str, Enum):
    """How Bearer tokens are verified when making MCP tool calls."""

    CACHE_ONLY = "cache_only"
    USERINFO = "userinfo"
    INTROSPECT = "introspect"
    NONE = "none"


TOKEN_VERIFICATION_ALIASES: Dict[str, TokenVerificationStrategy] = {
    "cache_only": TokenVerificationStrategy.CACHE_ONLY,
    "cache": TokenVerificationStrategy.CACHE_ONLY,
    "session": TokenVerificationStrategy.CACHE_ONLY,
    "local": TokenVerificationStrategy.CACHE_ONLY,
    "userinfo": TokenVerificationStrategy.USERINFO,
    "user_info": TokenVerificationStrategy.USERINFO,
    "profile": TokenVerificationStrategy.USERINFO,
    "introspect": TokenVerificationStrategy.INTROSPECT,
    "introspection": TokenVerificationStrategy.INTROSPECT,
    "none": TokenVerificationStrategy.NONE,
    "disabled": TokenVerificationStrategy.NONE,
}


VALID_WORKFLOW_STEPS = frozenset(
    {
        "validate_id",
        "validate_password",
        "authenticate_credentials",
        "oauth_authorize",
        "oauth_exchange_code",
        "oauth_client_credentials",
        "oauth_password_grant",
        "oauth_device_code",
        "extract_tokens",
        "verify_token",
        "fetch_userinfo",
        "refresh_token",
        "mfa_challenge",
    }
)

DEFAULT_WORKFLOW_STEPS: Dict[str, List[str]] = {
    FrontendAuthMethod.ID_PASSWORD.value: [
        "validate_id",
        "validate_password",
        "authenticate_credentials",
        "extract_tokens",
    ],
    FrontendAuthMethod.OAUTH2.value: [
        "oauth_authorize",
        "oauth_exchange_code",
        "extract_tokens",
    ],
    FrontendAuthMethod.BEARER_TOKEN.value: [
        "verify_token",
    ],
}

# Built-in regex patterns for identifier validation
_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
_PHONE_ALLOWED_CHARS_RE = re.compile(r"^\+?[0-9][0-9\s().\-]{5,24}[0-9]$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
_EMPLOYEE_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{3,32}$")
_NUMERIC_ID_RE = re.compile(r"^[0-9]{4,20}$")


def normalize_auth_method(raw: Union[str, FrontendAuthMethod]) -> FrontendAuthMethod:
    """Normalizes an authentication method name or alias into `FrontendAuthMethod`."""
    if isinstance(raw, FrontendAuthMethod):
        return raw
    cleaned = str(raw).strip().lower().replace(" ", "_")
    if cleaned in METHOD_ALIASES:
        return METHOD_ALIASES[cleaned]
    raise ValueError(
        f"Unsupported frontend authentication method '{raw}'. "
        f"Expected one of {[m.value for m in FrontendAuthMethod]}."
    )


def normalize_grant_type(raw: Union[str, OAuthGrantType]) -> OAuthGrantType:
    """Normalizes an OAuth2 grant type string into `OAuthGrantType`."""
    if isinstance(raw, OAuthGrantType):
        return raw
    cleaned = str(raw).strip().lower()
    if cleaned in GRANT_TYPE_ALIASES:
        return GRANT_TYPE_ALIASES[cleaned]
    raise ValueError(
        f"Unsupported OAuth2 grant_type '{raw}'. "
        f"Expected one of {[g.value for g in OAuthGrantType]}."
    )


def normalize_token_verification(
    raw: Optional[Union[str, TokenVerificationStrategy]],
    default: TokenVerificationStrategy = TokenVerificationStrategy.CACHE_ONLY,
) -> TokenVerificationStrategy:
    """Normalizes a token verification strategy string into `TokenVerificationStrategy`."""
    if raw is None:
        return default
    if isinstance(raw, TokenVerificationStrategy):
        return raw
    cleaned = str(raw).strip().lower().replace("-", "_")
    if cleaned in TOKEN_VERIFICATION_ALIASES:
        return TOKEN_VERIFICATION_ALIASES[cleaned]
    raise ValueError(
        f"Unsupported token_verification '{raw}'. "
        f"Expected one of {[s.value for s in TokenVerificationStrategy]}."
    )


def _coerce_min_count(value: Any, field_name: str) -> int:
    """Coerces a boolean (`True` -> 1, `False` -> 0) or non-negative integer count."""
    if value is None:
        return 0
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"Password policy '{field_name}' cannot be negative (got {value}).")
        return value
    if isinstance(value, str):
        stripped = value.strip().lower()
        if stripped in ("true", "yes", "required"):
            return 1
        if stripped in ("false", "no", "none", ""):
            return 0
        if stripped.isdigit():
            return int(stripped)
    raise ValueError(
        f"Invalid value for password policy '{field_name}': {value!r}. Expected bool or non-negative int."
    )


def _resolve_secret_or_env(
    direct_val: Optional[str],
    env_var_name: Optional[str],
) -> str:
    """Resolves a credential value from a direct value or a referenced environment variable."""
    if direct_val:
        return str(direct_val)
    if env_var_name:
        env_val = os.getenv(str(env_var_name).strip(), "")
        if env_val:
            return env_val
    return ""


# ---------------------------------------------------------------------------
# Validation Result Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class IdValidationResult:
    """Result of validating a user identifier against `IdValidationConfig`."""

    valid: bool
    matched_type: Optional[str] = None
    normalized_id: str = ""
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "matched_type": self.matched_type,
            "normalized_id": self.normalized_id,
            "errors": list(self.errors),
        }


@dataclass
class PasswordValidationResult:
    """Result of validating a password against `PasswordPolicyConfig`."""

    valid: bool
    violations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "violations": list(self.violations),
        }


# ---------------------------------------------------------------------------
# Configuration Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class EndpointConfig:
    """HTTP specification for a single third-party authentication endpoint."""

    url: str
    method: str = "POST"
    content_type: str = "application/x-www-form-urlencoded"
    headers: Dict[str, str] = field(default_factory=dict)
    id_field: str = "id"
    password_field: str = "password"
    id_type_field: Optional[str] = None
    id_type_field_map: Dict[str, str] = field(default_factory=dict)
    auth_mode: Optional[str] = None  # "body" | "basic" | "bearer" | "none"
    extra_params: Dict[str, Any] = field(default_factory=dict)
    timeout_seconds: float = 15.0

    def resolve_url(self, base_url: str = "") -> str:
        """Resolves `self.url` against `base_url` if relative."""
        if self.url.startswith(("http://", "https://")):
            return self.url
        if base_url:
            return f"{base_url.rstrip('/')}/{self.url.lstrip('/')}"
        return self.url

    @classmethod
    def from_raw(
        cls,
        raw: Union[str, Dict[str, Any], "EndpointConfig"],
        *,
        default_method: str = "POST",
        default_content_type: str = "application/x-www-form-urlencoded",
    ) -> "EndpointConfig":
        if isinstance(raw, cls):
            return copy.deepcopy(raw)
        if isinstance(raw, str):
            url_str = raw.strip()
            if not url_str:
                raise ValueError("Endpoint URL string cannot be empty.")
            return cls(
                url=url_str,
                method=default_method.upper(),
                content_type=default_content_type,
            )
        if isinstance(raw, dict):
            url_val = str(raw.get("url") or raw.get("path") or raw.get("endpoint") or "").strip()
            if not url_val:
                raise ValueError(f"Endpoint object must specify a non-empty 'url' or 'path': {raw}")
            return cls(
                url=url_val,
                method=str(raw.get("method", default_method)).strip().upper(),
                content_type=str(raw.get("content_type", default_content_type)).strip(),
                headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
                id_field=str(raw.get("id_field") or raw.get("username_field") or "id").strip(),
                password_field=str(raw.get("password_field") or "password").strip(),
                id_type_field=(
                    str(raw["id_type_field"]).strip()
                    if raw.get("id_type_field")
                    else None
                ),
                id_type_field_map={
                    ID_TYPE_ALIASES.get(str(k).strip().lower(), str(k).strip().lower()): str(v)
                    for k, v in (raw.get("id_type_field_map") or {}).items()
                },
                auth_mode=(
                    str(raw["auth_mode"]).strip().lower()
                    if raw.get("auth_mode")
                    else None
                ),
                extra_params=dict(raw.get("extra_params") or {}),
                timeout_seconds=float(raw.get("timeout_seconds", 15.0)),
            )
        raise ValueError(f"Unsupported endpoint definition type: {type(raw)}")

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "url": self.url,
            "method": self.method,
            "content_type": self.content_type,
        }
        if self.headers:
            result["headers"] = dict(self.headers)
        if self.id_field != "id":
            result["id_field"] = self.id_field
        if self.password_field != "password":
            result["password_field"] = self.password_field
        if self.id_type_field:
            result["id_type_field"] = self.id_type_field
        if self.id_type_field_map:
            result["id_type_field_map"] = dict(self.id_type_field_map)
        if self.auth_mode:
            result["auth_mode"] = self.auth_mode
        if self.extra_params:
            result["extra_params"] = dict(self.extra_params)
        if self.timeout_seconds != 15.0:
            result["timeout_seconds"] = self.timeout_seconds
        return result


@dataclass
class AuthEndpointsConfig:
    """Collection of endpoints exposed by a third-party authentication server."""

    base_url: str = ""
    authorize: Optional[EndpointConfig] = None
    token: Optional[EndpointConfig] = None
    login: Optional[EndpointConfig] = None
    userinfo: Optional[EndpointConfig] = None
    introspect: Optional[EndpointConfig] = None
    refresh: Optional[EndpointConfig] = None
    revoke: Optional[EndpointConfig] = None
    jwks: Optional[EndpointConfig] = None
    device_authorization: Optional[EndpointConfig] = None
    mfa_verify: Optional[EndpointConfig] = None
    custom: Dict[str, EndpointConfig] = field(default_factory=dict)

    def get_endpoint(self, name: str) -> Optional[EndpointConfig]:
        key = name.strip().lower().replace("-", "_")
        if key in ("authorize", "authorization", "authorization_endpoint"):
            return self.authorize
        if key in ("token", "token_endpoint"):
            return self.token
        if key in ("login", "id_password", "authenticate", "credentials", "signin"):
            return self.login
        if key in ("userinfo", "user_info", "userinfo_endpoint", "profile"):
            return self.userinfo
        if key in ("introspect", "introspection", "introspection_endpoint"):
            return self.introspect
        if key in ("refresh", "refresh_endpoint"):
            return self.refresh or self.token
        if key in ("revoke", "logout", "revocation_endpoint"):
            return self.revoke
        if key in ("jwks", "jwks_uri"):
            return self.jwks
        if key in ("device_authorization", "device", "device_code"):
            return self.device_authorization
        if key in ("mfa_verify", "mfa", "challenge"):
            return self.mfa_verify
        return self.custom.get(key)

    def resolve_endpoint_url(self, name: str) -> Optional[str]:
        ep = self.get_endpoint(name)
        return ep.resolve_url(self.base_url) if ep is not None else None

    @classmethod
    def from_dict(cls, raw: Optional[Dict[str, Any]]) -> "AuthEndpointsConfig":
        if not raw:
            return cls()
        if not isinstance(raw, dict):
            raise ValueError(f"'endpoints' must be a JSON object, got {type(raw)}.")

        base_url = str(raw.get("base_url") or raw.get("issuer") or "").strip().rstrip("/")
        known_specs: Dict[str, Tuple[str, str, Tuple[str, ...]]] = {
            "authorize": (
                "GET",
                "application/x-www-form-urlencoded",
                ("authorize", "authorization", "authorization_endpoint", "auth_url"),
            ),
            "token": (
                "POST",
                "application/x-www-form-urlencoded",
                ("token", "token_endpoint", "token_url"),
            ),
            "login": (
                "POST",
                "application/json",
                ("login", "id_password", "authenticate", "credentials", "signin", "login_url"),
            ),
            "userinfo": (
                "GET",
                "application/json",
                ("userinfo", "user_info", "userinfo_endpoint", "profile"),
            ),
            "introspect": (
                "POST",
                "application/x-www-form-urlencoded",
                ("introspect", "introspection", "introspection_endpoint"),
            ),
            "refresh": (
                "POST",
                "application/x-www-form-urlencoded",
                ("refresh", "refresh_endpoint", "refresh_url"),
            ),
            "revoke": (
                "POST",
                "application/x-www-form-urlencoded",
                ("revoke", "logout", "revocation_endpoint", "logout_url"),
            ),
            "jwks": (
                "GET",
                "application/json",
                ("jwks", "jwks_uri"),
            ),
            "device_authorization": (
                "POST",
                "application/x-www-form-urlencoded",
                ("device_authorization", "device_code", "device_endpoint"),
            ),
            "mfa_verify": (
                "POST",
                "application/json",
                ("mfa_verify", "mfa", "challenge"),
            ),
        }

        consumed_keys = {"base_url", "issuer", "custom"}
        parsed_fields: Dict[str, Any] = {"base_url": base_url}

        for attr_name, (def_method, def_ct, aliases) in known_specs.items():
            for alias in aliases:
                if alias in raw and raw[alias] is not None:
                    consumed_keys.add(alias)
                    parsed_fields[attr_name] = EndpointConfig.from_raw(
                        raw[alias],
                        default_method=def_method,
                        default_content_type=def_ct,
                    )
                    break

        custom_eps: Dict[str, EndpointConfig] = {}
        if isinstance(raw.get("custom"), dict):
            for ck, cv in raw["custom"].items():
                if cv is not None:
                    custom_eps[str(ck).strip().lower()] = EndpointConfig.from_raw(
                        cv,
                        default_method="POST",
                        default_content_type="application/json",
                    )

        for k, v in raw.items():
            if k not in consumed_keys and v is not None:
                custom_eps[str(k).strip().lower()] = EndpointConfig.from_raw(
                    v,
                    default_method="POST",
                    default_content_type="application/json",
                )

        parsed_fields["custom"] = custom_eps
        return cls(**parsed_fields)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        if self.base_url:
            out["base_url"] = self.base_url
        for attr in (
            "authorize",
            "token",
            "login",
            "userinfo",
            "introspect",
            "refresh",
            "revoke",
            "jwks",
            "device_authorization",
            "mfa_verify",
        ):
            ep: Optional[EndpointConfig] = getattr(self, attr)
            if ep is not None:
                out[attr] = ep.to_dict()
        if self.custom:
            out["custom"] = {k: v.to_dict() for k, v in self.custom.items()}
        return out


@dataclass
class IdValidationConfig:
    """
    Configuration for validating user identifiers (`id`) when authenticating with
    `id_password` (e.g. `email`, `phone`, `username`, `uuid`, `employee_id`, `numeric_id`,
    or custom regex patterns).
    """

    types: List[str] = field(
        default_factory=lambda: [ValidatedIdType.EMAIL.value, ValidatedIdType.PHONE.value]
    )
    custom_patterns: Dict[str, str] = field(default_factory=dict)
    min_phone_digits: int = 7
    max_phone_digits: int = 15
    min_username_length: int = 3
    max_username_length: int = 64
    normalize_lowercase_email: bool = True
    normalize_strip_phone_separators: bool = False

    def __post_init__(self) -> None:
        normalized_types: List[str] = []
        for raw_t in self.types:
            canon = ID_TYPE_ALIASES.get(str(raw_t).strip().lower(), str(raw_t).strip().lower())
            if not canon:
                continue
            built_in_values = {t.value for t in ValidatedIdType}
            if canon not in built_in_values and canon not in self.custom_patterns:
                raise ValueError(
                    f"Unknown validated ID type '{raw_t}'. Built-in types are "
                    f"{sorted(built_in_values)}, or supply a regex in 'custom_patterns'."
                )
            if canon not in normalized_types:
                normalized_types.append(canon)
        if not normalized_types:
            raise ValueError("At least one validated ID type must be configured.")
        self.types = normalized_types

        # Validate custom regex compilation upfront
        for ctype, pattern in self.custom_patterns.items():
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(
                    f"Invalid custom regex pattern for ID type '{ctype}': {exc}"
                ) from exc

    def _matches_single_type(self, value: str, id_type: str) -> Tuple[bool, str, Optional[str]]:
        """Checks whether `value` satisfies `id_type`, returning `(ok, normalized, error)`."""
        if id_type in self.custom_patterns:
            pat = re.compile(self.custom_patterns[id_type])
            if pat.fullmatch(value):
                return True, value, None
            return False, value, f"Identifier does not match pattern for '{id_type}'."

        if id_type == ValidatedIdType.EMAIL.value:
            if _EMAIL_RE.fullmatch(value):
                norm = value.lower() if self.normalize_lowercase_email else value
                return True, norm, None
            return False, value, "Identifier is not a valid email address."

        if id_type == ValidatedIdType.PHONE.value:
            if not _PHONE_ALLOWED_CHARS_RE.fullmatch(value):
                return False, value, "Identifier is not a valid phone number."
            digits_only = re.sub(r"\D", "", value)
            if not (self.min_phone_digits <= len(digits_only) <= self.max_phone_digits):
                return (
                    False,
                    value,
                    f"Phone number must contain between {self.min_phone_digits} and "
                    f"{self.max_phone_digits} digits (got {len(digits_only)}).",
                )
            if self.normalize_strip_phone_separators:
                prefix = "+" if value.startswith("+") else ""
                return True, f"{prefix}{digits_only}", None
            return True, value, None

        if id_type == ValidatedIdType.USERNAME.value:
            username_re = re.compile(
                rf"^[a-zA-Z0-9._\-]{{{self.min_username_length},{self.max_username_length}}}$"
            )
            if username_re.fullmatch(value):
                return True, value, None
            return (
                False,
                value,
                f"Username must be {self.min_username_length}-{self.max_username_length} "
                "characters using letters, numbers, '.', '_', or '-'.",
            )

        if id_type == ValidatedIdType.UUID.value:
            if _UUID_RE.fullmatch(value):
                return True, value.lower(), None
            return False, value, "Identifier is not a valid UUID."

        if id_type == ValidatedIdType.EMPLOYEE_ID.value:
            if _EMPLOYEE_ID_RE.fullmatch(value):
                return True, value, None
            return False, value, "Identifier is not a valid employee_id."

        if id_type == ValidatedIdType.NUMERIC_ID.value:
            if _NUMERIC_ID_RE.fullmatch(value):
                return True, value, None
            return False, value, "Identifier is not a valid numeric_id."

        return False, value, f"Unsupported ID type '{id_type}'."

    def validate(
        self,
        identifier: Any,
        id_type: Optional[str] = None,
    ) -> IdValidationResult:
        """
        Validates `identifier` against configured `types`.
        If `id_type` is explicitly provided, verifies that `id_type` is permitted and matches.
        Otherwise, tests each configured ID type in order and returns the first match.
        """
        if not isinstance(identifier, str) or not identifier.strip():
            return IdValidationResult(
                valid=False,
                errors=["Identifier ('id') must be a non-empty string."],
            )
        cleaned = identifier.strip()

        if id_type is not None:
            canon_type = ID_TYPE_ALIASES.get(id_type.strip().lower(), id_type.strip().lower())
            if canon_type not in self.types:
                return IdValidationResult(
                    valid=False,
                    normalized_id=cleaned,
                    errors=[
                        f"ID type '{id_type}' is not allowed. Accepted ID types: {self.types}."
                    ],
                )
            ok, norm_val, err = self._matches_single_type(cleaned, canon_type)
            if ok:
                return IdValidationResult(
                    valid=True,
                    matched_type=canon_type,
                    normalized_id=norm_val,
                )
            return IdValidationResult(
                valid=False,
                normalized_id=cleaned,
                errors=[err or f"Invalid '{canon_type}' identifier."],
            )

        type_errors: List[str] = []
        for candidate_type in self.types:
            ok, norm_val, err = self._matches_single_type(cleaned, candidate_type)
            if ok:
                return IdValidationResult(
                    valid=True,
                    matched_type=candidate_type,
                    normalized_id=norm_val,
                )
            if err:
                type_errors.append(f"{candidate_type}: {err}")

        return IdValidationResult(
            valid=False,
            normalized_id=cleaned,
            errors=[
                f"Identifier '{cleaned}' does not match any accepted ID type ({', '.join(self.types)})."
            ]
            + type_errors,
        )

    @classmethod
    def from_raw(cls, raw: Any) -> "IdValidationConfig":
        if isinstance(raw, cls):
            return copy.deepcopy(raw)
        if raw is None:
            return cls()
        if isinstance(raw, (list, tuple)):
            types_list: List[str] = []
            custom_patterns: Dict[str, str] = {}
            for item in raw:
                if isinstance(item, str):
                    types_list.append(item)
                elif isinstance(item, dict):
                    t_name = str(item.get("type") or item.get("name") or "").strip().lower()
                    if not t_name:
                        raise ValueError(f"ID type dict entry must include 'type': {item}")
                    if item.get("pattern") or item.get("regex"):
                        custom_patterns[
                            ID_TYPE_ALIASES.get(t_name, t_name)
                        ] = str(item.get("pattern") or item.get("regex"))
                    types_list.append(t_name)
                else:
                    raise ValueError(f"Invalid validated_id_types entry: {item!r}")
            return cls(types=types_list, custom_patterns=custom_patterns)
        if isinstance(raw, dict):
            raw_types = (
                raw.get("types")
                or raw.get("validated_id_types")
                or raw.get("id_types")
                or raw.get("allowed_types")
            )
            custom_patterns = {
                ID_TYPE_ALIASES.get(str(k).strip().lower(), str(k).strip().lower()): str(v)
                for k, v in (raw.get("custom_patterns") or raw.get("patterns") or {}).items()
            }
            types_list = []
            if isinstance(raw_types, (list, tuple)):
                for item in raw_types:
                    if isinstance(item, str):
                        types_list.append(item)
                    elif isinstance(item, dict):
                        t_name = str(item.get("type") or item.get("name") or "").strip().lower()
                        if item.get("pattern") or item.get("regex"):
                            custom_patterns[
                                ID_TYPE_ALIASES.get(t_name, t_name)
                            ] = str(item.get("pattern") or item.get("regex"))
                        types_list.append(t_name)
            elif isinstance(raw_types, str):
                types_list = [s.strip() for s in raw_types.split(",") if s.strip()]
            else:
                types_list = [ValidatedIdType.EMAIL.value, ValidatedIdType.PHONE.value]

            return cls(
                types=types_list,
                custom_patterns=custom_patterns,
                min_phone_digits=int(raw.get("min_phone_digits", 7)),
                max_phone_digits=int(raw.get("max_phone_digits", 15)),
                min_username_length=int(raw.get("min_username_length", 3)),
                max_username_length=int(raw.get("max_username_length", 64)),
                normalize_lowercase_email=bool(raw.get("normalize_lowercase_email", True)),
                normalize_strip_phone_separators=bool(
                    raw.get("normalize_strip_phone_separators", False)
                ),
            )
        raise ValueError(f"Unsupported id_validation format: {type(raw)}")

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"types": list(self.types)}
        if self.custom_patterns:
            out["custom_patterns"] = dict(self.custom_patterns)
        if self.min_phone_digits != 7:
            out["min_phone_digits"] = self.min_phone_digits
        if self.max_phone_digits != 15:
            out["max_phone_digits"] = self.max_phone_digits
        if self.min_username_length != 3:
            out["min_username_length"] = self.min_username_length
        if self.max_username_length != 64:
            out["max_username_length"] = self.max_username_length
        return out


@dataclass
class PasswordPolicyConfig:
    """
    Password complexity policy enforced before sending `id` + `password` credentials
    to a third-party authentication server.

    Supports configuring:
    - Minimum and maximum character length (`min_length` / `length`, `max_length`)
    - Capital / uppercase letters (`min_uppercase` / `capital` / `uppercase`)
    - Lowercase letters (`min_lowercase` / `lowercase`)
    - Numbers / digits (`min_numbers` / `numbers` / `digits`)
    - Special characters (`min_special_characters` / `special_characters`, plus custom character set)
    - Whitespace restrictions (`forbid_whitespace`)
    - Preventing the user identifier from appearing inside the password (`disallow_id_in_password`)
    - Optional custom regex (`custom_regex`)
    """

    min_length: int = 8
    max_length: Optional[int] = 128
    min_uppercase: int = 1
    min_lowercase: int = 0
    min_numbers: int = 1
    min_special_characters: int = 1
    special_characters_set: str = DEFAULT_SPECIAL_CHARACTERS
    forbid_whitespace: bool = False
    disallow_id_in_password: bool = False
    custom_regex: Optional[str] = None

    def __post_init__(self) -> None:
        if self.min_length < 0:
            raise ValueError(f"Password policy min_length cannot be negative (got {self.min_length}).")
        if self.max_length is not None and self.max_length < self.min_length:
            raise ValueError(
                f"Password policy max_length ({self.max_length}) cannot be less than "
                f"min_length ({self.min_length})."
            )
        if self.custom_regex:
            try:
                re.compile(self.custom_regex)
            except re.error as exc:
                raise ValueError(f"Invalid custom_regex in password_policy: {exc}") from exc

    def validate(
        self,
        password: Any,
        identifier: Optional[str] = None,
    ) -> PasswordValidationResult:
        """Validates `password` against all configured policy rules."""
        if not isinstance(password, str) or password == "":
            return PasswordValidationResult(
                valid=False,
                violations=["Password must be a non-empty string."],
            )

        violations: List[str] = []

        if len(password) < self.min_length:
            violations.append(
                f"Password must be at least {self.min_length} characters long (got {len(password)})."
            )
        if self.max_length is not None and len(password) > self.max_length:
            violations.append(
                f"Password must be at most {self.max_length} characters long (got {len(password)})."
            )

        if self.min_uppercase > 0:
            upper_count = sum(1 for ch in password if ch.isupper())
            if upper_count < self.min_uppercase:
                violations.append(
                    f"Password must contain at least {self.min_uppercase} capital/uppercase "
                    f"letter(s) (got {upper_count})."
                )

        if self.min_lowercase > 0:
            lower_count = sum(1 for ch in password if ch.islower())
            if lower_count < self.min_lowercase:
                violations.append(
                    f"Password must contain at least {self.min_lowercase} lowercase "
                    f"letter(s) (got {lower_count})."
                )

        if self.min_numbers > 0:
            digit_count = sum(1 for ch in password if ch.isdigit())
            if digit_count < self.min_numbers:
                violations.append(
                    f"Password must contain at least {self.min_numbers} number(s)/digit(s) "
                    f"(got {digit_count})."
                )

        if self.min_special_characters > 0:
            special_set = set(self.special_characters_set)
            special_count = sum(
                1
                for ch in password
                if (ch in special_set) or (not ch.isalnum() and not ch.isspace() and not special_set)
            )
            if special_count < self.min_special_characters:
                violations.append(
                    f"Password must contain at least {self.min_special_characters} special "
                    f"character(s) from '{self.special_characters_set}' (got {special_count})."
                )

        if self.forbid_whitespace and any(ch.isspace() for ch in password):
            violations.append("Password must not contain whitespace characters.")

        if self.disallow_id_in_password and identifier:
            clean_id = identifier.strip().lower()
            id_local = clean_id.split("@", 1)[0] if "@" in clean_id else clean_id
            if len(id_local) >= 3 and id_local in password.lower():
                violations.append("Password must not contain the user identifier.")

        if self.custom_regex:
            if not re.search(self.custom_regex, password):
                violations.append("Password does not satisfy the required custom_regex policy.")

        return PasswordValidationResult(valid=len(violations) == 0, violations=violations)

    @classmethod
    def from_dict(cls, raw: Optional[Dict[str, Any]]) -> "PasswordPolicyConfig":
        if raw is None:
            return cls()
        if isinstance(raw, cls):
            return copy.deepcopy(raw)
        if not isinstance(raw, dict):
            raise ValueError(f"'password_policy' must be a JSON object, got {type(raw)}.")

        norm = {str(k).strip().lower().replace("-", "_"): v for k, v in raw.items()}

        # Length handling: supports `min_length`, `max_length`, or `length` (int or {min, max})
        min_length = 8
        max_length: Optional[int] = 128
        if "length" in norm and norm["length"] is not None:
            length_val = norm["length"]
            if isinstance(length_val, dict):
                if "min" in length_val and length_val["min"] is not None:
                    min_length = int(length_val["min"])
                if "max" in length_val:
                    max_length = int(length_val["max"]) if length_val["max"] is not None else None
            else:
                min_length = int(length_val)
        if "min_length" in norm and norm["min_length"] is not None:
            min_length = int(norm["min_length"])
        if "max_length" in norm:
            max_length = int(norm["max_length"]) if norm["max_length"] is not None else None

        # Capital / uppercase
        upper_raw = next(
            (
                norm[k]
                for k in (
                    "min_uppercase",
                    "min_capital",
                    "min_capitals",
                    "capital",
                    "capitals",
                    "uppercase",
                    "require_uppercase",
                    "require_capital",
                )
                if k in norm
            ),
            0,
        )
        min_uppercase = _coerce_min_count(upper_raw, "capital/uppercase")

        # Lowercase
        lower_raw = next(
            (
                norm[k]
                for k in ("min_lowercase", "lowercase", "require_lowercase")
                if k in norm
            ),
            0,
        )
        min_lowercase = _coerce_min_count(lower_raw, "lowercase")

        # Numbers / digits
        num_raw = next(
            (
                norm[k]
                for k in (
                    "min_numbers",
                    "min_digits",
                    "numbers",
                    "number",
                    "digits",
                    "digit",
                    "require_numbers",
                    "require_digits",
                )
                if k in norm
            ),
            0,
        )
        min_numbers = _coerce_min_count(num_raw, "numbers")

        # Special characters (including common spelling variants)
        special_charset = str(
            norm.get("special_characters_set")
            or norm.get("allowed_special_characters")
            or norm.get("special_charset")
            or DEFAULT_SPECIAL_CHARACTERS
        )
        spec_key = next(
            (
                k
                for k in (
                    "min_special_characters",
                    "min_special_caracters",
                    "min_special_chars",
                    "special_characters",
                    "special_caracters",
                    "special_chars",
                    "symbols",
                    "require_special_characters",
                    "require_special_caracters",
                    "require_symbols",
                )
                if k in norm
            ),
            None,
        )
        if spec_key is None:
            min_special = 0
        else:
            spec_val = norm[spec_key]
            if (
                isinstance(spec_val, str)
                and spec_val.strip().lower() not in ("true", "false", "yes", "no", "required", "none", "")
                and not spec_val.strip().isdigit()
            ):
                special_charset = spec_val
                min_special = 1
            else:
                min_special = _coerce_min_count(spec_val, "special_characters")

        forbid_ws = bool(norm.get("forbid_whitespace") or norm.get("no_spaces", False))
        if "allow_whitespace" in norm:
            forbid_ws = not bool(norm["allow_whitespace"])
        if "allow_spaces" in norm:
            forbid_ws = not bool(norm["allow_spaces"])

        disallow_id = bool(
            norm.get("disallow_id_in_password") or norm.get("forbid_id_in_password", False)
        )
        custom_regex = str(norm["custom_regex"]) if norm.get("custom_regex") else None

        return cls(
            min_length=min_length,
            max_length=max_length,
            min_uppercase=min_uppercase,
            min_lowercase=min_lowercase,
            min_numbers=min_numbers,
            min_special_characters=min_special,
            special_characters_set=special_charset,
            forbid_whitespace=forbid_ws,
            disallow_id_in_password=disallow_id,
            custom_regex=custom_regex,
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "min_length": self.min_length,
            "max_length": self.max_length,
            "capital": self.min_uppercase,
            "lowercase": self.min_lowercase,
            "numbers": self.min_numbers,
            "special_characters": self.min_special_characters,
            "special_characters_set": self.special_characters_set,
            "forbid_whitespace": self.forbid_whitespace,
            "disallow_id_in_password": self.disallow_id_in_password,
        }
        if self.custom_regex:
            out["custom_regex"] = self.custom_regex
        return out


@dataclass
class AuthWorkflowConfig:
    """
    Defines the authentication workflow for connecting to the third-party provider
    and enforcing authentication when making MCP tool calls.
    """

    default_method: FrontendAuthMethod = FrontendAuthMethod.OAUTH2
    oauth_grant_type: OAuthGrantType = OAuthGrantType.AUTHORIZATION_CODE
    use_pkce: bool = False
    steps: Dict[str, List[str]] = field(default_factory=lambda: copy.deepcopy(DEFAULT_WORKFLOW_STEPS))
    token_verification: TokenVerificationStrategy = TokenVerificationStrategy.CACHE_ONLY
    auto_refresh: bool = True
    require_auth_for_tool_calls: bool = True
    protect_discovery_tools: bool = False
    protected_tools: List[str] = field(default_factory=list)
    exempt_tools: List[str] = field(default_factory=list)
    propagate_token_to_backend: bool = False
    propagate_user_to_gateway: bool = True
    session_ttl_seconds: int = 3600
    token_buffer_seconds: int = 60
    expose_mcp_tools: bool = False
    token_response_mapping: Dict[str, str] = field(
        default_factory=lambda: {
            "access_token": "access_token",
            "refresh_token": "refresh_token",
            "expires_in": "expires_in",
            "token_type": "token_type",
            "user_id": "sub",
        }
    )

    def get_steps_for_method(self, method: Union[str, FrontendAuthMethod]) -> List[str]:
        canon = normalize_auth_method(method).value
        if canon in self.steps:
            return list(self.steps[canon])
        return list(DEFAULT_WORKFLOW_STEPS.get(canon, []))

    @classmethod
    def from_dict(
        cls,
        raw: Optional[Dict[str, Any]],
        *,
        configured_methods: Optional[List[FrontendAuthMethod]] = None,
    ) -> "AuthWorkflowConfig":
        methods = configured_methods or [FrontendAuthMethod.OAUTH2]
        default_m = methods[0]

        if raw is None:
            return cls(default_method=default_m)
        if isinstance(raw, cls):
            return copy.deepcopy(raw)
        if not isinstance(raw, dict):
            raise ValueError(f"'workflow' must be a JSON object, got {type(raw)}.")

        norm = {str(k).strip().lower().replace("-", "_"): v for k, v in raw.items()}

        if norm.get("default_method"):
            default_m = normalize_auth_method(norm["default_method"])

        grant_raw = (
            norm.get("oauth_grant_type")
            or norm.get("grant_type")
            or norm.get("oauth_flow")
            or OAuthGrantType.AUTHORIZATION_CODE.value
        )
        grant_type = normalize_grant_type(grant_raw)
        use_pkce = bool(
            norm.get("use_pkce", False)
            or grant_type == OAuthGrantType.AUTHORIZATION_CODE_PKCE
        )

        # Build step pipelines
        resolved_steps: Dict[str, List[str]] = copy.deepcopy(DEFAULT_WORKFLOW_STEPS)
        if grant_type == OAuthGrantType.CLIENT_CREDENTIALS:
            resolved_steps[FrontendAuthMethod.OAUTH2.value] = [
                "oauth_client_credentials",
                "extract_tokens",
            ]
        elif grant_type == OAuthGrantType.PASSWORD:
            resolved_steps[FrontendAuthMethod.OAUTH2.value] = [
                "validate_id",
                "validate_password",
                "oauth_password_grant",
                "extract_tokens",
            ]
        elif grant_type == OAuthGrantType.DEVICE_CODE:
            resolved_steps[FrontendAuthMethod.OAUTH2.value] = [
                "oauth_device_code",
                "extract_tokens",
            ]

        raw_steps = norm.get("steps")
        if isinstance(raw_steps, list):
            validated_list = cls._validate_step_list(raw_steps)
            resolved_steps[default_m.value] = validated_list
        elif isinstance(raw_steps, dict):
            for m_key, step_seq in raw_steps.items():
                canon_m = normalize_auth_method(m_key).value
                if not isinstance(step_seq, list):
                    raise ValueError(f"Workflow steps for '{m_key}' must be a list of step names.")
                resolved_steps[canon_m] = cls._validate_step_list(step_seq)

        token_ver = normalize_token_verification(
            norm.get("token_verification") or norm.get("verify_on_tool_call"),
            default=TokenVerificationStrategy.CACHE_ONLY,
        )

        req_auth = bool(
            norm.get(
                "require_auth_for_tool_calls",
                norm.get("require_auth", norm.get("enforce_on_tool_calls", True)),
            )
        )

        mapping = {
            "access_token": "access_token",
            "refresh_token": "refresh_token",
            "expires_in": "expires_in",
            "token_type": "token_type",
            "user_id": "sub",
        }
        if isinstance(norm.get("token_response_mapping"), dict):
            for mk, mv in norm["token_response_mapping"].items():
                mapping[str(mk)] = str(mv)

        return cls(
            default_method=default_m,
            oauth_grant_type=grant_type,
            use_pkce=use_pkce,
            steps=resolved_steps,
            token_verification=token_ver,
            auto_refresh=bool(norm.get("auto_refresh", True)),
            require_auth_for_tool_calls=req_auth,
            protect_discovery_tools=bool(norm.get("protect_discovery_tools", False)),
            protected_tools=[str(t) for t in (norm.get("protected_tools") or [])],
            exempt_tools=[str(t) for t in (norm.get("exempt_tools") or [])],
            propagate_token_to_backend=bool(norm.get("propagate_token_to_backend", False)),
            propagate_user_to_gateway=bool(norm.get("propagate_user_to_gateway", True)),
            session_ttl_seconds=int(norm.get("session_ttl_seconds", 3600)),
            token_buffer_seconds=int(norm.get("token_buffer_seconds", 60)),
            expose_mcp_tools=bool(norm.get("expose_mcp_tools", False)),
            token_response_mapping=mapping,
        )

    @staticmethod
    def _validate_step_list(raw_list: Iterable[Any]) -> List[str]:
        out: List[str] = []
        for item in raw_list:
            step_name = str(item).strip().lower().replace("-", "_")
            if step_name not in VALID_WORKFLOW_STEPS:
                raise ValueError(
                    f"Unsupported authentication workflow step '{item}'. "
                    f"Supported steps: {sorted(VALID_WORKFLOW_STEPS)}."
                )
            out.append(step_name)
        if not out:
            raise ValueError("Workflow step list cannot be empty.")
        return out

    def to_dict(self) -> Dict[str, Any]:
        return {
            "default_method": self.default_method.value,
            "oauth_grant_type": self.oauth_grant_type.value,
            "use_pkce": self.use_pkce,
            "steps": {k: list(v) for k, v in self.steps.items()},
            "token_verification": self.token_verification.value,
            "auto_refresh": self.auto_refresh,
            "require_auth_for_tool_calls": self.require_auth_for_tool_calls,
            "protect_discovery_tools": self.protect_discovery_tools,
            "protected_tools": list(self.protected_tools),
            "exempt_tools": list(self.exempt_tools),
            "propagate_token_to_backend": self.propagate_token_to_backend,
            "propagate_user_to_gateway": self.propagate_user_to_gateway,
            "session_ttl_seconds": self.session_ttl_seconds,
            "token_buffer_seconds": self.token_buffer_seconds,
            "expose_mcp_tools": self.expose_mcp_tools,
            "token_response_mapping": dict(self.token_response_mapping),
        }


@dataclass
class ProviderAuthConfig:
    """Complete frontend authentication configuration for a third-party auth provider."""

    provider_id: str
    name: str
    methods: List[FrontendAuthMethod]
    endpoints: AuthEndpointsConfig
    workflow: AuthWorkflowConfig
    id_validation: IdValidationConfig = field(default_factory=IdValidationConfig)
    password_policy: PasswordPolicyConfig = field(default_factory=PasswordPolicyConfig)
    enabled: bool = True
    client_id: str = ""
    client_secret: str = ""
    client_id_env: Optional[str] = None
    client_secret_env: Optional[str] = None
    scopes: List[str] = field(default_factory=list)
    redirect_uri: str = ""
    audience: Optional[str] = None
    default_credentials: Dict[str, Any] = field(default_factory=dict)
    mock_mode: bool = False

    @property
    def resolved_client_id(self) -> str:
        return _resolve_secret_or_env(self.client_id, self.client_id_env)

    @property
    def resolved_client_secret(self) -> str:
        return _resolve_secret_or_env(self.client_secret, self.client_secret_env)

    @property
    def scope_string(self) -> str:
        return " ".join(self.scopes)

    def supports_method(self, method: Union[str, FrontendAuthMethod]) -> bool:
        canon = normalize_auth_method(method)
        return canon in self.methods

    def resolve_default_credentials(self) -> Dict[str, Any]:
        """Resolves optional default credentials (supporting `*_env` indirection)."""
        if not self.default_credentials:
            return {}
        dc = dict(self.default_credentials)
        resolved: Dict[str, Any] = {}
        if dc.get("method"):
            resolved["method"] = dc["method"]
        id_val = _resolve_secret_or_env(dc.get("id") or dc.get("username"), dc.get("id_env"))
        pw_val = _resolve_secret_or_env(dc.get("password"), dc.get("password_env"))
        tok_val = _resolve_secret_or_env(
            dc.get("access_token") or dc.get("token"),
            dc.get("access_token_env") or dc.get("token_env"),
        )
        if id_val:
            resolved["id"] = id_val
        if dc.get("id_type"):
            resolved["id_type"] = dc["id_type"]
        if pw_val:
            resolved["password"] = pw_val
        if tok_val:
            resolved["access_token"] = tok_val
        return resolved

    def validate_credentials(
        self,
        identifier: str,
        password: str,
        id_type: Optional[str] = None,
    ) -> Tuple[IdValidationResult, PasswordValidationResult]:
        """Validates both `identifier` and `password` against this provider's policies."""
        id_res = self.id_validation.validate(identifier, id_type=id_type)
        pw_res = self.password_policy.validate(
            password,
            identifier=id_res.normalized_id or identifier,
        )
        return id_res, pw_res

    def requires_auth_for_tool(self, tool_name: str) -> bool:
        """Determines whether an MCP tool requires frontend authentication under this provider."""
        if not self.enabled or not self.workflow.require_auth_for_tool_calls:
            return False
        if tool_name in self.workflow.exempt_tools:
            return False
        if self.workflow.protected_tools:
            return tool_name in self.workflow.protected_tools
        if tool_name in DISCOVERY_MCP_TOOLS:
            return self.workflow.protect_discovery_tools
        return True

    @classmethod
    def from_dict(
        cls,
        raw: Dict[str, Any],
        *,
        fallback_provider_id: str = "default",
    ) -> "ProviderAuthConfig":
        if not isinstance(raw, dict):
            raise ValueError(f"Provider configuration must be a JSON object, got {type(raw)}.")

        norm = {str(k).strip().lower().replace("-", "_"): v for k, v in raw.items()}
        provider_id = str(norm.get("provider_id") or norm.get("id") or fallback_provider_id).strip()
        name = str(norm.get("name") or provider_id).strip()

        raw_methods = norm.get("methods") or norm.get("auth_methods") or norm.get("auth_method")
        if raw_methods is None:
            methods = [FrontendAuthMethod.OAUTH2, FrontendAuthMethod.ID_PASSWORD]
        elif isinstance(raw_methods, str):
            methods = [normalize_auth_method(m) for m in raw_methods.split(",") if m.strip()]
        elif isinstance(raw_methods, list):
            methods = []
            for m in raw_methods:
                canon_m = normalize_auth_method(m)
                if canon_m not in methods:
                    methods.append(canon_m)
        else:
            raise ValueError(f"'methods' must be a list or string, got {type(raw_methods)}.")

        if not methods:
            raise ValueError(f"Provider '{provider_id}' must declare at least one authentication method.")

        endpoints = AuthEndpointsConfig.from_dict(norm.get("endpoints"))
        workflow = AuthWorkflowConfig.from_dict(
            norm.get("workflow"),
            configured_methods=methods,
        )

        # Validate that required endpoints exist for enabled methods (unless mock_mode)
        mock_mode = bool(norm.get("mock_mode", False))
        if not mock_mode:
            if (
                FrontendAuthMethod.ID_PASSWORD in methods
                and endpoints.login is None
                and endpoints.token is None
            ):
                raise ValueError(
                    f"Provider '{provider_id}' enables 'id_password' but defines neither "
                    "'endpoints.login' nor 'endpoints.token'."
                )
            if FrontendAuthMethod.OAUTH2 in methods and endpoints.token is None:
                raise ValueError(
                    f"Provider '{provider_id}' enables 'oauth2' but does not define 'endpoints.token'."
                )

        # ID validation & password policy (can live at provider level or nested under `id_password`)
        id_pw_section = norm.get("id_password") if isinstance(norm.get("id_password"), dict) else {}
        raw_id_val = (
            norm.get("id_validation")
            or norm.get("validated_id_types")
            or norm.get("id_types")
            or norm.get("allowed_id_types")
            or id_pw_section.get("id_validation")
            or id_pw_section.get("validated_id_types")
            or id_pw_section.get("id_types")
        )
        id_validation = IdValidationConfig.from_raw(raw_id_val)

        raw_pw_policy = (
            norm.get("password_policy")
            or id_pw_section.get("password_policy")
        )
        password_policy = PasswordPolicyConfig.from_dict(raw_pw_policy)

        # OAuth client metadata (can live at top-level or inside `oauth` block)
        oauth_sub = norm.get("oauth") or norm.get("oauth2")
        oauth_dict = (
            {str(k).strip().lower().replace("-", "_"): v for k, v in oauth_sub.items()}
            if isinstance(oauth_sub, dict)
            else {}
        )

        client_id = str(oauth_dict.get("client_id") or norm.get("client_id") or "")
        client_secret = str(oauth_dict.get("client_secret") or norm.get("client_secret") or "")
        client_id_env = oauth_dict.get("client_id_env") or norm.get("client_id_env")
        client_secret_env = oauth_dict.get("client_secret_env") or norm.get("client_secret_env")

        raw_scopes = (
            oauth_dict.get("scopes")
            or oauth_dict.get("scope")
            or norm.get("scopes")
            or norm.get("scope")
        )
        if isinstance(raw_scopes, list):
            scopes = [str(s).strip() for s in raw_scopes if str(s).strip()]
        elif isinstance(raw_scopes, str):
            scopes = [s.strip() for s in raw_scopes.split() if s.strip()]
        else:
            scopes = []

        redirect_uri = str(oauth_dict.get("redirect_uri") or norm.get("redirect_uri") or "")
        audience = oauth_dict.get("audience") or norm.get("audience")

        default_creds = (
            dict(norm["default_credentials"])
            if isinstance(norm.get("default_credentials"), dict)
            else (dict(norm["credentials"]) if isinstance(norm.get("credentials"), dict) else {})
        )

        return cls(
            provider_id=provider_id,
            name=name,
            methods=methods,
            endpoints=endpoints,
            workflow=workflow,
            id_validation=id_validation,
            password_policy=password_policy,
            enabled=bool(norm.get("enabled", True)),
            client_id=client_id,
            client_secret=client_secret,
            client_id_env=str(client_id_env) if client_id_env else None,
            client_secret_env=str(client_secret_env) if client_secret_env else None,
            scopes=scopes,
            redirect_uri=redirect_uri,
            audience=str(audience) if audience else None,
            default_credentials=default_creds,
            mock_mode=mock_mode,
        )

    def to_dict(self, redact_secrets: bool = True) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "provider_id": self.provider_id,
            "name": self.name,
            "enabled": self.enabled,
            "methods": [m.value for m in self.methods],
            "endpoints": self.endpoints.to_dict(),
            "workflow": self.workflow.to_dict(),
            "validated_id_types": self.id_validation.to_dict(),
            "password_policy": self.password_policy.to_dict(),
        }
        oauth_info: Dict[str, Any] = {}
        if self.client_id:
            oauth_info["client_id"] = self.client_id
        if self.client_id_env:
            oauth_info["client_id_env"] = self.client_id_env
        if self.client_secret:
            oauth_info["client_secret"] = "***REDACTED***" if redact_secrets else self.client_secret
        if self.client_secret_env:
            oauth_info["client_secret_env"] = self.client_secret_env
        if self.scopes:
            oauth_info["scope"] = list(self.scopes)
        if self.redirect_uri:
            oauth_info["redirect_uri"] = self.redirect_uri
        if self.audience:
            oauth_info["audience"] = self.audience
        if oauth_info:
            out["oauth"] = oauth_info
        if self.default_credentials:
            creds_copy = dict(self.default_credentials)
            if redact_secrets:
                for secret_key in ("password", "access_token", "token", "client_secret"):
                    if secret_key in creds_copy and creds_copy[secret_key]:
                        creds_copy[secret_key] = "***REDACTED***"
            out["default_credentials"] = creds_copy
        if self.mock_mode:
            out["mock_mode"] = True
        return out


# ---------------------------------------------------------------------------
# FrontendAuthConfigManager
# ---------------------------------------------------------------------------


class FrontendAuthConfigManager:
    """
    Loads, validates, and manages JSON configuration for connecting to third-party
    authentication providers when making tool calls with the MCP server.

    Supports both:
    - Single-provider JSON files (`provider_id`, `methods`, `endpoints`, `workflow`,
      `validated_id_types`, `password_policy`)
    - Multi-provider JSON files (`default_provider` + `providers: { ... }`) allowing
      selection of the third-party authentication provider of choice.
    """

    def __init__(
        self,
        config: Optional[Union[str, os.PathLike, Dict[str, Any], "FrontendAuthConfigManager"]] = None,
        *,
        default_provider: Optional[str] = None,
    ) -> None:
        self.providers: Dict[str, ProviderAuthConfig] = {}
        self.default_provider: Optional[str] = None
        self.source_path: Optional[str] = None

        if isinstance(config, FrontendAuthConfigManager):
            self.providers = copy.deepcopy(config.providers)
            self.default_provider = default_provider or config.default_provider
            self.source_path = config.source_path
        elif config is not None:
            self.load_config(config)

        if default_provider is not None:
            self.select_provider(default_provider)

    def load_config(
        self,
        config: Union[str, os.PathLike, Dict[str, Any]],
    ) -> "FrontendAuthConfigManager":
        """Loads and normalizes a frontend authentication JSON/YAML file, JSON/YAML string, or dict."""
        def _parse_content(content: str, source_label: str = "config") -> Dict[str, Any]:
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
                raise ValueError(f"Frontend authentication config must be an object/mapping (got {type(parsed).__name__}).")
            return parsed

        if isinstance(config, os.PathLike):
            self.source_path = os.path.abspath(os.fspath(config))
            with open(self.source_path, "r", encoding="utf-8") as f:
                raw_data = _parse_content(f.read(), self.source_path)
        elif isinstance(config, str):
            trimmed = config.strip()
            if trimmed.startswith("{"):
                raw_data = json.loads(trimmed)
            elif os.path.exists(trimmed):
                self.source_path = os.path.abspath(trimmed)
                with open(self.source_path, "r", encoding="utf-8") as f:
                    raw_data = _parse_content(f.read(), self.source_path)
            else:
                raw_data = _parse_content(trimmed, "inline_string")
        elif isinstance(config, dict):
            raw_data = copy.deepcopy(config)
        else:
            raise ValueError(f"Unsupported frontend_auth_config type: {type(config)}")

        if not isinstance(raw_data, dict):
            raise ValueError("Frontend authentication JSON config must be a JSON object.")

        if "providers" in raw_data and isinstance(raw_data["providers"], dict):
            providers_block = raw_data["providers"]
            if not providers_block:
                raise ValueError("'providers' in frontend auth config cannot be empty.")
            for pid, p_cfg in providers_block.items():
                provider_obj = ProviderAuthConfig.from_dict(
                    p_cfg,
                    fallback_provider_id=str(pid),
                )
                self.providers[provider_obj.provider_id] = provider_obj

            explicit_default = raw_data.get("default_provider") or raw_data.get("active_provider")
            if explicit_default:
                explicit_default_str = str(explicit_default).strip()
                if explicit_default_str not in self.providers:
                    raise ValueError(
                        f"Configured default_provider '{explicit_default_str}' not found in "
                        f"providers: {list(self.providers.keys())}."
                    )
                self.default_provider = explicit_default_str
            else:
                self.default_provider = next(iter(self.providers.keys()))
        else:
            # Flat single-provider JSON format
            provider_obj = ProviderAuthConfig.from_dict(
                raw_data,
                fallback_provider_id=str(raw_data.get("provider_id") or "default"),
            )
            self.providers[provider_obj.provider_id] = provider_obj
            self.default_provider = provider_obj.provider_id

        return self

    @classmethod
    def from_json_file(
        cls,
        path: Union[str, os.PathLike],
        *,
        default_provider: Optional[str] = None,
    ) -> "FrontendAuthConfigManager":
        """Loads a `FrontendAuthConfigManager` from a JSON or YAML file path."""
        return cls(config=os.fspath(path), default_provider=default_provider)

    @classmethod
    def from_file(
        cls,
        path: Union[str, os.PathLike],
        *,
        default_provider: Optional[str] = None,
    ) -> "FrontendAuthConfigManager":
        """Loads a `FrontendAuthConfigManager` from a JSON or YAML file path."""
        return cls(config=os.fspath(path), default_provider=default_provider)

    def register_provider(
        self,
        provider: Union[ProviderAuthConfig, Dict[str, Any]],
        *,
        make_default: bool = False,
    ) -> ProviderAuthConfig:
        """Registers or updates a third-party authentication provider configuration."""
        provider_obj = (
            provider
            if isinstance(provider, ProviderAuthConfig)
            else ProviderAuthConfig.from_dict(provider)
        )
        self.providers[provider_obj.provider_id] = provider_obj
        if make_default or self.default_provider is None:
            self.default_provider = provider_obj.provider_id
        return provider_obj

    def select_provider(self, provider_id: str) -> ProviderAuthConfig:
        """Sets the active default third-party authentication provider by `provider_id`."""
        pid = str(provider_id).strip()
        if pid not in self.providers:
            raise KeyError(
                f"Unknown authentication provider '{pid}'. Available providers: "
                f"{list(self.providers.keys())}."
            )
        self.default_provider = pid
        return self.providers[pid]

    def get_provider(self, provider_id: Optional[str] = None) -> ProviderAuthConfig:
        """Returns the requested `ProviderAuthConfig` (or the active `default_provider`)."""
        if not self.providers:
            raise RuntimeError("No third-party authentication providers are configured.")
        target = str(provider_id).strip() if provider_id else self.default_provider
        if not target or target not in self.providers:
            raise KeyError(
                f"Authentication provider '{target}' not found. Available providers: "
                f"{list(self.providers.keys())}."
            )
        return self.providers[target]

    def validate_id(
        self,
        identifier: str,
        *,
        id_type: Optional[str] = None,
        provider_id: Optional[str] = None,
    ) -> IdValidationResult:
        """Validates `identifier` against the selected provider's `validated_id_types`."""
        return self.get_provider(provider_id).id_validation.validate(identifier, id_type=id_type)

    def validate_password(
        self,
        password: str,
        *,
        identifier: Optional[str] = None,
        provider_id: Optional[str] = None,
    ) -> PasswordValidationResult:
        """Validates `password` against the selected provider's `password_policy`."""
        return self.get_provider(provider_id).password_policy.validate(
            password, identifier=identifier
        )

    def validate_credentials(
        self,
        identifier: str,
        password: str,
        *,
        id_type: Optional[str] = None,
        provider_id: Optional[str] = None,
    ) -> Tuple[IdValidationResult, PasswordValidationResult]:
        """Validates both `identifier` and `password` for `id_password` authentication."""
        return self.get_provider(provider_id).validate_credentials(
            identifier, password, id_type=id_type
        )

    def requires_auth_for_tool(
        self,
        tool_name: str,
        *,
        provider_id: Optional[str] = None,
    ) -> bool:
        """Checks whether `tool_name` requires frontend authentication."""
        if not self.providers:
            return False
        return self.get_provider(provider_id).requires_auth_for_tool(tool_name)

    @property
    def expose_mcp_tools(self) -> bool:
        """True if any configured provider requests dedicated MCP auth tools on `server.py`."""
        return any(p.workflow.expose_mcp_tools for p in self.providers.values())

    def to_dict(self, redact_secrets: bool = True) -> Dict[str, Any]:
        return {
            "default_provider": self.default_provider,
            "providers": {
                pid: p.to_dict(redact_secrets=redact_secrets)
                for pid, p in self.providers.items()
            },
        }

    def to_json(self, *, indent: int = 2, redact_secrets: bool = True) -> str:
        return json.dumps(self.to_dict(redact_secrets=redact_secrets), indent=indent)

    def save_json(
        self,
        path: Union[str, os.PathLike],
        *,
        indent: int = 2,
        redact_secrets: bool = False,
    ) -> str:
        """Writes the normalized configuration to a JSON file and returns its absolute path."""
        abs_path = os.path.abspath(os.fspath(path))
        os.makedirs(os.path.dirname(abs_path) or ".", exist_ok=True)
        with open(abs_path, "w", encoding="utf-8") as f:
            f.write(self.to_json(indent=indent, redact_secrets=redact_secrets))
            f.write("\n")
        return abs_path


def load_frontend_auth_config(
    config: Union[str, os.PathLike, Dict[str, Any], FrontendAuthConfigManager],
    *,
    default_provider: Optional[str] = None,
) -> FrontendAuthConfigManager:
    """Convenience loader returning a validated `FrontendAuthConfigManager`."""
    return FrontendAuthConfigManager(config=config, default_provider=default_provider)
