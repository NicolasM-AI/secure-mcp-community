"""
Unified Secret Manager supporting Google Cloud Secret Manager ("gcp")
and HashiCorp Vault ("vault" — KV v2 and KV v1 engines, Token / AppRole / Kubernetes auth).
"""

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import httpx

try:
    from google.auth import default
    from google.cloud import secretmanager
    import google_crc32c
except ImportError:  # pragma: no cover - allows Vault-only environments without GCP SDKs
    default = None
    secretmanager = None
    google_crc32c = None

def load_json_file(file_path: str) -> Any:
    """Loads and parses a UTF-8 JSON file."""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")
    with open(file_path, "r", encoding="utf-8") as f:
        return json.load(f)


VALID_PROVIDERS = ("gcp", "google", "vault", "hashicorp", "hashicorp_vault")


class VaultError(RuntimeError):
    """Raised when a HashiCorp Vault API operation fails."""

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _normalize_provider(provider: Optional[str] = None) -> str:
    """Resolves the secret manager backend ('gcp' or 'vault')."""
    raw = (
        (provider or os.environ.get("SECRET_MANAGER_PROVIDER") or "gcp")
        .strip()
        .lower()
        .replace(" ", "_")
        .replace("-", "_")
    )
    if raw in ("gcp", "google", "google_secret_manager", "google_cloud_secret_manager", "gsm"):
        return "gcp"
    if raw in ("vault", "hashicorp", "hashicorp_vault", "hcv"):
        return "vault"
    raise ValueError(
        f"Unsupported secret manager provider '{raw}'. Expected 'gcp' ('google_secret_manager') or 'vault'."
    )


def resolve_secret_env_var(env_ref: str, label: str = "Secret manager key") -> str:
    """
    Resolves a secret key from an environment variable name (e.g. 'VAULT_TOKEN' or '${VAULT_TOKEN}')
    so secret keys never need to be stored in clear text in configuration files.
    """
    env_name = env_ref.strip()
    if env_name.startswith("${") and env_name.endswith("}"):
        env_name = env_name[2:-1].strip()
    elif env_name.startswith("$"):
        env_name = env_name[1:].strip()

    if not env_name:
        raise ValueError(f"{label} environment variable name cannot be empty.")

    val = os.environ.get(env_name)
    if not val:
        raise ValueError(
            f"{label} environment variable '{env_name}' is not set or empty. "
            f"Export '{env_name}' in the environment to avoid storing secrets in clear text."
        )
    return val


def _require_gcp_sdk() -> None:
    if secretmanager is None:
        raise ImportError(
            "google-cloud-secret-manager is required for the 'gcp' secret manager provider."
        )


class VaultSecretManager:
    """
    HashiCorp Vault Secret Manager client using Vault's HTTP REST API (KV v2 & KV v1).

    Supports:
    - Token authentication (`vault_token` / `VAULT_TOKEN` / `~/.vault-token`)
    - AppRole authentication (`role_id` + `secret_id` / `VAULT_ROLE_ID` + `VAULT_SECRET_ID`)
    - Kubernetes authentication (`k8s_role` + JWT / `VAULT_K8S_ROLE`)
    - Vault Enterprise / HCP namespaces (`namespace` / `VAULT_NAMESPACE`)
    - KV v2 (default) and KV v1 (`kv_version` / `VAULT_KV_VERSION`)
    - Custom TLS CA certificates (`VAULT_CACERT`) and `VAULT_SKIP_VERIFY`
    """

    def __init__(
        self,
        vault_addr: Optional[str] = None,
        vault_token: Optional[str] = None,
        vault_token_env: Optional[str] = None,
        mount_point: Optional[str] = None,
        namespace: Optional[str] = None,
        kv_version: Optional[int] = None,
        role_id: Optional[str] = None,
        secret_id: Optional[str] = None,
        approle_mount: Optional[str] = None,
        k8s_role: Optional[str] = None,
        k8s_jwt: Optional[str] = None,
        k8s_mount: Optional[str] = None,
        verify: Optional[Union[bool, str]] = None,
        timeout: float = 15.0,
        client: Optional[httpx.Client] = None,
        **_ignored: Any,
    ) -> None:
        self.vault_addr = (
            vault_addr or os.environ.get("VAULT_ADDR") or "http://127.0.0.1:8200"
        ).rstrip("/")
        self.mount_point = (
            mount_point or os.environ.get("VAULT_MOUNT_POINT") or "secret"
        ).strip("/")
        self.namespace = namespace if namespace is not None else os.environ.get("VAULT_NAMESPACE")
        self.kv_version = int(
            kv_version if kv_version is not None else os.environ.get("VAULT_KV_VERSION", "2")
        )
        if self.kv_version not in (1, 2):
            raise ValueError(f"Unsupported Vault KV version: {self.kv_version}. Expected 1 or 2.")

        self._explicit_token = vault_token
        self._vault_token_env = vault_token_env
        self.role_id = role_id or os.environ.get("VAULT_ROLE_ID")
        self.secret_id = secret_id or os.environ.get("VAULT_SECRET_ID")
        self.approle_mount = (
            approle_mount or os.environ.get("VAULT_APPROLE_MOUNT") or "approle"
        ).strip("/")
        self.k8s_role = k8s_role or os.environ.get("VAULT_K8S_ROLE")
        self.k8s_jwt = k8s_jwt or os.environ.get("VAULT_K8S_JWT")
        self.k8s_mount = (
            k8s_mount or os.environ.get("VAULT_K8S_MOUNT") or "kubernetes"
        ).strip("/")

        if verify is not None:
            self.verify: Union[bool, str, Any] = verify
        elif os.environ.get("VAULT_SKIP_VERIFY", "").strip().lower() in ("1", "true", "yes"):
            self.verify = False
        elif os.environ.get("VAULT_CACERT"):
            self.verify = os.environ["VAULT_CACERT"]
        else:
            try:
                from tls_utils import resolve_httpx_verify
            except ImportError:
                from .tls_utils import resolve_httpx_verify

            self.verify = resolve_httpx_verify()

        self.timeout = timeout
        self._client = client
        self._cached_token: Optional[str] = None

    def _http_client(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        return httpx.Client(timeout=self.timeout, verify=self.verify)

    @staticmethod
    def _build_secret_path(secret_id: str, project_id: Optional[str] = None) -> str:
        clean_secret = secret_id.strip("/")
        clean_prefix = (project_id or os.environ.get("VAULT_SECRET_PREFIX") or "").strip("/")
        if clean_prefix and not clean_secret.startswith(f"{clean_prefix}/"):
            return f"{clean_prefix}/{clean_secret}"
        return clean_secret

    def _base_headers(self, include_token: bool = True) -> Dict[str, str]:
        headers: Dict[str, str] = {"Accept": "application/json"}
        if self.namespace:
            headers["X-Vault-Namespace"] = self.namespace
        if include_token:
            headers["X-Vault-Token"] = self._resolve_token()
        return headers

    def _resolve_token(self) -> str:
        if self._explicit_token:
            return self._explicit_token
        if self._cached_token:
            return self._cached_token
        if self._vault_token_env:
            token = resolve_secret_env_var(self._vault_token_env, label="Vault key")
            self._cached_token = token
            return token
        env_token = os.environ.get("VAULT_TOKEN")
        if env_token:
            self._cached_token = env_token
            return env_token

        # AppRole authentication
        if self.role_id and self.secret_id:
            login_url = f"{self.vault_addr}/v1/auth/{self.approle_mount}/login"
            resp = self._raw_request(
                "POST",
                login_url,
                json_body={"role_id": self.role_id, "secret_id": self.secret_id},
                include_token=False,
            )
            token = (resp.get("auth") or {}).get("client_token")
            if not token:
                raise VaultError("Vault AppRole login succeeded without returning 'auth.client_token'.")
            self._cached_token = token
            return token

        # Kubernetes service account authentication
        if self.k8s_role:
            jwt = self.k8s_jwt
            if not jwt:
                sa_token_path = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
                if sa_token_path.is_file():
                    jwt = sa_token_path.read_text(encoding="utf-8").strip()
            if not jwt:
                raise ValueError(
                    "Vault Kubernetes auth requires 'k8s_jwt', VAULT_K8S_JWT, or a mounted serviceaccount token."
                )
            login_url = f"{self.vault_addr}/v1/auth/{self.k8s_mount}/login"
            resp = self._raw_request(
                "POST",
                login_url,
                json_body={"role": self.k8s_role, "jwt": jwt},
                include_token=False,
            )
            token = (resp.get("auth") or {}).get("client_token")
            if not token:
                raise VaultError("Vault Kubernetes login succeeded without returning 'auth.client_token'.")
            self._cached_token = token
            return token

        # Fallback to ~/.vault-token created by `vault login`
        token_file = Path.home() / ".vault-token"
        if token_file.is_file():
            file_token = token_file.read_text(encoding="utf-8").strip()
            if file_token:
                self._cached_token = file_token
                return file_token

        raise ValueError(
            "HashiCorp Vault credentials not configured. Provide vault_token / VAULT_TOKEN, "
            "AppRole (VAULT_ROLE_ID + VAULT_SECRET_ID), Kubernetes auth (VAULT_K8S_ROLE), or ~/.vault-token."
        )

    def _raw_request(
        self,
        method: str,
        url: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        include_token: bool = True,
    ) -> Dict[str, Any]:
        headers = self._base_headers(include_token=include_token)
        owns_client = self._client is None
        client = self._http_client()
        try:
            response = client.request(
                method=method.upper(),
                url=url,
                headers=headers,
                params=params,
                json=json_body,
            )
        except httpx.RequestError as exc:
            raise VaultError(f"Network error contacting Vault at {url}: {exc}") from exc
        finally:
            if owns_client:
                client.close()

        if response.status_code >= 400:
            detail = response.text
            try:
                err_json = response.json()
                if isinstance(err_json, dict) and "errors" in err_json:
                    detail = ", ".join(str(e) for e in err_json["errors"]) or detail
            except ValueError:
                pass
            raise VaultError(
                f"Vault API error ({response.status_code}) on {method.upper()} {url}: {detail}",
                status_code=response.status_code,
            )

        if response.status_code == 204 or not response.content:
            return {}
        return response.json()

    def get_secret(
        self,
        secret_id: str,
        project_id: Optional[str] = None,
        version_id: str = "latest",
        secret_key: Optional[str] = None,
    ) -> str:
        """Retrieves a secret from HashiCorp Vault KV v2 or KV v1."""
        path = self._build_secret_path(secret_id, project_id)
        if self.kv_version == 2:
            url = f"{self.vault_addr}/v1/{self.mount_point}/data/{path}"
            params: Optional[Dict[str, Any]] = None
            if version_id and str(version_id).lower() != "latest":
                params = {"version": str(version_id)}
            body = self._raw_request("GET", url, params=params)
            secret_data = ((body.get("data") or {}).get("data")) or {}
        else:
            url = f"{self.vault_addr}/v1/{self.mount_point}/{path}"
            body = self._raw_request("GET", url)
            secret_data = body.get("data") or {}

        if secret_key is not None:
            if secret_key not in secret_data:
                raise KeyError(f"Key '{secret_key}' not found in Vault secret '{path}'.")
            val = secret_data[secret_key]
            return val if isinstance(val, str) else json.dumps(val)

        if isinstance(secret_data, dict) and list(secret_data.keys()) == ["value"]:
            val = secret_data["value"]
            return val if isinstance(val, str) else json.dumps(val)

        return secret_data if isinstance(secret_data, str) else json.dumps(secret_data)

    def create_secret(
        self,
        secret_id: str,
        project_id: Optional[str] = None,
        payload: Union[str, Dict[str, Any]] = "",
        labels: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Creates or adds a new secret version in HashiCorp Vault (with optional custom_metadata labels)."""
        path = self._build_secret_path(secret_id, project_id)
        data_dict: Dict[str, Any] = (
            dict(payload) if isinstance(payload, dict) else {"value": str(payload)}
        )

        if self.kv_version == 2:
            url = f"{self.vault_addr}/v1/{self.mount_point}/data/{path}"
            result = self._raw_request("POST", url, json_body={"data": data_dict})
            if labels:
                self.update_secret_labels(secret_id=secret_id, project_id=project_id, labels=labels)
            return result.get("data") or result

        url = f"{self.vault_addr}/v1/{self.mount_point}/{path}"
        return self._raw_request("POST", url, json_body=data_dict)

    def list_secrets(
        self,
        project_id: Optional[str] = None,
        filter_str: Optional[str] = None,
    ) -> List[str]:
        """Lists secrets under the Vault KV mount (optionally scoped by project_id prefix and filter_str)."""
        prefix = (project_id or os.environ.get("VAULT_SECRET_PREFIX") or "").strip("/")
        if self.kv_version == 2:
            subpath = f"/{prefix}" if prefix else ""
            url = f"{self.vault_addr}/v1/{self.mount_point}/metadata{subpath}"
        else:
            subpath = f"/{prefix}" if prefix else ""
            url = f"{self.vault_addr}/v1/{self.mount_point}{subpath}"

        try:
            body = self._raw_request("GET", url, params={"list": "true"})
        except VaultError as exc:
            if exc.status_code == 404:
                return []
            raise

        keys: List[str] = list(((body.get("data") or {}).get("keys")) or [])
        if filter_str:
            needle = filter_str.lower()
            keys = [k for k in keys if needle in k.lower()]

        for key in keys:
            print(f"Found secret: {key}")
        return keys

    def update_secret_labels(
        self,
        secret_id: str,
        project_id: Optional[str] = None,
        labels: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Updates KV v2 `custom_metadata` labels on a Vault secret."""
        if self.kv_version != 2:
            raise NotImplementedError("Secret metadata labels require HashiCorp Vault KV v2.")
        path = self._build_secret_path(secret_id, project_id)
        url = f"{self.vault_addr}/v1/{self.mount_point}/metadata/{path}"

        existing_custom: Dict[str, str] = {}
        try:
            current = self._raw_request("GET", url)
            raw_meta = (current.get("data") or {}).get("custom_metadata") or {}
            if isinstance(raw_meta, dict):
                existing_custom.update({str(k): str(v) for k, v in raw_meta.items()})
        except VaultError as exc:
            if exc.status_code != 404:
                raise

        if labels:
            existing_custom.update({str(k): str(v) for k, v in labels.items()})

        self._raw_request("POST", url, json_body={"custom_metadata": existing_custom})
        return {"name": path, "custom_metadata": existing_custom}

    def delete_secret(self, secret_id: str, project_id: Optional[str] = None) -> None:
        """Permanently deletes a secret and all its versions/metadata from Vault."""
        path = self._build_secret_path(secret_id, project_id)
        if self.kv_version == 2:
            url = f"{self.vault_addr}/v1/{self.mount_point}/metadata/{path}"
        else:
            url = f"{self.vault_addr}/v1/{self.mount_point}/{path}"
        self._raw_request("DELETE", url)
        print(f"Secret {secret_id} deleted.")

    def delete_secret_version(
        self,
        secret_id: str,
        project_id: Optional[str] = None,
        version_id: Union[str, int] = "1",
        soft_delete: bool = False,
    ) -> None:
        """Destroys (or soft-deletes) a specific KV v2 secret version in Vault."""
        if self.kv_version != 2:
            raise NotImplementedError("Versioned secret deletion requires HashiCorp Vault KV v2.")
        path = self._build_secret_path(secret_id, project_id)
        try:
            ver_int = int(version_id)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"Vault KV v2 requires a numeric version_id to delete/destroy, got {version_id!r}."
            ) from exc

        action = "delete" if soft_delete else "destroy"
        url = f"{self.vault_addr}/v1/{self.mount_point}/{action}/{path}"
        self._raw_request("POST", url, json_body={"versions": [ver_int]})
        print(f"Version {version_id} of secret {secret_id} deleted.")


class SecretManager:
    """
    Provider-agnostic Secret Manager facade supporting Google Cloud Secret Manager ('gcp')
    and HashiCorp Vault ('vault').
    """

    def __init__(self, provider: Optional[str] = None, **options: Any) -> None:
        self.provider = _normalize_provider(provider)
        self.options = options
        self._vault: Optional[VaultSecretManager] = (
            VaultSecretManager(**options) if self.provider == "vault" else None
        )
        self._gcp_credentials: Any = None
        self._gcp_credentials_resolved: bool = False

    def _get_gcp_credentials(self) -> Any:
        if not self._gcp_credentials_resolved:
            self._gcp_credentials = _resolve_gcp_credentials(
                credentials=self.options.get("credentials"),
                key=self.options.get("key")
                or self.options.get("credentials_env")
                or self.options.get("credentials_file"),
            )
            self._gcp_credentials_resolved = True
        return self._gcp_credentials

    def get_secret(
        self,
        secret_id: str,
        project_id: Optional[str] = None,
        version_id: str = "latest",
        secret_key: Optional[str] = None,
    ) -> str:
        if self.provider == "vault":
            assert self._vault is not None
            return self._vault.get_secret(
                secret_id=secret_id,
                project_id=project_id,
                version_id=version_id,
                secret_key=secret_key,
            )
        raw = _gcp_get_secret(
            secret_id=secret_id,
            project_id=project_id or self.options.get("project_id"),
            version_id=version_id,
            credentials=self._get_gcp_credentials(),
        )
        if secret_key is not None:
            parsed = json.loads(raw)
            if secret_key not in parsed:
                raise KeyError(f"Key '{secret_key}' not found in GCP secret '{secret_id}'.")
            val = parsed[secret_key]
            return val if isinstance(val, str) else json.dumps(val)
        return raw

    def access_secret(
        self,
        project_id: Optional[str],
        secret_id: str,
        version_id: str = "latest",
        secret_key: Optional[str] = None,
    ) -> str:
        if self.provider == "vault":
            assert self._vault is not None
            return self._vault.get_secret(
                secret_id=secret_id,
                project_id=project_id,
                version_id=version_id,
                secret_key=secret_key,
            )
        raw = _gcp_access_secret(
            project_id=project_id or self.options.get("project_id"),
            secret_id=secret_id,
            version_id=version_id,
        )
        if secret_key is not None:
            parsed = json.loads(raw)
            val = parsed[secret_key]
            return val if isinstance(val, str) else json.dumps(val)
        return raw

    def create_secret(
        self,
        secret_id: str,
        project_id: Optional[str] = None,
        payload: Union[str, Dict[str, Any]] = "",
        labels: Optional[Dict[str, str]] = None,
    ) -> Any:
        if self.provider == "vault":
            assert self._vault is not None
            return self._vault.create_secret(
                secret_id=secret_id,
                project_id=project_id,
                payload=payload,
                labels=labels,
            )
        payload_str = json.dumps(payload) if isinstance(payload, dict) else payload
        return _gcp_create_secret(
            secret_id=secret_id,
            project_id=project_id or self.options.get("project_id"),
            payload=payload_str,
            labels=labels,
        )

    def list_secrets(
        self,
        project_id: Optional[str] = None,
        filter_str: Optional[str] = None,
    ) -> List[str]:
        if self.provider == "vault":
            assert self._vault is not None
            return self._vault.list_secrets(project_id=project_id, filter_str=filter_str)
        return _gcp_list_secrets(
            project_id=project_id or self.options.get("project_id"),
            filter_str=filter_str,
        )

    def update_secret_labels(
        self,
        secret_id: str,
        project_id: Optional[str] = None,
        labels: Optional[Dict[str, str]] = None,
    ) -> Any:
        if self.provider == "vault":
            assert self._vault is not None
            return self._vault.update_secret_labels(
                secret_id=secret_id,
                project_id=project_id,
                labels=labels,
            )
        return _gcp_update_secret_labels(
            secret_id=secret_id,
            project_id=project_id or self.options.get("project_id"),
            labels=labels or {},
        )

    def delete_secret(self, secret_id: str, project_id: Optional[str] = None) -> None:
        if self.provider == "vault":
            assert self._vault is not None
            self._vault.delete_secret(secret_id=secret_id, project_id=project_id)
            return
        _gcp_delete_secret(
            secret_id=secret_id,
            project_id=project_id or self.options.get("project_id"),
        )

    def delete_secret_version(
        self,
        secret_id: str,
        project_id: Optional[str] = None,
        version_id: str = "1",
    ) -> None:
        if self.provider == "vault":
            assert self._vault is not None
            self._vault.delete_secret_version(
                secret_id=secret_id,
                project_id=project_id,
                version_id=version_id,
            )
            return
        _gcp_delete_secret_version(
            secret_id=secret_id,
            project_id=project_id or self.options.get("project_id"),
            version_id=version_id,
        )


# ---------------------------------------------------------------------------
# Google Cloud Secret Manager backend helpers
# ---------------------------------------------------------------------------
def _resolve_gcp_project_id(project_id: Optional[str]) -> str:
    resolved = project_id or os.environ.get("GOOGLE_CLOUD_PROJECT")
    if not resolved:
        raise ValueError("Project ID must be provided or GOOGLE_CLOUD_PROJECT must be set.")
    return resolved


def _resolve_gcp_credentials(
    credentials: Any = None,
    key: Optional[str] = None,
) -> Any:
    """
    Resolves optional Google Cloud credentials from a pre-built Credentials object,
    an environment variable name (pointing to a service account JSON path or inline JSON),
    or a service account JSON file path. Returns None to use Application Default Credentials.
    """
    if credentials is not None:
        return credentials
    if not key:
        return None

    from google.oauth2 import service_account

    candidate = key.strip()
    env_name = candidate
    if env_name.startswith("${") and env_name.endswith("}"):
        env_name = env_name[2:-1].strip()
    elif env_name.startswith("$"):
        env_name = env_name[1:].strip()

    env_val = os.environ.get(env_name)
    if env_val:
        env_val = env_val.strip()
        if env_val.startswith("{"):
            return service_account.Credentials.from_service_account_info(json.loads(env_val))
        if os.path.isfile(env_val):
            return service_account.Credentials.from_service_account_file(env_val)
        raise ValueError(
            f"GCP credentials env var '{env_name}' does not point to a valid JSON file or inline JSON."
        )

    if os.path.isfile(candidate):
        return service_account.Credentials.from_service_account_file(candidate)

    raise ValueError(
        f"GCP key '{key}' is neither a set environment variable nor an existing service account JSON file."
    )


def _gcp_get_secret(
    secret_id: str,
    project_id: Optional[str] = None,
    version_id: str = "latest",
    credentials: Any = None,
    key: Optional[str] = None,
) -> str:
    _require_gcp_sdk()
    resolved_project = _resolve_gcp_project_id(project_id)
    resolved_creds = _resolve_gcp_credentials(credentials=credentials, key=key)
    client = (
        secretmanager.SecretManagerServiceClient(credentials=resolved_creds)
        if resolved_creds is not None
        else secretmanager.SecretManagerServiceClient()
    )
    name = f"projects/{resolved_project}/secrets/{secret_id}/versions/{version_id}"
    response = client.access_secret_version(request={"name": name})
    return response.payload.data.decode("UTF-8")


def _gcp_create_secret(
    secret_id: str,
    project_id: Optional[str],
    payload: str,
    labels: Optional[dict] = None,
):
    _require_gcp_sdk()
    resolved_project = _resolve_gcp_project_id(project_id)
    client = secretmanager.SecretManagerServiceClient()
    parent = f"projects/{resolved_project}"

    secret = client.create_secret(
        request={
            "parent": parent,
            "secret_id": secret_id,
            "secret": {"replication": {"automatic": {}}, "labels": labels},
        }
    )

    payload_bytes = payload.encode("UTF-8")
    crc32c = google_crc32c.Checksum()
    crc32c.update(payload_bytes)

    version = client.add_secret_version(
        request={
            "parent": secret.name,
            "payload": {"data": payload_bytes, "data_crc32c": crc32c.hexdigest()},
        }
    )
    return version


def _gcp_list_secrets(project_id: Optional[str], filter_str: Optional[str] = None) -> List[str]:
    _require_gcp_sdk()
    resolved_project = _resolve_gcp_project_id(project_id)
    client = secretmanager.SecretManagerServiceClient()
    parent = f"projects/{resolved_project}"
    request: Dict[str, Any] = {"parent": parent}
    if filter_str:
        request["filter"] = filter_str

    found: List[str] = []
    for secret in client.list_secrets(request=request):
        print(f"Found secret: {secret.name}")
        found.append(secret.name)
    return found


def _gcp_update_secret_labels(secret_id: str, project_id: Optional[str], labels: dict):
    _require_gcp_sdk()
    resolved_project = _resolve_gcp_project_id(project_id)
    client = secretmanager.SecretManagerServiceClient()
    name = f"projects/{resolved_project}/secrets/{secret_id}"

    secret = client.get_secret(request={"name": name})
    secret.labels.update(labels)

    update_mask = {"paths": ["labels"]}

    updated_secret = client.update_secret(
        request={"secret": secret, "update_mask": update_mask}
    )
    return updated_secret


def _gcp_delete_secret(secret_id: str, project_id: Optional[str]) -> None:
    _require_gcp_sdk()
    resolved_project = _resolve_gcp_project_id(project_id)
    client = secretmanager.SecretManagerServiceClient()
    name = f"projects/{resolved_project}/secrets/{secret_id}"

    client.delete_secret(request={"name": name})
    print(f"Secret {secret_id} deleted.")


def _gcp_delete_secret_version(secret_id: str, project_id: Optional[str], version_id: str) -> None:
    _require_gcp_sdk()
    resolved_project = _resolve_gcp_project_id(project_id)
    client = secretmanager.SecretManagerServiceClient()
    name = f"projects/{resolved_project}/secrets/{secret_id}/versions/{version_id}"

    client.destroy_secret_version(request={"name": name})
    print(f"Version {version_id} of secret {secret_id} deleted.")


def _gcp_access_secret(project_id: Optional[str], secret_id: str, version_id: str = "latest") -> str:
    _require_gcp_sdk()
    resolved_project = _resolve_gcp_project_id(project_id)
    # Application default credential automatically gets token from MDS using agent identity
    agent_identity_credentials, _ = default()

    # Create the Secret Manager client.
    client = secretmanager.SecretManagerServiceClient(credentials=agent_identity_credentials)

    # Build the resource name of the secret version.
    name = f"projects/{resolved_project}/secrets/{secret_id}/versions/{version_id}"

    # Access the secret version.
    response = client.access_secret_version(request={"name": name})

    # Decode the payload to get the secret string.
    secret_value = response.payload.data.decode("UTF-8")
    return secret_value


# ---------------------------------------------------------------------------
# Public module-level API (supports both 'gcp' and 'vault')
# ---------------------------------------------------------------------------
def get_secret(
    secret_id: str,
    project_id: Optional[str] = None,
    version_id: str = "latest",
    *,
    provider: Optional[str] = None,
    secret_key: Optional[str] = None,
    **vault_options: Any,
) -> str:
    """
    Retrieves a secret from Google Secret Manager ('gcp') or HashiCorp Vault ('vault').
    Assumes GOOGLE_CLOUD_PROJECT is set for 'gcp' if project_id is not provided.
    """
    return SecretManager(provider=provider, **vault_options).get_secret(
        secret_id=secret_id,
        project_id=project_id,
        version_id=version_id,
        secret_key=secret_key,
    )


def create_secret(
    secret_id: str,
    project_id: Optional[str] = None,
    payload: Union[str, Dict[str, Any]] = "",
    labels: Optional[dict] = None,
    *,
    provider: Optional[str] = None,
    **vault_options: Any,
):
    """
    Creates a new secret and adds a version with the given payload in GCP Secret Manager or Vault.
    """
    return SecretManager(provider=provider, **vault_options).create_secret(
        secret_id=secret_id,
        project_id=project_id,
        payload=payload,
        labels=labels,
    )


def list_secrets(
    project_id: Optional[str] = None,
    filter_str: Optional[str] = None,
    *,
    provider: Optional[str] = None,
    **vault_options: Any,
) -> List[str]:
    """
    Lists secrets for a given GCP project or HashiCorp Vault mount/prefix.
    """
    return SecretManager(provider=provider, **vault_options).list_secrets(
        project_id=project_id,
        filter_str=filter_str,
    )


def update_secret_labels(
    secret_id: str,
    project_id: Optional[str] = None,
    labels: Optional[dict] = None,
    *,
    provider: Optional[str] = None,
    **vault_options: Any,
):
    """
    Updates the labels (GCP) or KV v2 custom_metadata (Vault) of a secret.
    """
    return SecretManager(provider=provider, **vault_options).update_secret_labels(
        secret_id=secret_id,
        project_id=project_id,
        labels=labels,
    )


def delete_secret(
    secret_id: str,
    project_id: Optional[str] = None,
    *,
    provider: Optional[str] = None,
    **vault_options: Any,
) -> None:
    """
    Deletes a secret and all its versions in GCP Secret Manager or HashiCorp Vault.
    """
    SecretManager(provider=provider, **vault_options).delete_secret(
        secret_id=secret_id,
        project_id=project_id,
    )


def delete_secret_version(
    secret_id: str,
    project_id: Optional[str] = None,
    version_id: str = "1",
    *,
    provider: Optional[str] = None,
    **vault_options: Any,
) -> None:
    """
    Deletes/destroys a specific version of a secret in GCP Secret Manager or HashiCorp Vault.
    """
    SecretManager(provider=provider, **vault_options).delete_secret_version(
        secret_id=secret_id,
        project_id=project_id,
        version_id=version_id,
    )


def access_secret(
    project_id: Optional[str],
    secret_id: str,
    version_id: str = "latest",
    *,
    provider: Optional[str] = None,
    secret_key: Optional[str] = None,
    **vault_options: Any,
) -> str:
    """
    Accesses a secret using ADC agent identity ('gcp') or HashiCorp Vault ('vault').
    """
    return SecretManager(provider=provider, **vault_options).access_secret(
        project_id=project_id,
        secret_id=secret_id,
        version_id=version_id,
        secret_key=secret_key,
    )
