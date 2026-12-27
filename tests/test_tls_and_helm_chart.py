"""
Test suite for Separate Observability Redis Cache in Helm & End-to-End TLS/HTTPS (`test_tls_and_helm_chart.py`).

Verifies:
1. Helm chart (in companion repository `secure-mcp-helm-charts` under `charts/secure-mcp`):
   - Automatically deploys a separate Redis/Valkey StatefulSet + Service (`secure-mcp-observability-cache`)
     when no external observability Redis cache (`observabilityCache.externalUrl`) is provided, and skips
     in-cluster pod deployment when `observabilityCache.externalUrl` is set.
   - Generates a valid X.509 Cluster CA and signed server certificates for every deployed component,
     verified cryptographically via `openssl verify`.
   - Secures all inter-component connections via TLS/HTTPS (`HTTPS` server & probes, `rediss://` /
     `valkeys://` caches & Redis DB, PostgreSQL `sslmode=verify-full` + `hostssl`, MongoDB `requireTLS`,
     HashiCorp Vault `https://` + `VAULT_CACERT`, and Ingress backend HTTPS re-encryption).
2. Python TLS/HTTPS end-to-end integration (`tls_utils.py`, `server.py`, `backend_auth.py`,
   `generic_proxy.py`, `observability.py`, `observability_client.py`):
   - Live HTTPS MCP server + HTTPS OAuth2 token endpoint + HTTPS upstream API + HTTPS collector push,
     confirming untrusted TLS connections are rejected and CA-verified connections succeed end-to-end.
"""

from __future__ import annotations

import asyncio
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from typing import Any, Dict, List
import unittest
from urllib.parse import urlparse

import httpx
import uvicorn
import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

candidate_chart_dirs = [
    PROJECT_ROOT / "charts" / "secure-mcp",
    PROJECT_ROOT.parent / "secure-mcp-helm-charts" / "charts" / "secure-mcp",
    PROJECT_ROOT.parent / "secure-mcp" / "charts" / "secure-mcp",
]
CHART_DIR = next((p for p in candidate_chart_dirs if p.is_dir()), candidate_chart_dirs[0])

MCP_CLIENT_DIR = PROJECT_ROOT.parent / "secure-mcp-client"
if (MCP_CLIENT_DIR / "src").is_dir() and str(MCP_CLIENT_DIR / "src") not in sys.path:
    sys.path.insert(0, str(MCP_CLIENT_DIR / "src"))
elif MCP_CLIENT_DIR.is_dir() and str(MCP_CLIENT_DIR) not in sys.path:
    sys.path.insert(0, str(MCP_CLIENT_DIR))

try:
    from mcp_client import SecureMCPClient
    HAVE_MCP_CLIENT = True
except ImportError:
    SecureMCPClient = None
    HAVE_MCP_CLIENT = False

from observability_client import ObservabilityClient
from server import ToolRegistry, create_universal_mcp_server
from tls_utils import (
    enrich_mongo_tls_uri,
    enrich_postgres_tls_dsn,
    enrich_redis_tls_url,
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _write_secure_secrets_file(tmp_dir: Path) -> Path:
    """Creates a restricted (0600) YAML secrets file for Helm tests without clear-text CLI args."""
    sec_file = tmp_dir / "secrets.yaml"
    sec_file.write_text(
        yaml.safe_dump(
            {
                "credentials": {
                    "files": {
                        "observabilityCachePassword": "obs-secure-file-pass",
                        "rateLimitCachePassword": "rl-secure-file-pass",
                        "postgresPassword": "pg-secure-file-pass",
                        "mongodbRootPassword": "mg-secure-file-pass",
                        "toolsRedisPassword": "rd-secure-file-pass",
                        "vaultRootToken": "vault-secure-file-tok",
                        "oauthClientId": "oauth-cid-file",
                        "oauthClientSecret": "oauth-csec-file",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    os.chmod(sec_file, 0o600)
    return sec_file


def _render_helm_manifests(
    extra_set_args: List[str] | None = None,
    *,
    with_secure_file: bool = True,
    extra_cli_args: List[str] | None = None,
) -> List[Dict[str, Any]]:
    with tempfile.TemporaryDirectory() as tmp:
        cmd = ["helm", "template", "secure-mcp", str(CHART_DIR), "--namespace", "mcp-prod"]
        if with_secure_file:
            sec_file = _write_secure_secrets_file(Path(tmp))
            cmd.extend(["-f", str(sec_file)])
        for item in extra_set_args or []:
            cmd.extend(["--set", item])
        if extra_cli_args:
            cmd.extend(extra_cli_args)
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return [doc for doc in yaml.safe_load_all(proc.stdout) if isinstance(doc, dict)]


def _env_map(container: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for entry in container.get("env", []):
        out[entry["name"]] = entry.get("value") if "value" in entry else entry.get("valueFrom")
    return out


def _generate_test_pki(tmp_dir: Path) -> Dict[str, Path]:
    """Generates a real X.509 Root CA and SAN-signed server certificate for `127.0.0.1` & `localhost`."""
    ca_key = tmp_dir / "ca.key"
    ca_crt = tmp_dir / "ca.crt"
    srv_key = tmp_dir / "server.key"
    srv_csr = tmp_dir / "server.csr"
    srv_crt = tmp_dir / "server.crt"
    ext_cfg = tmp_dir / "san.cnf"

    ext_cfg.write_text(
        "[v3_req]\n"
        "subjectAltName = @alt_names\n"
        "extendedKeyUsage = serverAuth, clientAuth\n"
        "[alt_names]\n"
        "DNS.1 = localhost\n"
        "IP.1 = 127.0.0.1\n",
        encoding="utf-8",
    )

    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_crt),
            "-days",
            "2",
            "-subj",
            "/CN=SecureMCP-Test-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_crt),
            "-days",
            "2",
            "-extfile",
            str(ext_cfg),
            "-extensions",
            "v3_req",
        ],
        check=True,
        capture_output=True,
    )
    return {"ca_crt": ca_crt, "srv_crt": srv_crt, "srv_key": srv_key}


@unittest.skipUnless(shutil.which("helm") and CHART_DIR.is_dir(), "helm CLI and charts directory are required for chart tests")
class TestHelmChartObservabilityCacheAndTLS(unittest.TestCase):
    """Validates Helm chart observability Redis cache provisioning and end-to-end TLS/HTTPS."""

    def test_01_helm_lint_passes_all_topologies(self) -> None:
        scenarios = [
            [],
            ["toolsDatabase.type=mongodb", "vault.mode=dev", "ingress.enabled=true"],
            [
                "toolsDatabase.type=redis",
                "observabilityCache.provider=valkey",
                "rateLimitCache.provider=valkey",
            ],
            ["observabilityCache.externalUrl=rediss://external-obs-redis:6379/2"],
        ]
        with tempfile.TemporaryDirectory() as tmp:
            sec_file = _write_secure_secrets_file(Path(tmp))
            for flags in scenarios:
                cmd = ["helm", "lint", str(CHART_DIR), "-f", str(sec_file)]
                for f in flags:
                    cmd.extend(["--set", f])
                res = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, msg=f"helm lint failed for {flags}:\n{res.stdout}\n{res.stderr}")

    def test_02_default_chart_deploys_separate_observability_redis_and_secures_all_links_with_tls(self) -> None:
        docs = _render_helm_manifests(["ingress.enabled=true"])
        by_kind_name = {(d["kind"], d["metadata"]["name"]): d for d in docs}

        # 1. Separate observability Redis cache StatefulSet + Service + Secrets are deployed automatically
        self.assertIn(("StatefulSet", "secure-mcp-observability-cache"), by_kind_name)
        self.assertIn(("Service", "secure-mcp-observability-cache"), by_kind_name)
        self.assertIn(("Secret", "secure-mcp-observability-cache-secret"), by_kind_name)
        self.assertIn(("Secret", "secure-mcp-observability-cache-tls"), by_kind_name)

        obs_sts = by_kind_name[("StatefulSet", "secure-mcp-observability-cache")]
        obs_cmd = " ".join(obs_sts["spec"]["template"]["spec"]["containers"][0]["command"])
        self.assertIn("--port 0", obs_cmd)
        self.assertIn("--tls-port 6379", obs_cmd)
        self.assertIn("--tls-cert-file /tls/tls.crt", obs_cmd)

        # 2. Verify all auto-generated component TLS certs validate against the Cluster CA
        if shutil.which("openssl"):
            ca_pem = base64.b64decode(
                by_kind_name[("Secret", "secure-mcp-ca-tls")]["data"]["ca.crt"]
            )
            with tempfile.TemporaryDirectory() as tmp:
                ca_file = Path(tmp) / "ca.crt"
                ca_file.write_bytes(ca_pem)
                for secret_name in (
                    "secure-mcp-server-tls",
                    "secure-mcp-rate-limit-cache-tls",
                    "secure-mcp-observability-cache-tls",
                    "secure-mcp-tools-db-tls",
                    "secure-mcp-vault-tls",
                ):
                    sec = by_kind_name[("Secret", secret_name)]
                    cert_file = Path(tmp) / f"{secret_name}.crt"
                    cert_file.write_bytes(base64.b64decode(sec["data"]["tls.crt"]))
                    verify_proc = subprocess.run(
                        ["openssl", "verify", "-CAfile", str(ca_file), str(cert_file)],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(
                        verify_proc.returncode,
                        0,
                        msg=f"Certificate {secret_name} failed CA verification: {verify_proc.stderr}",
                    )

        # 3. Verify Secure MCP Server Deployment enforces HTTPS & TLS to every downstream component
        deploy = by_kind_name[("Deployment", "secure-mcp")]
        srv_container = deploy["spec"]["template"]["spec"]["containers"][0]
        env = _env_map(srv_container)

        self.assertIn(env["TLS_CERTFILE"], ("/etc/secure-mcp/tls/tls.crt", "/etc/secure-mcp-tls/tls.crt"))
        self.assertIn(env["TLS_KEYFILE"], ("/etc/secure-mcp/tls/tls.key", "/etc/secure-mcp-tls/tls.key"))
        self.assertIn(env["TLS_CA_CERTS"], ("/etc/secure-mcp/tls/ca.crt", "/etc/secure-mcp-tls/ca.crt"))
        self.assertIn(env["VAULT_CACERT"], ("/etc/secure-mcp/tls/ca.crt", "/etc/secure-mcp-tls/ca.crt"))
        self.assertTrue(str(env["API_BASE_URL"]).startswith("https://"))
        self.assertTrue(str(env["TOKEN_URL"]).startswith("https://"))
        self.assertTrue(str(env["RATE_LIMIT_CACHE_URL"]).startswith("rediss://"))
        self.assertTrue(
            "ssl_ca_certs=/etc/secure-mcp/tls/ca.crt" in str(env["RATE_LIMIT_CACHE_URL"])
            or "ssl_ca_certs=/etc/secure-mcp-tls/ca.crt" in str(env["RATE_LIMIT_CACHE_URL"])
        )
        self.assertTrue(str(env["OBSERVABILITY_REDIS_URL"]).startswith("rediss://"))
        self.assertIn("secure-mcp-observability-cache:6379", str(env["OBSERVABILITY_REDIS_URL"]))
        self.assertTrue(
            "ssl_ca_certs=/etc/secure-mcp/tls/ca.crt" in str(env["OBSERVABILITY_REDIS_URL"])
            or "ssl_ca_certs=/etc/secure-mcp-tls/ca.crt" in str(env["OBSERVABILITY_REDIS_URL"])
        )
        self.assertIn("sslmode=verify-full", str(env["POSTGRES_DSN"]))
        self.assertEqual(env["VAULT_ADDR"], "https://secure-mcp-vault:8200")
        self.assertEqual(srv_container["livenessProbe"]["httpGet"]["scheme"], "HTTPS")
        self.assertEqual(srv_container["readinessProbe"]["httpGet"]["scheme"], "HTTPS")

        # Wait-for-dependencies init container waits for observability-cache too
        init_cmd = " ".join(deploy["spec"]["template"]["spec"]["initContainers"][0]["command"])
        self.assertIn("observability-cache", init_cmd)

        # 4. Verify PostgreSQL enforces SSL (`ssl=on` + `hostnossl ... reject`)
        pg_sts = by_kind_name[("StatefulSet", "secure-mcp-tools-postgres")]
        pg_args = pg_sts["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertIn("ssl=on", pg_args)
        pg_init_cm = by_kind_name[("ConfigMap", "secure-mcp-tools-postgres-init")]
        self.assertIn("hostnossl all all 0.0.0.0/0 reject", pg_init_cm["data"]["00-enforce-ssl.sh"])

        # 5. Verify Vault enforces TLS (`tls_disable = 0` & HTTPS probes)
        vault_cm = by_kind_name[("ConfigMap", "secure-mcp-vault-config")]
        self.assertIn("tls_disable        = 0", vault_cm["data"]["vault.hcl"])
        vault_sts = by_kind_name[("StatefulSet", "secure-mcp-vault")]
        vault_c = vault_sts["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(vault_c["livenessProbe"]["httpGet"]["scheme"], "HTTPS")

        # 6. Verify Ingress uses HTTPS backend protocol and server TLS secret
        ing = by_kind_name[("Ingress", "secure-mcp")]
        self.assertEqual(
            ing["metadata"]["annotations"]["nginx.ingress.kubernetes.io/backend-protocol"],
            "HTTPS",
        )
        self.assertEqual(ing["spec"]["tls"][0]["secretName"], "secure-mcp-server-tls")

    def test_03_external_observability_redis_skips_pod_and_mongodb_and_valkey_use_tls(self) -> None:
        # When externalUrl is provided, chart does NOT deploy in-cluster observability-cache pod
        ext_docs = _render_helm_manifests(
            ["observabilityCache.externalUrl=rediss://obs-ext.internal:6379/4"]
        )
        ext_map = {(d["kind"], d["metadata"]["name"]): d for d in ext_docs}
        self.assertNotIn(("StatefulSet", "secure-mcp-observability-cache"), ext_map)
        self.assertNotIn(("Service", "secure-mcp-observability-cache"), ext_map)
        ext_env = _env_map(
            ext_map[("Deployment", "secure-mcp")]["spec"]["template"]["spec"]["containers"][0]
        )
        self.assertEqual(ext_env["OBSERVABILITY_REDIS_URL"], "rediss://obs-ext.internal:6379/4")

        # MongoDB + Valkey topology uses requireTLS & valkeys://
        mg_docs = _render_helm_manifests(
            [
                "toolsDatabase.type=mongodb",
                "rateLimitCache.provider=valkey",
                "observabilityCache.provider=valkey",
            ]
        )
        mg_map = {(d["kind"], d["metadata"]["name"]): d for d in mg_docs}
        mg_env = _env_map(
            mg_map[("Deployment", "secure-mcp")]["spec"]["template"]["spec"]["containers"][0]
        )
        self.assertTrue(
            "tls=true&tlsCAFile=/etc/secure-mcp/tls/ca.crt" in str(mg_env["MONGO_URI"])
            or "tls=true&tlsCAFile=/etc/secure-mcp-tls/ca.crt" in str(mg_env["MONGO_URI"])
        )
        self.assertTrue(str(mg_env["RATE_LIMIT_CACHE_URL"]).startswith("valkeys://"))
        self.assertTrue(str(mg_env["OBSERVABILITY_REDIS_URL"]).startswith("valkeys://"))
        mg_args = mg_map[("StatefulSet", "secure-mcp-tools-mongodb")]["spec"]["template"]["spec"][
            "containers"
        ][0]["args"]
        self.assertIn("requireTLS", mg_args)

    def test_04_no_cleartext_passwords_in_chart_and_cleartext_inputs_rejected(self) -> None:
        # 1. Verify values.yaml contains zero hardcoded passwords/tokens and templates contain zero stringData
        raw_values = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
        self.assertNotIn("password", raw_values["observabilityCache"]["auth"])
        self.assertNotIn("password", raw_values["rateLimitCache"]["auth"])
        self.assertNotIn("password", raw_values["toolsDatabase"]["postgres"]["auth"])
        self.assertNotIn("rootPassword", raw_values["toolsDatabase"]["mongodb"]["auth"])
        self.assertNotIn("password", raw_values["toolsDatabase"]["redis"]["auth"])
        self.assertNotIn("rootToken", raw_values["vault"]["auth"])
        self.assertNotIn("clientSecret", raw_values["server"]["oauth"])
        for _, v in raw_values["credentials"]["files"].items():
            self.assertEqual(v, "")
        for _, v in raw_values["credentials"]["env"].items():
            self.assertEqual(v, "")

        for tpl_file in (CHART_DIR / "templates").glob("*.yaml"):
            self.assertNotIn("stringData:", tpl_file.read_text(encoding="utf-8"), msg=f"Found stringData in {tpl_file}")

        # 2. Running helm template without any credential source MUST fail
        bare = subprocess.run(
            ["helm", "template", "secure-mcp", str(CHART_DIR)],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(bare.returncode, 0)
        self.assertIn("Missing required credential", bare.stderr)

        # 3. Attempting to pass clear-text passwords, invalid env var names, or clear-text URL passwords MUST fail
        with tempfile.TemporaryDirectory() as tmp:
            sec_file = _write_secure_secrets_file(Path(tmp))
            forbidden_flags = [
                ["observabilityCache.auth.password=cleartext"],
                ["rateLimitCache.auth.password=cleartext"],
                ["toolsDatabase.postgres.auth.password=cleartext"],
                ["toolsDatabase.type=mongodb", "toolsDatabase.mongodb.auth.rootPassword=cleartext"],
                ["toolsDatabase.type=redis", "toolsDatabase.redis.auth.password=cleartext"],
                ["vault.auth.rootToken=cleartext"],
                ["server.oauth.clientSecret=cleartext"],
                ["observabilityCache.externalUrl=rediss://:cleartext@obs.internal:6379/0"],
                ["toolsDatabase.deploy=false", "toolsDatabase.postgres.externalDsn=postgresql://mcp:cleartext@db:5432/mcp"],
                ["observabilityCache.auth.passwordEnv=not-an-env-var!"],
                ["server.serverConfig.client_secret=cleartext"],
            ]
            for bad in forbidden_flags:
                cmd = ["helm", "template", "secure-mcp", str(CHART_DIR), "-f", str(sec_file)]
                for item in bad:
                    cmd.extend(["--set", item])
                res = subprocess.run(cmd, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0, msg=f"Expected failure for {bad}, but succeeded!")

            # helm-install.sh also blocks clear-text --set *password=* CLI flags
            install_script = CHART_DIR / "scripts" / "helm-install.sh"
            bad_script = subprocess.run(
                [str(install_script), "--secrets-file", str(sec_file), "--template", "--", "--set", "postgres.password=clear"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_script.returncode, 0)
            self.assertIn("Clear-text secret argument detected", bad_script.stderr)

    def test_05_secure_file_env_vars_and_vault_credential_modes(self) -> None:
        install_script = CHART_DIR / "scripts" / "helm-install.sh"

        # Mode A: Individual secure files via `helm template --set-file` (verifies newline trimming & base64 data:)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            secret_map = {
                "observability-cache-password": ("credentials.files.observabilityCachePassword", "obs_f_secret_99"),
                "rate-limit-cache-password": ("credentials.files.rateLimitCachePassword", "rl_f_secret_99"),
                "postgres-password": ("credentials.files.postgresPassword", "pg_f_secret_99"),
                "vault-root-token": ("credentials.files.vaultRootToken", "vlt_f_token_99"),
                "oauth-client-id": ("credentials.files.oauthClientId", "cid_f_99"),
                "oauth-client-secret": ("credentials.files.oauthClientSecret", "csec_f_99"),
            }
            set_file_cli: List[str] = []
            for fname, (helm_key, val) in secret_map.items():
                fpath = tmp_path / fname
                fpath.write_text(val + "\n", encoding="utf-8")
                os.chmod(fpath, 0o600)
                set_file_cli.extend(["--set-file", f"{helm_key}={fpath}"])

            file_docs = _render_helm_manifests(with_secure_file=False, extra_cli_args=set_file_cli)
            raw_yaml = yaml.safe_dump_all(file_docs)
            for _, (_, secret_val) in secret_map.items():
                self.assertNotIn(secret_val, raw_yaml)
            by_kn = {(d["kind"], d["metadata"]["name"]): d for d in file_docs}
            pg_sec = by_kn[("Secret", "secure-mcp-tools-postgres-secret")]
            self.assertNotIn("stringData", pg_sec)
            self.assertEqual(
                base64.b64decode(pg_sec["data"]["postgres-password"]).decode("utf-8"),
                "pg_f_secret_99",
            )
            srv_sec = by_kn[("Secret", "secure-mcp-server")]
            self.assertEqual(
                base64.b64decode(srv_sec["data"]["client-secret"]).decode("utf-8"),
                "csec_f_99",
            )

            # Mounted container secret file paths (creates ZERO Kubernetes password Secrets)
            mounted_docs = _render_helm_manifests(
                with_secure_file=False,
                extra_set_args=[
                    "credentials.source=file",
                    "credentials.filePaths.observabilityCachePassword=/run/secrets/obs",
                    "credentials.filePaths.rateLimitCachePassword=/run/secrets/rl",
                    "credentials.filePaths.postgresPassword=/run/secrets/pg",
                    "credentials.filePaths.vaultRootToken=/run/secrets/vault",
                    "credentials.filePaths.oauthClientSecret=/run/secrets/oauth-csec",
                ],
            )
            mounted_kn = {(d["kind"], d["metadata"]["name"]): d for d in mounted_docs}
            self.assertNotIn(("Secret", "secure-mcp-tools-postgres-secret"), mounted_kn)
            self.assertNotIn(("Secret", "secure-mcp-observability-cache-secret"), mounted_kn)
            self.assertNotIn(("Secret", "secure-mcp-rate-limit-cache-secret"), mounted_kn)
            pg_env = _env_map(
                mounted_kn[("StatefulSet", "secure-mcp-tools-postgres")]["spec"]["template"]["spec"]["containers"][0]
            )
            self.assertEqual(pg_env["POSTGRES_PASSWORD_FILE"], "/run/secrets/pg")

        # Mode B: Environment variables (both in-pod env var references & host env vars via helm-install.sh --from-env)
        env_docs = _render_helm_manifests(
            with_secure_file=False,
            extra_set_args=[
                "credentials.source=env",
                "credentials.env.observabilityCachePassword=CORP_OBS_PASS",
                "credentials.env.rateLimitCachePassword=CORP_RL_PASS",
                "credentials.env.postgresPassword=CORP_PG_PASS",
                "credentials.env.vaultRootToken=CORP_VAULT_TOKEN",
                "credentials.env.oauthClientSecret=CORP_OAUTH_SECRET",
            ],
        )
        env_kn = {(d["kind"], d["metadata"]["name"]): d for d in env_docs}
        self.assertNotIn(("Secret", "secure-mcp-tools-postgres-secret"), env_kn)
        srv_env = _env_map(env_kn[("Deployment", "secure-mcp")]["spec"]["template"]["spec"]["containers"][0])
        self.assertIn("$(CORP_PG_PASS)", str(srv_env["POSTGRES_DSN"]))
        self.assertIn("$(CORP_RL_PASS)", str(srv_env["RATE_LIMIT_CACHE_URL"]))
        self.assertIn("$(CORP_OBS_PASS)", str(srv_env["OBSERVABILITY_REDIS_URL"]))
        self.assertEqual(srv_env["CLIENT_SECRET_ENV"], "CORP_OAUTH_SECRET")

        host_env = dict(os.environ)
        host_env.update(
            {
                "MCP_OBSERVABILITY_CACHE_PASSWORD": "host_env_obs_secret",
                "MCP_RATE_LIMIT_CACHE_PASSWORD": "host_env_rl_secret",
                "MCP_POSTGRES_PASSWORD": "host_env_pg_secret",
                "MCP_VAULT_ROOT_TOKEN": "host_env_vault_tok",
            }
        )
        env_proc = subprocess.run(
            [str(install_script), "--from-env", "--template"],
            env=host_env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertNotIn("host_env_pg_secret", env_proc.stdout)
        self.assertNotIn("stringData:", env_proc.stdout)

        # Mode C: HashiCorp Vault (both agentless tmpfs initContainer AND Vault Agent Injector annotations)
        vault_init_proc = subprocess.run(
            [str(install_script), "--from-vault", "https://vault.corp.internal:8200", "--template"],
            capture_output=True,
            text=True,
            check=True,
        )
        v_init_docs = [d for d in yaml.safe_load_all(vault_init_proc.stdout) if isinstance(d, dict)]
        v_init_kn = {(d["kind"], d["metadata"]["name"]): d for d in v_init_docs}
        # Zero K8s password Secrets created
        for forbidden_sec in (
            "secure-mcp-tools-postgres-secret",
            "secure-mcp-observability-cache-secret",
            "secure-mcp-rate-limit-cache-secret",
            "secure-mcp-server",
        ):
            self.assertNotIn(("Secret", forbidden_sec), v_init_kn)
        srv_pod = v_init_kn[("Deployment", "secure-mcp")]["spec"]["template"]["spec"]
        init_names = [ic["name"] for ic in srv_pod["initContainers"]]
        self.assertIn("fetch-vault-secrets", init_names)
        vol_by_name = {v["name"]: v for v in srv_pod["volumes"]}
        self.assertEqual(vol_by_name["vault-runtime-secrets"]["emptyDir"]["medium"], "Memory")

        vault_agent_proc = subprocess.run(
            [
                str(install_script),
                "--from-vault",
                "https://vault.corp.internal:8200",
                "--vault-agent-inject",
                "--template",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        v_agent_docs = [d for d in yaml.safe_load_all(vault_agent_proc.stdout) if isinstance(d, dict)]
        v_agent_kn = {(d["kind"], d["metadata"]["name"]): d for d in v_agent_docs}
        pod_ann = v_agent_kn[("Deployment", "secure-mcp")]["spec"]["template"]["metadata"]["annotations"]
        self.assertEqual(pod_ann["vault.hashicorp.com/agent-inject"], "true")
        self.assertIn("vault.hashicorp.com/agent-inject-secret-tools-postgres-password", pod_ann)
        pg_c_env = _env_map(
            v_agent_kn[("StatefulSet", "secure-mcp-tools-postgres")]["spec"]["template"]["spec"]["containers"][0]
        )
        self.assertEqual(pg_c_env["POSTGRES_PASSWORD_FILE"], "/vault/secrets/tools-postgres-password")


class TestTLSUtilsAndLiveEndToEndHTTPS(unittest.IsolatedAsyncioTestCase):
    """Tests `tls_utils` URL enrichment and live HTTPS communication across all Python components."""

    def test_tls_url_enrichment_helpers(self) -> None:
        r_url = enrich_redis_tls_url("valkeys://cache.internal:6379/1", ca_certs="/tls/ca.crt")
        self.assertTrue(r_url.startswith("rediss://cache.internal:6379/1?"))
        self.assertIn("ssl_ca_certs=%2Ftls%2Fca.crt", r_url)
        self.assertIn("ssl_cert_reqs=required", r_url)

        pg_dsn = enrich_postgres_tls_dsn("postgresql://mcp:pw@db.internal:5432/mcp", ca_certs="/tls/ca.crt")
        self.assertIn("sslmode=verify-full", pg_dsn)
        self.assertIn("sslrootcert=%2Ftls%2Fca.crt", pg_dsn)

        mg_uri = enrich_mongo_tls_uri("mongodb://mcp:pw@mongo.internal:27017/?authSource=admin", ca_certs="/tls/ca.crt")
        self.assertIn("tls=true", mg_uri)
        self.assertIn("tlsCAFile=%2Ftls%2Fca.crt", mg_uri)

    @unittest.skipUnless(
        shutil.which("openssl") and HAVE_MCP_CLIENT,
        "openssl CLI and SecureMCPClient (secure-mcp-client) are required for live TLS cert and client tests",
    )
    async def test_live_end_to_end_https_between_client_mcp_server_oauth_upstream_and_collector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pki = _generate_test_pki(Path(tmp))
            ca_crt = str(pki["ca_crt"])
            srv_crt = str(pki["srv_crt"])
            srv_key = str(pki["srv_key"])

            # 1. Start HTTPS Upstream API + OAuth2 Server + Splunk HEC Collector
            upstream_port = _find_free_port()
            upstream_https_url = f"https://127.0.0.1:{upstream_port}"
            collected_pushes: List[str] = []

            class TLSHandler(BaseHTTPRequestHandler):
                def log_message(self, fmt: str, *args: Any) -> None:
                    pass

                def _json(self, code: int, body: Dict[str, Any]) -> None:
                    raw = json.dumps(body).encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                def do_GET(self) -> None:
                    if urlparse(self.path).path == "/v1/secure-item":
                        auth_hdr = self.headers.get("Authorization", "")
                        if not auth_hdr.startswith("Bearer https_tok_"):
                            self._json(401, {"error": "Missing HTTPS OAuth token"})
                            return
                        self._json(200, {"item": "encrypted_payload", "message": "Served over TLS"})
                        return
                    self._json(404, {"error": "Not found"})

                def do_POST(self) -> None:
                    p = urlparse(self.path).path
                    length = int(self.headers.get("Content-Length", "0"))
                    body = self.rfile.read(length).decode("utf-8") if length > 0 else ""
                    if p == "/oauth/token":
                        self._json(
                            200,
                            {"access_token": "https_tok_live", "token_type": "Bearer", "expires_in": 3600},
                        )
                        return
                    if p == "/services/collector":
                        collected_pushes.append(body)
                        self._json(200, {"text": "Success", "code": 0})
                        return
                    self._json(404, {"error": "Not found"})

            httpd = ThreadingHTTPServer(("127.0.0.1", upstream_port), TLSHandler)
            tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            tls_ctx.load_cert_chain(certfile=srv_crt, keyfile=srv_key)
            httpd.socket = tls_ctx.wrap_socket(httpd.socket, server_side=True)
            httpd_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            httpd_thread.start()

            # Configure TLS_CA_CERTS & SSL_CERT_FILE so Secure MCP & clients validate our CA
            old_tls_ca = os.environ.get("TLS_CA_CERTS")
            old_ssl_cert = os.environ.get("SSL_CERT_FILE")
            os.environ["TLS_CA_CERTS"] = ca_crt
            os.environ["SSL_CERT_FILE"] = ca_crt

            mcp_port = _find_free_port()
            mcp_https_base = f"https://127.0.0.1:{mcp_port}"

            mcp_server = create_universal_mcp_server(
                client_id="tls-cid",
                client_secret="tls-csec",
                token_url=f"{upstream_https_url}/oauth/token",
                api_base_url=upstream_https_url,
                host="127.0.0.1",
                port=mcp_port,
                tls_certfile=srv_crt,
                tls_keyfile=srv_key,
                tls_ca_certs=ca_crt,
                registry=ToolRegistry(
                    source="memory",
                    tools=[
                        {
                            "identity": {"name": "get_secure_item", "version": "1.0"},
                            "connection": {
                                "method": "GET",
                                "url": f"{upstream_https_url}/v1/secure-item",
                                "auth_mechanism": "token",
                            },
                        }
                    ],
                ),
            )

            uv_cfg = uvicorn.Config(
                mcp_server.streamable_http_app(),
                host="127.0.0.1",
                port=mcp_port,
                ssl_certfile=srv_crt,
                ssl_keyfile=srv_key,
                ssl_ca_certs=ca_crt,
                ssl_version=ssl.PROTOCOL_TLS_SERVER,
                log_level="error",
            )
            uv_srv = uvicorn.Server(uv_cfg)
            uv_thread = threading.Thread(target=uv_srv.run, daemon=True)
            uv_thread.start()

            try:
                # Wait for HTTPS /readyz
                verify_ctx = ssl.create_default_context(cafile=ca_crt)
                ready_json: Dict[str, Any] = {}
                for _ in range(50):
                    try:
                        async with httpx.AsyncClient(verify=verify_ctx) as cli:
                            r = await cli.get(f"{mcp_https_base}/readyz")
                            if r.status_code == 200:
                                ready_json = r.json()
                                break
                    except Exception:
                        pass
                    await asyncio.sleep(0.05)
                self.assertEqual(ready_json.get("status"), "ready")
                self.assertTrue(ready_json.get("tls_enabled"))

                # Untrusted client (without our CA in its trust store) MUST fail TLS handshake!
                untrusted_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                untrusted_ctx.verify_mode = ssl.CERT_REQUIRED
                untrusted_ctx.check_hostname = True
                with self.assertRaises(httpx.ConnectError):
                    async with httpx.AsyncClient(verify=untrusted_ctx) as bad_cli:
                        await bad_cli.get(f"{mcp_https_base}/readyz")

                # End-to-end HTTPS MCP Client -> HTTPS MCP Server -> HTTPS OAuth2 -> HTTPS Upstream API
                async with SecureMCPClient(f"{mcp_https_base}/mcp") as mcp_cli:
                    res = await mcp_cli.call_from_config(
                        "get_secure_item",
                        gateway_context={
                            "user_id": "usr_tls",
                            "session_id": "sess_tls_1",
                            "unique_tool_call_id": "tc_https_e2e_1",
                        },
                    )
                    self.assertTrue(res["success"])
                    self.assertEqual(res["data"]["item"], "encrypted_payload")

                # HTTPS ObservabilityClient query + HTTPS push_to Splunk HEC collector
                obs_cli = ObservabilityClient(server_url=mcp_https_base, ca_cert=ca_crt)
                calls = await obs_cli.get_tool_calls(tool_call_id="tc_https_e2e_1")
                self.assertEqual(len(calls), 1)
                self.assertTrue(calls[0]["http_request"]["url"].startswith("https://"))

                push_res = await obs_cli.push_to(
                    "splunk",
                    f"{upstream_https_url}/services/collector",
                    api_key="hec_tls_token",
                    tool_call_id="tc_https_e2e_1",
                )
                self.assertTrue(push_res["success"])
                self.assertEqual(len(collected_pushes), 1)
            finally:
                uv_srv.should_exit = True
                uv_thread.join(timeout=3.0)
                httpd.shutdown()
                httpd.server_close()
                if old_tls_ca is None:
                    os.environ.pop("TLS_CA_CERTS", None)
                else:
                    os.environ["TLS_CA_CERTS"] = old_tls_ca
                if old_ssl_cert is None:
                    os.environ.pop("SSL_CERT_FILE", None)
                else:
                    os.environ["SSL_CERT_FILE"] = old_ssl_cert


if __name__ == "__main__":
    unittest.main()
