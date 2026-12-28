"""
Test suite validating JSON and YAML configuration support across Secure MCP Community:
- Server configuration (`server_config.yaml`)
- Frontend authentication configuration (`auth_config.yaml`)
- Agent onboarding policy (`onboarding_policy.yaml`)
- Tool registry definitions (`tools.yaml` and directories containing `.yaml` / `.yml`)
- Global policies and tool policy bundles in YAML
"""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

import yaml

from agent_onboarding import AgentOnboardingPolicy
from frontend_auth_config import FrontendAuthConfigManager
from policy import GlobalPolicy, ToolPolicy
from policy_store import PolicyStore
from server import load_server_config
from tool_registry import ToolRegistry


class TestYAMLConfigurationSupport(unittest.TestCase):
    def test_01_server_config_yaml_loading(self) -> None:
        yaml_content = """
server:
  host: "0.0.0.0"
  port: 9000
  transport: "streamable-http"
oauth:
  client_id: "client_yaml_123"
  token_url: "https://auth.example.com/token"
registry:
  source: "memory"
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_file = os.path.join(tmpdir, "server_config.yaml")
            Path(cfg_file).write_text(yaml_content, encoding="utf-8")

            cfg = load_server_config(cfg_file)
            self.assertEqual(cfg.get("host"), "0.0.0.0")
            self.assertEqual(cfg.get("port"), 9000)
            self.assertEqual(cfg.get("client_id"), "client_yaml_123")
            self.assertEqual(cfg.get("token_url"), "https://auth.example.com/token")

    def test_02_frontend_auth_config_yaml_loading(self) -> None:
        yaml_content = """
providers:
  bearer_idp:
    auth_method: "bearer_token"
    token_verification:
      strategy: "remote_introspect"
      introspect_url: "https://auth.example.com/oauth2/introspect"
default_provider: "bearer_idp"
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            auth_file = os.path.join(tmpdir, "auth_config.yml")
            Path(auth_file).write_text(yaml_content, encoding="utf-8")

            manager = FrontendAuthConfigManager(config=auth_file)
            self.assertIn("bearer_idp", manager.providers)
            provider = manager.get_provider("bearer_idp")
            self.assertIsNotNone(provider)
            self.assertEqual(manager.default_provider, "bearer_idp")

    def test_03_agent_onboarding_policy_yaml_loading(self) -> None:
        yaml_content = """
allowed_roles:
  - "auditor"
  - "finance_operator"
allowed_organizations:
  - "AcmeCorp"
enforce_agent_permissions: true
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_file = os.path.join(tmpdir, "onboarding_policy.yaml")
            Path(policy_file).write_text(yaml_content, encoding="utf-8")

            policy = AgentOnboardingPolicy.from_dict_or_file(policy_file)
            self.assertEqual(policy.allowed_roles, ["auditor", "finance_operator"])
            self.assertEqual(policy.allowed_organizations, ["AcmeCorp"])
            self.assertTrue(policy.enforce_agent_permissions)

    def test_04_tool_registry_yaml_file_and_directory(self) -> None:
        tool_a_yaml = """
identity:
  name: "get_weather_yaml"
  description: "Get current weather"
connection:
  url: "https://api.weather.com/v1/current"
  method: "GET"
"""
        tool_b_yml = """
tools:
  - identity:
      name: "get_forecast_yml"
      description: "Get multi-day forecast"
    connection:
      url: "https://api.weather.com/v1/forecast"
      method: "GET"
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Single YAML file
            file_a = os.path.join(tmpdir, "tool_a.yaml")
            Path(file_a).write_text(tool_a_yaml, encoding="utf-8")

            registry_single = ToolRegistry(source="yaml", path=file_a)
            self.assertEqual(len(registry_single.tools), 1)
            self.assertEqual(registry_single.tools[0]["identity"]["name"], "get_weather_yaml")

            # Directory containing multiple .yaml and .yml files
            file_b = os.path.join(tmpdir, "tool_b.yml")
            Path(file_b).write_text(tool_b_yml, encoding="utf-8")

            registry_dir = ToolRegistry(source="json", path=tmpdir)
            tool_names = {t["identity"]["name"] for t in registry_dir.tools}
            self.assertIn("get_weather_yaml", tool_names)
            self.assertIn("get_forecast_yml", tool_names)

    def test_05_policy_store_yaml_bundle(self) -> None:
        bundle_yaml = """
global_policy:
  require_authentication: true
  registry_only: true
tool_policies:
  - tool_name: "secure_transfer"
    require_hitl: true
    roles: ["admin"]
precedence:
  override_strategy: "global_locked"
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_file = os.path.join(tmpdir, "bundle.yaml")
            Path(bundle_file).write_text(bundle_yaml, encoding="utf-8")

            store = PolicyStore(backend="memory")
            store.import_from_file(bundle_file)

            gp = store.get_global_policy()
            self.assertTrue(gp.require_authentication)
            self.assertTrue(gp.registry_only)

            tp = store.get_tool_policy("secure_transfer")
            self.assertIsNotNone(tp)
            self.assertTrue(tp.require_hitl)


if __name__ == "__main__":
    unittest.main()
