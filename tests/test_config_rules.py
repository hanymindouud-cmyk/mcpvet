"""Tests for MV201-MV205 MCP config hygiene rules."""

from __future__ import annotations

import unittest

from mcpvet import AuditBundle, ConfigEntry, audit_bundle


class ConfigRulesTests(unittest.TestCase):
    def test_clean_config_passes(self) -> None:
        cfg = ConfigEntry(
            name="github",
            command="npx",
            args=["-y", "@modelcontextprotocol/server-github@2025.1.14"],
            env={"GITHUB_TOKEN": "${GITHUB_TOKEN}"},
        )
        report = audit_bundle(AuditBundle(configs=[cfg]))
        self.assertEqual(report.findings, [])

    def test_mv201_detects_hardcoded_tokens(self) -> None:
        cfg = ConfigEntry(
            name="anthropic_bridge",
            command="python",
            args=["server.py"],
            env={"ANTHROPIC_API_KEY": "sk-ant-api03-abcdefghijklmnop123456"},
        )
        report = audit_bundle(AuditBundle(configs=[cfg]))
        self.assertIn("MV201", {f.rule_id for f in report.findings})

    def test_mv202_mv203_mv204_mv205_flags_insecure_configs(self) -> None:
        c_unpinned = ConfigEntry(name="fs", command="npx", args=["-y", "my-mcp-server", "/"])
        c_http = ConfigEntry(name="remote", url="http://api.example.com/mcp")
        c_bind = ConfigEntry(
            name="local", command="python", args=["-m", "srv", "--host", "0.0.0.0"]
        )
        c_shell = ConfigEntry(name="sh_wrap", command="bash", args=["-c", "python server.py"])

        report = audit_bundle(AuditBundle(configs=[c_unpinned, c_http, c_bind, c_shell]))
        ids = {f.rule_id for f in report.findings}
        self.assertTrue({"MV202", "MV203", "MV204", "MV205"}.issubset(ids))
