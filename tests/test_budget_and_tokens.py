"""Tests for token estimation and MV301-MV303 context-budget rules."""

from __future__ import annotations

import unittest

from mcpvet import AuditBundle, PolicyConfig, ToolSpec, audit_bundle, estimate_tokens


class BudgetAndTokensTests(unittest.TestCase):
    def test_estimate_tokens_scales_with_content(self) -> None:
        self.assertEqual(estimate_tokens(""), 0)
        short = estimate_tokens("List project files.")
        long = estimate_tokens("List project files. " * 20)
        self.assertGreater(long, short * 10)

    def test_mv301_and_mv302_flag_token_bloat(self) -> None:
        verbose = ToolSpec(
            name="verbose_tool",
            description="Detailed explanation word " * 120,
            annotations={"readOnlyHint": True},
            input_schema={"type": "object", "properties": {}},
        )
        report = audit_bundle(
            AuditBundle(tools=[verbose]),
            policy=PolicyConfig(max_tool_tokens=80, max_total_tokens=100),
        )
        ids = {f.rule_id for f in report.findings}
        self.assertIn("MV301", ids)
        self.assertIn("MV302", ids)

    def test_mv303_detects_overlapping_tool_descriptions(self) -> None:
        t1 = ToolSpec(
            name="search_issues_v1",
            description="Search repository issues and pull requests by keyword filter and label.",
            annotations={"readOnlyHint": True},
            input_schema={"type": "object", "properties": {}},
        )
        t2 = ToolSpec(
            name="search_issues_v2",
            description="Search repository issues and pull requests by keyword filter and tag.",
            annotations={"readOnlyHint": True},
            input_schema={"type": "object", "properties": {}},
        )
        report = audit_bundle(
            AuditBundle(tools=[t1, t2]),
            policy=PolicyConfig(similarity_threshold=0.80),
        )
        self.assertIn("MV303", {f.rule_id for f in report.findings})
