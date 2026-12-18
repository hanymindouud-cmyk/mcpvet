"""Tests for MV101-MV107 schema contract rules."""

from __future__ import annotations

import unittest

from mcpvet import AuditBundle, PolicyConfig, ToolSpec, audit_bundle


class SchemaRulesTests(unittest.TestCase):
    def test_mv101_name_length_and_charset(self) -> None:
        long_name = "a" * 65
        bad_chars = "my.tool/v1"
        t1 = ToolSpec(
            name=long_name,
            description="Valid description text.",
            input_schema={"type": "object"},
        )
        t2 = ToolSpec(
            name=bad_chars,
            description="Valid description text.",
            input_schema={"type": "object"},
        )
        report = audit_bundle(AuditBundle(tools=[t1, t2]))
        mv101 = [f for f in report.findings if f.rule_id == "MV101"]
        self.assertEqual(len(mv101), 2)

    def test_mv102_requires_object_root_schema(self) -> None:
        tool = ToolSpec(
            name="bad_root",
            description="Valid description text.",
            annotations={"readOnlyHint": True},
            input_schema={"type": "string"},
        )
        report = audit_bundle(AuditBundle(tools=[tool]))
        self.assertIn("MV102", {f.rule_id for f in report.findings})

    def test_mv103_detects_broken_and_circular_refs(self) -> None:
        broken = ToolSpec(
            name="broken_ref",
            description="Valid description text.",
            annotations={"readOnlyHint": True},
            input_schema={
                "type": "object",
                "properties": {"item": {"$ref": "#/$defs/DoesNotExist"}},
            },
        )
        cyclic = ToolSpec(
            name="cyclic_ref",
            description="Valid description text.",
            annotations={"readOnlyHint": True},
            input_schema={
                "type": "object",
                "$defs": {
                    "Node": {
                        "type": "object",
                        "properties": {"next": {"$ref": "#/$defs/Node"}},
                    }
                },
                "properties": {"root": {"$ref": "#/$defs/Node"}},
            },
        )
        report = audit_bundle(AuditBundle(tools=[broken, cyclic]))
        mv103 = [f for f in report.findings if f.rule_id == "MV103"]
        self.assertEqual(len(mv103), 2)

    def test_mv104_mv105_mv106_mv107_checks(self) -> None:
        tool = ToolSpec(
            name="bloated_tool",
            description="short",
            annotations={"readOnlyHint": True},
            input_schema={
                "type": "object",
                "properties": {
                    "untyped_field": {},
                    "choice": {
                        "type": "string",
                        "enum": [f"val_{i}" for i in range(10)],
                    },
                },
                "required": ["missing_field"],
            },
        )
        report = audit_bundle(
            AuditBundle(tools=[tool]),
            policy=PolicyConfig(max_enum_values=5),
        )
        ids = {f.rule_id for f in report.findings}
        self.assertTrue({"MV104", "MV105", "MV106", "MV107"}.issubset(ids))
