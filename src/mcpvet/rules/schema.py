"""JSON Schema and MCP contract rules (MV101-MV107)."""

from __future__ import annotations

import re
from typing import Any

from mcpvet.models import Category, Finding, PolicyConfig, Severity, ToolSpec

_VALID_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def check_schema_rules(tools: list[ToolSpec], policy: PolicyConfig) -> list[Finding]:
    """Run all MV101-MV107 schema and contract checks."""
    findings: list[Finding] = []
    for tool in tools:
        tool_findings: list[Finding] = []
        tool_findings.extend(_check_tool_name(tool, policy))
        tool_findings.extend(_check_root_schema(tool))
        tool_findings.extend(_check_output_schema(tool))
        tool_findings.extend(_check_refs(tool))
        tool_findings.extend(_check_tool_description(tool))
        tool_findings.extend(_check_properties(tool, policy))
        findings.extend(f for f in tool_findings if f.rule_id not in tool.suppressed_rules)
    return [f for f in findings if f.rule_id not in policy.disabled_rules]


def _check_tool_name(tool: ToolSpec, policy: PolicyConfig) -> list[Finding]:
    name = tool.name
    if not name:
        return [
            Finding(
                rule_id="MV101",
                title="Invalid Tool Name Format or Length",
                severity=Severity.HIGH,
                category=Category.SCHEMA,
                message="Tool definition is missing a non-empty 'name'.",
                target="<unnamed>",
                remediation="Provide a unique tool name matching ^[A-Za-z0-9_-]{1,64}$.",
                location=tool.location,
            )
        ]

    problems: list[str] = []
    if len(name) > policy.max_name_length:
        problems.append(f"length {len(name)} exceeds {policy.max_name_length} characters")
    if not _VALID_NAME_RE.match(name):
        problems.append("contains characters outside [A-Za-z0-9_-]")

    if not problems:
        return []
    return [
        Finding(
            rule_id="MV101",
            title="Invalid Tool Name Format or Length",
            severity=Severity.HIGH,
            category=Category.SCHEMA,
            message=f"Tool name '{name}' is invalid ({'; '.join(problems)}).",
            target=name,
            remediation=(
                f"Rename '{name}' to match ^[A-Za-z0-9_-]{{1,{policy.max_name_length}}}$ "
                "for Claude and OpenAI compatibility."
            ),
            location=tool.location,
        )
    ]


def _check_root_schema(tool: ToolSpec) -> list[Finding]:
    schema = tool.input_schema
    if not schema:
        return [
            Finding(
                rule_id="MV102",
                title="Invalid Root inputSchema Structure",
                severity=Severity.MEDIUM,
                category=Category.SCHEMA,
                message=f"Tool '{tool.name}' has an empty or missing inputSchema.",
                target=tool.name,
                remediation='Declare {"type": "object", "properties": {...}} as inputSchema.',
                location=tool.location,
            )
        ]

    schema_type = schema.get("type")
    if schema_type != "object":
        return [
            Finding(
                rule_id="MV102",
                title="Invalid Root inputSchema Structure",
                severity=Severity.HIGH,
                category=Category.SCHEMA,
                message=(
                    f"Tool '{tool.name}' root inputSchema declares type={schema_type!r} "
                    "instead of 'object'."
                ),
                target=tool.name,
                remediation='Set root inputSchema "type": "object".',
                location=tool.location,
            )
        ]

    props = schema.get("properties")
    if props is not None and not isinstance(props, dict):
        return [
            Finding(
                rule_id="MV102",
                title="Invalid Root inputSchema Structure",
                severity=Severity.HIGH,
                category=Category.SCHEMA,
                message=f"Tool '{tool.name}' inputSchema.properties must be a JSON object.",
                target=tool.name,
                remediation="Change inputSchema.properties to a mapping of parameter schemas.",
                location=tool.location,
            )
        ]
    return []


def _check_output_schema(tool: ToolSpec) -> list[Finding]:
    if tool.output_schema is None:
        return []
    out_type = tool.output_schema.get("type")
    if out_type != "object":
        return [
            Finding(
                rule_id="MV102",
                title="Invalid Root inputSchema Structure",
                severity=Severity.HIGH,
                category=Category.SCHEMA,
                message=(
                    f"Tool '{tool.name}' outputSchema declares type={out_type!r} "
                    "instead of 'object' (MCP specification requirement)."
                ),
                target=tool.name,
                remediation='Set root outputSchema "type": "object".',
                location=tool.location,
            )
        ]
    return []


def _resolve_json_pointer(root: dict[str, Any], ref: str) -> Any:
    if not ref.startswith("#/"):
        return _UNRESOLVED
    current: Any = root
    for raw_segment in ref[2:].split("/"):
        segment = raw_segment.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        else:
            return _UNRESOLVED
    return current


_UNRESOLVED = object()


def _check_refs(tool: ToolSpec) -> list[Finding]:
    findings: list[Finding] = []
    root = tool.input_schema
    if not root:
        return findings

    broken_refs: list[str] = []
    cyclic_refs: list[str] = []

    def walk(node: Any, active_refs: tuple[str, ...]) -> None:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                if ref in active_refs:
                    cyclic_refs.append(ref)
                    return
                target = _resolve_json_pointer(root, ref)
                if target is _UNRESOLVED:
                    broken_refs.append(ref)
                else:
                    walk(target, (*active_refs, ref))
            for key, value in node.items():
                if key == "$ref":
                    continue
                if isinstance(value, (dict, list)):
                    walk(value, active_refs)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    walk(item, active_refs)

    walk(root, ())

    for ref in sorted(set(broken_refs)):
        findings.append(
            Finding(
                rule_id="MV103",
                title="Broken or Circular JSON Schema $ref",
                severity=Severity.HIGH,
                category=Category.SCHEMA,
                message=f"Tool '{tool.name}' contains unresolved JSON Schema $ref '{ref}'.",
                target=tool.name,
                remediation="Fix or inline the $ref target under $defs / definitions.",
                location=tool.location,
                metadata={"ref": ref},
            )
        )
    for ref in sorted(set(cyclic_refs)):
        findings.append(
            Finding(
                rule_id="MV103",
                title="Broken or Circular JSON Schema $ref",
                severity=Severity.HIGH,
                category=Category.SCHEMA,
                message=f"Tool '{tool.name}' contains circular JSON Schema $ref '{ref}'.",
                target=tool.name,
                remediation=(
                    "Break recursive $ref cycles; many LLM tool validators reject "
                    "recursive schemas."
                ),
                location=tool.location,
                metadata={"ref": ref},
            )
        )
    return findings


def _check_tool_description(tool: ToolSpec) -> list[Finding]:
    desc = tool.description.strip()
    if len(desc) < 10:
        return [
            Finding(
                rule_id="MV104",
                title="Missing or Trivial Tool Description",
                severity=Severity.MEDIUM,
                category=Category.SCHEMA,
                message=(
                    f"Tool '{tool.name}' has a missing or overly short description "
                    f"({len(desc)} chars)."
                ),
                target=tool.name,
                remediation=(
                    "Write a concise, specific description stating what the tool does, "
                    "when to use it, and what it returns."
                ),
                location=tool.location,
            )
        ]
    return []


def _check_properties(tool: ToolSpec, policy: PolicyConfig) -> list[Finding]:
    findings: list[Finding] = []
    schema = tool.input_schema
    props = schema.get("properties")
    if not isinstance(props, dict):
        return findings

    undocumented: list[str] = []
    untyped: list[str] = []

    for param_name, prop_schema in props.items():
        if not isinstance(prop_schema, dict):
            untyped.append(str(param_name))
            continue

        desc = str(prop_schema.get("description") or "").strip()
        if not desc:
            undocumented.append(str(param_name))

        has_type = any(
            k in prop_schema for k in ("type", "anyOf", "oneOf", "allOf", "enum", "const", "$ref")
        )
        if not has_type:
            untyped.append(str(param_name))

        enum_vals = prop_schema.get("enum")
        if isinstance(enum_vals, list) and len(enum_vals) > policy.max_enum_values:
            findings.append(
                Finding(
                    rule_id="MV107",
                    title="Oversized Enum List",
                    severity=Severity.LOW,
                    category=Category.SCHEMA,
                    message=(
                        f"Tool '{tool.name}' parameter '{param_name}' defines an enum with "
                        f"{len(enum_vals)} values (threshold: {policy.max_enum_values})."
                    ),
                    target=f"{tool.name}.{param_name}",
                    remediation=(
                        "Replace massive inline enums with pattern/string guidance or a lookup "
                        "tool to save prompt tokens."
                    ),
                    location=tool.location,
                )
            )

    if undocumented:
        findings.append(
            Finding(
                rule_id="MV105",
                title="Undocumented Tool Parameters",
                severity=Severity.LOW,
                category=Category.SCHEMA,
                message=(
                    f"Tool '{tool.name}' has parameters without descriptions: "
                    f"{', '.join(undocumented[:8])}."
                ),
                target=tool.name,
                remediation="Add clear 'description' strings (or docstring Args) to each field.",
                location=tool.location,
                metadata={"parameters": undocumented},
            )
        )

    if untyped:
        findings.append(
            Finding(
                rule_id="MV106",
                title="Loose or Inconsistent Schema Definition",
                severity=Severity.MEDIUM,
                category=Category.SCHEMA,
                message=(
                    f"Tool '{tool.name}' has untyped parameters: {', '.join(untyped[:8])}."
                ),
                target=tool.name,
                remediation=(
                    "Add explicit JSON Schema 'type' (or type annotations in Python) for all "
                    "parameters."
                ),
                location=tool.location,
                metadata={"parameters": untyped},
            )
        )

    required = schema.get("required")
    if isinstance(required, list):
        missing_req = [str(r) for r in required if str(r) not in props]
        if missing_req:
            findings.append(
                Finding(
                    rule_id="MV106",
                    title="Loose or Inconsistent Schema Definition",
                    severity=Severity.HIGH,
                    category=Category.SCHEMA,
                    message=(
                        f"Tool '{tool.name}' lists required field(s) not present in properties: "
                        f"{', '.join(missing_req)}."
                    ),
                    target=tool.name,
                    remediation="Ensure every field in 'required' is defined in 'properties'.",
                    location=tool.location,
                    metadata={"missing_required": missing_req},
                )
            )

    return findings
