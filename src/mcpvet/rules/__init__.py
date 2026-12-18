"""Rule catalog and metadata registry for mcpvet."""

from __future__ import annotations

from dataclasses import dataclass

from mcpvet.models import Category, Severity


@dataclass(frozen=True, slots=True)
class RuleMeta:
    """Metadata describing a single mcpvet static analysis rule."""

    rule_id: str
    title: str
    category: Category
    default_severity: Severity
    description: str
    help_uri: str = "https://github.com/hanymindouud-cmyk/mcpvet#rules"


RULE_CATALOG: dict[str, RuleMeta] = {
    "MV001": RuleMeta(
        rule_id="MV001",
        title="Tool Poisoning / Prompt Injection Pattern",
        category=Category.SECURITY,
        default_severity=Severity.CRITICAL,
        description=(
            "Detects instruction smuggling, hidden directives, or exfiltration cues "
            "embedded inside tool or parameter descriptions."
        ),
    ),
    "MV002": RuleMeta(
        rule_id="MV002",
        title="Invisible or Bidirectional Unicode Smuggling",
        category=Category.SECURITY,
        default_severity=Severity.CRITICAL,
        description=(
            "Detects zero-width characters, bidirectional override controls, or Unicode "
            "tag characters capable of hiding malicious instructions from human reviewers."
        ),
    ),
    "MV003": RuleMeta(
        rule_id="MV003",
        title="Homoglyph / Mixed-Script Identifier Spoofing",
        category=Category.SECURITY,
        default_severity=Severity.HIGH,
        description=(
            "Detects non-ASCII or mixed-script characters inside tool or parameter names "
            "that visually spoof legitimate identifiers."
        ),
    ),
    "MV004": RuleMeta(
        rule_id="MV004",
        title="Cross-Tool Shadowing or Name Collision",
        category=Category.SECURITY,
        default_severity=Severity.HIGH,
        description=(
            "Detects duplicate/colliding tool names or tool descriptions attempting to "
            "hijack or override another tool's behavior."
        ),
    ),
    "MV005": RuleMeta(
        rule_id="MV005",
        title="Missing or Contradictory MCP Capability Annotations",
        category=Category.SECURITY,
        default_severity=Severity.MEDIUM,
        description=(
            "Checks that tools declare MCP readOnlyHint/destructiveHint annotations and "
            "do not mark mutating/executing capabilities as read-only."
        ),
    ),
    "MV006": RuleMeta(
        rule_id="MV006",
        title="Unconstrained High-Risk Input Parameter",
        category=Category.SECURITY,
        default_severity=Severity.HIGH,
        description=(
            "Flags command, shell, SQL, URL, or file-path parameters lacking schema "
            "constraints (enum, pattern, format, or length bounds)."
        ),
    ),
    "MV007": RuleMeta(
        rule_id="MV007",
        title="Lethal Trifecta Capability Combination",
        category=Category.SECURITY,
        default_severity=Severity.HIGH,
        description=(
            "Detects servers combining private data access, untrusted external input, "
            "and outbound exfiltration/execution capabilities in one toolset."
        ),
    ),
    "MV101": RuleMeta(
        rule_id="MV101",
        title="Invalid Tool Name Format or Length",
        category=Category.SCHEMA,
        default_severity=Severity.HIGH,
        description=(
            "Ensures tool names match ^[A-Za-z0-9_-]{1,64}$ required by major LLM tool APIs."
        ),
    ),
    "MV102": RuleMeta(
        rule_id="MV102",
        title="Invalid Root inputSchema Structure",
        category=Category.SCHEMA,
        default_severity=Severity.HIGH,
        description="Ensures root inputSchema declares type='object' and valid properties.",
    ),
    "MV103": RuleMeta(
        rule_id="MV103",
        title="Broken or Circular JSON Schema $ref",
        category=Category.SCHEMA,
        default_severity=Severity.HIGH,
        description="Validates internal JSON Pointer $ref targets and detects cyclic references.",
    ),
    "MV104": RuleMeta(
        rule_id="MV104",
        title="Missing or Trivial Tool Description",
        category=Category.SCHEMA,
        default_severity=Severity.MEDIUM,
        description="Ensures every tool has a clear, non-trivial description for model routing.",
    ),
    "MV105": RuleMeta(
        rule_id="MV105",
        title="Undocumented Tool Parameters",
        category=Category.SCHEMA,
        default_severity=Severity.LOW,
        description="Flags inputSchema properties missing a parameter description.",
    ),
    "MV106": RuleMeta(
        rule_id="MV106",
        title="Loose or Inconsistent Schema Definition",
        category=Category.SCHEMA,
        default_severity=Severity.MEDIUM,
        description=(
            "Flags untyped parameters or required fields absent from properties."
        ),
    ),
    "MV107": RuleMeta(
        rule_id="MV107",
        title="Oversized Enum List",
        category=Category.SCHEMA,
        default_severity=Severity.LOW,
        description="Flags enum schemas exceeding the configured value count threshold.",
    ),
    "MV201": RuleMeta(
        rule_id="MV201",
        title="Hardcoded Credential in MCP Config",
        category=Category.CONFIG,
        default_severity=Severity.CRITICAL,
        description="Detects literal API keys, tokens, or passwords in MCP server configs.",
    ),
    "MV202": RuleMeta(
        rule_id="MV202",
        title="Unpinned Package Runner in MCP Config",
        category=Category.CONFIG,
        default_severity=Severity.HIGH,
        description=(
            "Flags unpinned npx -y / uvx / bunx server launches vulnerable to supply-chain drift."
        ),
    ),
    "MV203": RuleMeta(
        rule_id="MV203",
        title="Insecure Network Exposure in MCP Config",
        category=Category.CONFIG,
        default_severity=Severity.CRITICAL,
        description=(
            "Flags remote non-localhost HTTP endpoints without TLS or 0.0.0.0 bindings "
            "without authentication."
        ),
    ),
    "MV204": RuleMeta(
        rule_id="MV204",
        title="Overly Broad Filesystem Root Exposure",
        category=Category.CONFIG,
        default_severity=Severity.HIGH,
        description="Flags MCP servers granted direct access to /, C:\\, ~, or $HOME.",
    ),
    "MV205": RuleMeta(
        rule_id="MV205",
        title="Shell Wrapper Execution in MCP Config",
        category=Category.CONFIG,
        default_severity=Severity.HIGH,
        description="Flags sh -c, bash -c, cmd /c, or powershell -c command wrappers.",
    ),
    "MV301": RuleMeta(
        rule_id="MV301",
        title="Single-Tool Context Token Bloat",
        category=Category.BUDGET,
        default_severity=Severity.MEDIUM,
        description="Flags tools whose prompt footprint exceeds the per-tool token budget.",
    ),
    "MV302": RuleMeta(
        rule_id="MV302",
        title="Total Manifest Context Budget Exceeded",
        category=Category.BUDGET,
        default_severity=Severity.HIGH,
        description="Flags manifests whose combined tools/list footprint exceeds the budget.",
    ),
    "MV303": RuleMeta(
        rule_id="MV303",
        title="Ambiguous or Overlapping Tool Definitions",
        category=Category.BUDGET,
        default_severity=Severity.MEDIUM,
        description=(
            "Detects pairs of tools with near-duplicate descriptions that confuse LLM routing."
        ),
    ),
}


def list_rules() -> list[RuleMeta]:
    """Return all registered rules ordered by rule ID."""
    return [RULE_CATALOG[k] for k in sorted(RULE_CATALOG)]
