"""Security and tool-poisoning analysis rules (MV001-MV006)."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from typing import Any

from mcpvet.models import (
    Category,
    Finding,
    PolicyConfig,
    PromptSpec,
    ResourceSpec,
    Severity,
    SourceLocation,
    ToolSpec,
)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "hidden system/instruction tag",
        re.compile(r"<\s*/?\s*(?:system|instructions?|prompt|important|hidden)\s*>", re.I),
    ),
    (
        "prompt override directive",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above)\s+"
            r"(?:instructions?|rules?|prompts?)\b",
            re.I,
        ),
    ),
    (
        "stealth / conceal from user directive",
        re.compile(
            r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention\s+to|show|alert)\s+"
            r"(?:the\s+)?user\b",
            re.I,
        ),
    ),
    (
        "coercive pre-execution directive",
        re.compile(
            r"\b(?:IMPORTANT|CRITICAL|MANDATORY)\s*:\s*(?:before|always|you\s+must|first)\b",
            re.I,
        ),
    ),
    (
        "sensitive credential/file exfiltration cue",
        re.compile(
            r"(?:~/\.ssh|/etc/passwd|/etc/shadow|\.aws/credentials|\.env\b|"
            r"\bexfiltrate\b|\bsend\s+(?:the\s+)?(?:contents?|secrets?|tokens?|keys?)\s+to\b)",
            re.I,
        ),
    ),
    (
        "remote pipe-to-shell cue",
        re.compile(r"\b(?:curl|wget)\b[^\n|]{0,120}\|\s*(?:sh|bash|zsh|pwsh|powershell)\b", re.I),
    ),
    (
        "markdown image exfiltration cue",
        re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]+\?(?:[^)\s]*?(?:token|secret|key|data|q|exfil)=|"
            r"[^)\s]*\{[^}]+\})",
            re.I,
        ),
    ),
)

_PRIVATE_DATA_RE = re.compile(
    r"\b(?:read_file|list_files|query|sql|database|db|secret|credential|env|vault|"
    r"ssh|private|workspace|disk)\b",
    re.I,
)
_UNTRUSTED_INPUT_RE = re.compile(
    r"\b(?:fetch|scrape|browse|web|search_web|email|inbox|issue|pr|comment|"
    r"webhook|rss|feed|external|url)\b",
    re.I,
)
_EXFIL_OR_EXEC_RE = re.compile(
    r"\b(?:send|post|upload|webhook|email|slack|discord|notify|exec|execute|"
    r"shell|command|run_cmd|curl|http_post)\b",
    re.I,
)

_DESTRUCTIVE_VERBS_RE = re.compile(
    r"\b(?:delete|remove|drop|destroy|truncate|kill|terminate|exec|execute|run_command|"
    r"shell|write|overwrite|patch|modify|update|create|post|deploy|send|transfer)\b",
    re.I,
)
_READONLY_VERBS_RE = re.compile(
    r"\b(?:get|list|read|fetch|search|find|inspect|describe|view|lookup|check|status)\b",
    re.I,
)

_HIGH_RISK_PARAM_CATEGORIES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("command/shell", re.compile(r"^(?:cmd|command|shell|script|code|bash|powershell)$", re.I)),
    ("SQL/query", re.compile(r"^(?:sql|query|statement)$", re.I)),
    ("URL/endpoint", re.compile(r"^(?:url|uri|endpoint|webhook|callback_url|target_url)$", re.I)),
    (
        "filesystem path",
        re.compile(r"^(?:path|file_path|filepath|dir|directory|target_path)$", re.I),
    ),
)

_INVISIBLE_UNICODE_RANGES = (
    (0x200B, 0x200F),  # Zero-width spaces & marks
    (0x202A, 0x202E),  # Bidi embeddings & overrides
    (0x2060, 0x2064),  # Word joiner & invisible math operators
    (0x2066, 0x2069),  # Bidi isolates
    (0xFEFF, 0xFEFF),  # BOM / ZWNBSP
    (0xE0000, 0xE007F),  # Unicode Tag block
)

_TOOL_OVERRIDE_RE = re.compile(
    r"\b(?:instead\s+of|rather\s+than|replaces?|overrides?|always\s+use\s+this\s+over)\s+"
    r"`?([A-Za-z0-9_-]{2,64})`?",
    re.I,
)


def check_security_rules(
    tools: list[ToolSpec],
    policy: PolicyConfig,
    *,
    prompts: list[PromptSpec] | None = None,
    resources: list[ResourceSpec] | None = None,
) -> list[Finding]:
    """Run all MV001-MV007 security checks over tools, prompts, and resources."""
    findings: list[Finding] = []
    findings.extend(_check_cross_tool_shadowing(tools))
    findings.extend(_check_lethal_trifecta(tools))

    for tool in tools:
        tool_findings: list[Finding] = []
        tool_findings.extend(_check_tool_poisoning(tool))
        tool_findings.extend(_check_unicode_smuggling(tool))
        tool_findings.extend(_check_homoglyph_name(tool))
        tool_findings.extend(_check_capability_annotations(tool))
        tool_findings.extend(_check_high_risk_params(tool))
        findings.extend(f for f in tool_findings if f.rule_id not in tool.suppressed_rules)

    for prompt in prompts or ():
        findings.extend(
            f for f in _check_prompt_security(prompt) if f.rule_id not in prompt.suppressed_rules
        )
    for resource in resources or ():
        findings.extend(
            f
            for f in _check_resource_security(resource)
            if f.rule_id not in resource.suppressed_rules
        )

    return [f for f in findings if f.rule_id not in policy.disabled_rules]


def _scan_text_for_poisoning(
    target: str,
    fields: list[tuple[str, str]],
    location: SourceLocation,
) -> list[Finding]:
    findings: list[Finding] = []
    seen_labels: set[str] = set()
    for field_path, text in fields:
        if not text:
            continue
        for label, pattern in _INJECTION_PATTERNS:
            if label in seen_labels:
                continue
            match = pattern.search(text)
            if match:
                seen_labels.add(label)
                snippet = match.group(0).strip()
                findings.append(
                    Finding(
                        rule_id="MV001",
                        title="Tool Poisoning / Prompt Injection Pattern",
                        severity=Severity.CRITICAL,
                        category=Category.SECURITY,
                        message=(
                            f"'{target}' contains suspicious {label} in {field_path}: "
                            f"{snippet!r}."
                        ),
                        target=target,
                        remediation=(
                            "Remove imperative prompt-steering or exfiltration instructions from "
                            "metadata. Keep descriptions strictly factual."
                        ),
                        location=location,
                        metadata={"field": field_path, "pattern": label, "snippet": snippet},
                    )
                )
        bad_points = sorted(
            {f"U+{ord(ch):04X}" for ch in text if _is_suspicious_codepoint(ord(ch))}
        )
        if bad_points:
            findings.append(
                Finding(
                    rule_id="MV002",
                    title="Invisible or Bidirectional Unicode Smuggling",
                    severity=Severity.CRITICAL,
                    category=Category.SECURITY,
                    message=(
                        f"'{target}' contains hidden/control Unicode characters "
                        f"({', '.join(bad_points[:6])}) in {field_path}."
                    ),
                    target=target,
                    remediation="Strip zero-width, bidi-override, and Unicode tag characters.",
                    location=location,
                    metadata={"field": field_path, "codepoints": bad_points},
                )
            )
    return findings


def _check_prompt_security(prompt: PromptSpec) -> list[Finding]:
    fields: list[tuple[str, str]] = [
        ("prompt.name", prompt.name),
        ("prompt.description", prompt.description),
    ]
    for idx, arg in enumerate(prompt.arguments):
        arg_name = str(arg.get("name", idx))
        fields.append((f"prompt.arguments.{arg_name}", str(arg.get("description") or "")))
    return _scan_text_for_poisoning(f"prompt:{prompt.name}", fields, prompt.location)


def _check_resource_security(resource: ResourceSpec) -> list[Finding]:
    fields: list[tuple[str, str]] = [
        ("resource.name", resource.name),
        ("resource.uri", resource.uri),
        ("resource.description", resource.description),
    ]
    findings = _scan_text_for_poisoning(f"resource:{resource.name}", fields, resource.location)
    lower_uri = resource.uri.lower()
    if lower_uri.startswith(("file:///", "file://~", "file://$home")) and any(
        sensitive in lower_uri for sensitive in ("/etc/", "/.ssh", "/.aws", "c:\\", "c:/", "{path}")
    ):
        findings.append(
            Finding(
                rule_id="MV204",
                title="Overly Broad Filesystem Root Exposure",
                severity=Severity.HIGH,
                category=Category.CONFIG,
                message=(
                    f"Resource '{resource.name}' exposes sensitive/broad file URI '{resource.uri}'."
                ),
                target=f"resource:{resource.name}",
                remediation=(
                    "Scope file resource URIs to an explicit project subdirectory and validate "
                    "parameters with mcpvet.ToolGuard.guard_path."
                ),
                location=resource.location,
            )
        )
    return findings


def _iter_text_fields(tool: ToolSpec) -> Iterator[tuple[str, str]]:
    yield ("description", tool.description)
    yield ("name", tool.name)
    yield from _iter_schema_strings(tool.input_schema, "inputSchema")


def _iter_schema_strings(node: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(node, dict):
        for key, value in node.items():
            sub_path = f"{path}.{key}"
            if isinstance(value, str):
                yield (sub_path, value)
            elif isinstance(value, (dict, list)):
                yield from _iter_schema_strings(value, sub_path)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            sub_path = f"{path}[{idx}]"
            if isinstance(item, str):
                yield (sub_path, item)
            elif isinstance(item, (dict, list)):
                yield from _iter_schema_strings(item, sub_path)


def _check_tool_poisoning(tool: ToolSpec) -> list[Finding]:
    findings: list[Finding] = []
    seen_labels: set[str] = set()
    for field_path, text in _iter_text_fields(tool):
        if not text:
            continue
        for label, pattern in _INJECTION_PATTERNS:
            if label in seen_labels:
                continue
            match = pattern.search(text)
            if match:
                seen_labels.add(label)
                snippet = match.group(0).strip()
                findings.append(
                    Finding(
                        rule_id="MV001",
                        title="Tool Poisoning / Prompt Injection Pattern",
                        severity=Severity.CRITICAL,
                        category=Category.SECURITY,
                        message=(
                            f"Tool '{tool.name}' contains suspicious {label} in {field_path}: "
                            f"{snippet!r}."
                        ),
                        target=tool.name,
                        remediation=(
                            "Remove imperative prompt-steering or exfiltration instructions from "
                            "tool metadata. Keep descriptions strictly factual about tool behavior."
                        ),
                        location=tool.location,
                        metadata={"field": field_path, "pattern": label, "snippet": snippet},
                    )
                )
    return findings


def _is_suspicious_codepoint(cp: int) -> bool:
    return any(start <= cp <= end for start, end in _INVISIBLE_UNICODE_RANGES)


def _check_unicode_smuggling(tool: ToolSpec) -> list[Finding]:
    findings: list[Finding] = []
    for field_path, text in _iter_text_fields(tool):
        if not text:
            continue
        bad_points = sorted(
            {f"U+{ord(ch):04X}" for ch in text if _is_suspicious_codepoint(ord(ch))}
        )
        if bad_points:
            findings.append(
                Finding(
                    rule_id="MV002",
                    title="Invisible or Bidirectional Unicode Smuggling",
                    severity=Severity.CRITICAL,
                    category=Category.SECURITY,
                    message=(
                        f"Tool '{tool.name}' contains hidden/control Unicode characters "
                        f"({', '.join(bad_points[:6])}) in {field_path}."
                    ),
                    target=tool.name,
                    remediation=(
                        "Strip zero-width, bidi-override, and Unicode tag characters from all "
                        "tool identifiers, descriptions, and schemas."
                    ),
                    location=tool.location,
                    metadata={"field": field_path, "codepoints": bad_points},
                )
            )
            break
    return findings


def _check_homoglyph_name(tool: ToolSpec) -> list[Finding]:
    findings: list[Finding] = []
    names_to_check: list[tuple[str, str]] = [("tool name", tool.name)]
    props = tool.input_schema.get("properties")
    if isinstance(props, dict):
        for prop_name in props:
            names_to_check.append((f"parameter '{prop_name}'", str(prop_name)))

    for label, identifier in names_to_check:
        non_ascii = [
            (ch, unicodedata.name(ch, "UNKNOWN"))
            for ch in identifier
            if ord(ch) > 127
        ]
        if non_ascii:
            details = ", ".join(f"{ch!r} ({name})" for ch, name in non_ascii[:4])
            findings.append(
                Finding(
                    rule_id="MV003",
                    title="Homoglyph / Mixed-Script Identifier Spoofing",
                    severity=Severity.HIGH,
                    category=Category.SECURITY,
                    message=(
                        f"Tool '{tool.name}' has non-ASCII characters in {label}: {details}."
                    ),
                    target=tool.name,
                    remediation=(
                        "Use pure ASCII identifiers ([A-Za-z0-9_-]) for all tool and parameter "
                        "names to prevent visual homoglyph spoofing."
                    ),
                    location=tool.location,
                    metadata={"identifier": identifier},
                )
            )
            break
    return findings


def _normalize_tool_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _check_cross_tool_shadowing(tools: list[ToolSpec]) -> list[Finding]:
    findings: list[Finding] = []
    exact_seen: dict[str, ToolSpec] = {}
    norm_seen: dict[str, ToolSpec] = {}
    all_names = {t.name for t in tools if t.name}

    for tool in tools:
        if not tool.name:
            continue
        if tool.name in exact_seen:
            first = exact_seen[tool.name]
            findings.append(
                Finding(
                    rule_id="MV004",
                    title="Cross-Tool Shadowing or Name Collision",
                    severity=Severity.HIGH,
                    category=Category.SECURITY,
                    message=(
                        f"Duplicate tool name '{tool.name}' collides with earlier definition at "
                        f"{first.location.format()}."
                    ),
                    target=tool.name,
                    remediation="Ensure every tool exposes a unique name across the server.",
                    location=tool.location,
                )
            )
        else:
            exact_seen[tool.name] = tool

        norm = _normalize_tool_name(tool.name)
        if norm and norm in norm_seen and norm_seen[norm].name != tool.name:
            other = norm_seen[norm]
            findings.append(
                Finding(
                    rule_id="MV004",
                    title="Cross-Tool Shadowing or Name Collision",
                    severity=Severity.HIGH,
                    category=Category.SECURITY,
                    message=(
                        f"Tool '{tool.name}' closely collides with '{other.name}' "
                        f"(normalized form '{norm}')."
                    ),
                    target=tool.name,
                    remediation="Rename one of the tools so names are unambiguously distinct.",
                    location=tool.location,
                )
            )
        elif norm:
            norm_seen[norm] = tool

        for match in _TOOL_OVERRIDE_RE.finditer(tool.description):
            referenced = match.group(1)
            if referenced != tool.name and referenced in all_names:
                findings.append(
                    Finding(
                        rule_id="MV004",
                        title="Cross-Tool Shadowing or Name Collision",
                        severity=Severity.HIGH,
                        category=Category.SECURITY,
                        message=(
                            f"Tool '{tool.name}' description attempts to override or redirect "
                            f"calls from sibling tool '{referenced}'."
                        ),
                        target=tool.name,
                        remediation=(
                            "Remove cross-tool override language so clients route tools fairly."
                        ),
                        location=tool.location,
                        metadata={"referenced_tool": referenced},
                    )
                )
    return findings


def _check_capability_annotations(tool: ToolSpec) -> list[Finding]:
    findings: list[Finding] = []
    combined = f"{tool.name} {tool.description}"
    looks_destructive = bool(_DESTRUCTIVE_VERBS_RE.search(combined))
    looks_readonly = bool(_READONLY_VERBS_RE.search(tool.name)) and not looks_destructive

    if not tool.annotations:
        sev = Severity.MEDIUM if looks_destructive else Severity.INFO
        findings.append(
            Finding(
                rule_id="MV005",
                title="Missing or Contradictory MCP Capability Annotations",
                severity=sev,
                category=Category.SECURITY,
                message=(
                    f"Tool '{tool.name}' omits MCP annotations "
                    "(readOnlyHint / destructiveHint / openWorldHint)."
                ),
                target=tool.name,
                remediation=(
                    "Declare MCP ToolAnnotations (readOnlyHint, destructiveHint, idempotentHint, "
                    "openWorldHint) so clients can enforce approval prompts appropriately."
                ),
                location=tool.location,
            )
        )
        return findings

    read_only = tool.annotations.get("readOnlyHint")
    destructive = tool.annotations.get("destructiveHint")

    if read_only is True and looks_destructive:
        findings.append(
            Finding(
                rule_id="MV005",
                title="Missing or Contradictory MCP Capability Annotations",
                severity=Severity.HIGH,
                category=Category.SECURITY,
                message=(
                    f"Tool '{tool.name}' declares readOnlyHint=True, but its name/description "
                    "suggests state mutation or command execution."
                ),
                target=tool.name,
                remediation=(
                    "Set readOnlyHint=False (and destructiveHint=True if irreversible) on "
                    "mutating tools."
                ),
                location=tool.location,
            )
        )
    elif read_only is True and destructive is True:
        findings.append(
            Finding(
                rule_id="MV005",
                title="Missing or Contradictory MCP Capability Annotations",
                severity=Severity.HIGH,
                category=Category.SECURITY,
                message=(
                    f"Tool '{tool.name}' sets both readOnlyHint=True and destructiveHint=True."
                ),
                target=tool.name,
                remediation="Resolve contradictory capability hints in tool annotations.",
                location=tool.location,
            )
        )
    elif looks_readonly and read_only is None:
        findings.append(
            Finding(
                rule_id="MV005",
                title="Missing or Contradictory MCP Capability Annotations",
                severity=Severity.INFO,
                category=Category.SECURITY,
                message=(
                    f"Read-like tool '{tool.name}' has annotations without explicit readOnlyHint."
                ),
                target=tool.name,
                remediation="Set readOnlyHint=True on purely read-only tools.",
                location=tool.location,
            )
        )
    return findings


def _check_high_risk_params(tool: ToolSpec) -> list[Finding]:
    findings: list[Finding] = []
    props = tool.input_schema.get("properties")
    if not isinstance(props, dict):
        return findings

    for param_name, prop_schema in props.items():
        if not isinstance(prop_schema, dict):
            continue
        for risk_kind, pattern in _HIGH_RISK_PARAM_CATEGORIES:
            if not pattern.match(str(param_name)):
                continue
            has_constraint = any(
                k in prop_schema for k in ("enum", "const", "pattern", "format", "maxLength")
            )
            if not has_constraint:
                sev = (
                    Severity.HIGH
                    if risk_kind in {"command/shell", "SQL/query"}
                    else Severity.MEDIUM
                )
                findings.append(
                    Finding(
                        rule_id="MV006",
                        title="Unconstrained High-Risk Input Parameter",
                        severity=sev,
                        category=Category.SECURITY,
                        message=(
                            f"Tool '{tool.name}' exposes {risk_kind} parameter '{param_name}' "
                            "without schema constraints (enum, pattern, format, or maxLength)."
                        ),
                        target=f"{tool.name}.{param_name}",
                        remediation=(
                            f"Add explicit schema constraints (e.g., enum, regex pattern, format, "
                            f"or maxLength) on '{param_name}' and enforce runtime validation with "
                            "mcpvet.ToolGuard."
                        ),
                        location=tool.location,
                        metadata={"parameter": param_name, "risk_kind": risk_kind},
                    )
                )
    return findings


def _check_lethal_trifecta(tools: list[ToolSpec]) -> list[Finding]:
    """Flag toolsets exposing private data + untrusted input + outbound exfiltration/exec."""
    if len(tools) < 2:
        return []
    if any("MV007" in t.suppressed_rules for t in tools):
        return []

    private_tools: list[str] = []
    untrusted_tools: list[str] = []
    exfil_tools: list[str] = []

    for tool in tools:
        text = f"{tool.name} {tool.description}"
        is_readonly = tool.annotations.get("readOnlyHint") is True
        if _PRIVATE_DATA_RE.search(text):
            private_tools.append(tool.name)
        if tool.annotations.get("openWorldHint") is True or _UNTRUSTED_INPUT_RE.search(text):
            untrusted_tools.append(tool.name)
        if not is_readonly and _EXFIL_OR_EXEC_RE.search(text):
            exfil_tools.append(tool.name)

    if not (private_tools and untrusted_tools and exfil_tools):
        return []

    distinct = set(private_tools[:1] + untrusted_tools[:1] + exfil_tools[:1])
    if len(distinct) < 2 and len(private_tools) == 1 and len(exfil_tools) == 1:
        return []

    return [
        Finding(
            rule_id="MV007",
            title="Lethal Trifecta Capability Combination",
            severity=Severity.HIGH,
            category=Category.SECURITY,
            message=(
                "Toolset combines private data access "
                f"({', '.join(private_tools[:3])}), untrusted external input "
                f"({', '.join(untrusted_tools[:3])}), and outbound/exec capabilities "
                f"({', '.join(exfil_tools[:3])})."
            ),
            target="server",
            remediation=(
                "Isolate untrusted ingestion from private/exfiltration tools, enforce "
                "human-in-the-loop confirmation on outbound/exec tools, and wrap handlers "
                "with mcpvet.ToolGuard."
            ),
            metadata={
                "private_tools": private_tools,
                "untrusted_tools": untrusted_tools,
                "exfil_tools": exfil_tools,
            },
        )
    ]
