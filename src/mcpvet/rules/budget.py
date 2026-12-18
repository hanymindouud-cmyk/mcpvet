"""Context-window token budget and overlap rules (MV301-MV303)."""

from __future__ import annotations

import re
from difflib import SequenceMatcher

from mcpvet.models import (
    BudgetSummary,
    Category,
    Finding,
    PolicyConfig,
    Severity,
    SourceLocation,
    ToolSpec,
)

_WORD_RE = re.compile(r"[a-z0-9]{2,}")


def check_budget_rules(
    tools: list[ToolSpec],
    budget: BudgetSummary,
    policy: PolicyConfig,
) -> list[Finding]:
    """Run MV301-MV303 context-window budget and tool-overlap checks."""
    findings: list[Finding] = []
    tool_by_name = {t.name: t for t in tools}

    for usage in budget.per_tool:
        if usage.total_tokens > policy.max_tool_tokens:
            tool = tool_by_name.get(usage.tool_name)
            if tool is not None and "MV301" in tool.suppressed_rules:
                continue
            findings.append(
                Finding(
                    rule_id="MV301",
                    title="Single-Tool Context Token Bloat",
                    severity=Severity.MEDIUM,
                    category=Category.BUDGET,
                    message=(
                        f"Tool '{usage.tool_name}' consumes ~{usage.total_tokens} prompt tokens "
                        f"(limit: {policy.max_tool_tokens}; desc={usage.description_tokens}, "
                        f"schema={usage.schema_tokens})."
                    ),
                    target=usage.tool_name,
                    remediation=(
                        "Trim verbose prose, repetitive parameter notes, or large inline enums "
                        "to reduce per-turn context overhead."
                    ),
                    location=tool.location if tool else SourceLocation(),
                    metadata={"tokens": usage.total_tokens, "limit": policy.max_tool_tokens},
                )
            )

    if budget.total_tokens > policy.max_total_tokens:
        top = ", ".join(f"{u.tool_name} ({u.total_tokens})" for u in budget.top_offenders(3))
        findings.append(
            Finding(
                rule_id="MV302",
                title="Total Manifest Context Budget Exceeded",
                severity=Severity.HIGH,
                category=Category.BUDGET,
                message=(
                    f"Combined toolset consumes ~{budget.total_tokens} tokens across "
                    f"{budget.tool_count} tools (limit: {policy.max_total_tokens}). "
                    f"Top offenders: {top}."
                ),
                target="manifest",
                remediation=(
                    "Consolidate overlapping tools, shorten descriptions, or split rarely used "
                    "tools into separate focused MCP servers."
                ),
                metadata={
                    "total_tokens": budget.total_tokens,
                    "limit": policy.max_total_tokens,
                },
            )
        )

    findings.extend(_check_overlapping_descriptions(tools, policy))
    return [f for f in findings if f.rule_id not in policy.disabled_rules]


def _check_overlapping_descriptions(
    tools: list[ToolSpec],
    policy: PolicyConfig,
) -> list[Finding]:
    findings: list[Finding] = []
    described = [t for t in tools if len(t.description.strip()) >= 20]

    for idx in range(len(described)):
        left = described[idx]
        left_norm = " ".join(_WORD_RE.findall(left.description.lower()))
        left_words = set(left_norm.split())
        if not left_words:
            continue

        for right in described[idx + 1 :]:
            if left.name == right.name:
                continue
            right_norm = " ".join(_WORD_RE.findall(right.description.lower()))
            right_words = set(right_norm.split())
            if not right_words:
                continue

            jaccard = len(left_words & right_words) / len(left_words | right_words)
            if jaccard < 0.55:
                continue
            seq_ratio = SequenceMatcher(None, left_norm, right_norm).ratio()
            score = (jaccard + seq_ratio) / 2.0
            if score >= policy.similarity_threshold:
                findings.append(
                    Finding(
                        rule_id="MV303",
                        title="Ambiguous or Overlapping Tool Definitions",
                        severity=Severity.MEDIUM,
                        category=Category.BUDGET,
                        message=(
                            f"Tools '{left.name}' and '{right.name}' have highly overlapping "
                            f"descriptions (similarity={score:.2f}), which increases tool-routing "
                            "ambiguity and wastes context tokens."
                        ),
                        target=f"{left.name} <-> {right.name}",
                        remediation=(
                            "Differentiate each tool's scope explicitly in its description or "
                            "merge redundant tools."
                        ),
                        location=right.location,
                        metadata={"similarity": round(score, 3), "peer": left.name},
                    )
                )
    return findings
