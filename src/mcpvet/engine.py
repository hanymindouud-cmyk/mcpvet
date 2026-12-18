"""Core audit orchestrator and scoring engine for mcpvet."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from mcpvet.loaders import load_from_objects, load_targets
from mcpvet.models import AuditBundle, AuditReport, Finding, PolicyConfig
from mcpvet.rules.budget import check_budget_rules
from mcpvet.rules.config import check_config_rules
from mcpvet.rules.schema import check_schema_rules
from mcpvet.rules.security import check_security_rules
from mcpvet.tokens import summarize_budget


def audit_bundle(bundle: AuditBundle, policy: PolicyConfig | None = None) -> AuditReport:
    """Run all mcpvet rules over an already-loaded ``AuditBundle``."""
    active_policy = policy or PolicyConfig()
    budget = summarize_budget(bundle.tools)

    findings: list[Finding] = []
    findings.extend(
        check_security_rules(
            bundle.tools,
            active_policy,
            prompts=bundle.prompts,
            resources=bundle.resources,
        )
    )
    findings.extend(check_schema_rules(bundle.tools, active_policy))
    findings.extend(check_config_rules(bundle.configs, active_policy))
    findings.extend(check_budget_rules(bundle.tools, budget, active_policy))

    findings.sort(
        key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.location.file or "")
    )
    score, grade = compute_score(findings)

    return AuditReport(
        findings=findings,
        budget=budget,
        score=score,
        grade=grade,
        sources=list(bundle.sources),
        tool_count=len(bundle.tools),
        config_count=len(bundle.configs),
        prompt_count=len(bundle.prompts),
        resource_count=len(bundle.resources),
    )


def audit_paths(
    targets: Sequence[str | Path],
    policy: PolicyConfig | None = None,
) -> AuditReport:
    """Load one or more files/directories and run a full mcpvet audit."""
    bundle = load_targets(targets)
    return audit_bundle(bundle, policy=policy)


def audit_object(source: Any, policy: PolicyConfig | None = None) -> AuditReport:
    """Inspect a live FastMCP app, dict manifest, or list of Python tool callables."""
    bundle = load_from_objects(source)
    return audit_bundle(bundle, policy=policy)


def compute_score(findings: list[Finding]) -> tuple[int, str]:
    """Compute a 0-100 health score and letter grade from findings."""
    total_penalty = sum(f.severity.penalty for f in findings)
    score = max(0, 100 - total_penalty)
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def load_baseline(path: str | Path) -> set[str]:
    """Load finding fingerprints from a baseline JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("fingerprints"), list):
        return {str(item) for item in raw["fingerprints"]}
    if isinstance(raw, list):
        return {str(item) for item in raw}
    raise ValueError(f"Invalid baseline format in {path}")


def save_baseline(report: AuditReport, path: str | Path) -> None:
    """Write finding fingerprints from ``report`` to a baseline JSON file."""
    fingerprints = sorted({f.fingerprint for f in report.findings})
    payload = {
        "version": 1,
        "fingerprints": fingerprints,
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def filter_baseline(report: AuditReport, baseline: set[str]) -> AuditReport:
    """Return a copy of ``report`` excluding findings present in ``baseline``."""
    remaining = [f for f in report.findings if f.fingerprint not in baseline]
    score, grade = compute_score(remaining)
    return AuditReport(
        findings=remaining,
        budget=report.budget,
        score=score,
        grade=grade,
        sources=list(report.sources),
        tool_count=report.tool_count,
        config_count=report.config_count,
        prompt_count=report.prompt_count,
        resource_count=report.resource_count,
    )
