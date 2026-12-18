"""Output formatters for terminal, JSON, Markdown, and SARIF 2.1.0."""

from __future__ import annotations

import html
import json
from typing import Any

from mcpvet import __version__
from mcpvet.models import AuditReport, Severity
from mcpvet.rules import RULE_CATALOG

_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    Severity.CRITICAL.value: "\033[91m",
    Severity.HIGH.value: "\033[31m",
    Severity.MEDIUM.value: "\033[33m",
    Severity.LOW.value: "\033[36m",
    Severity.INFO.value: "\033[90m",
}


def format_terminal(report: AuditReport, *, color: bool = True) -> str:
    """Format an ``AuditReport`` for human-readable terminal output."""

    def paint(text: str, key: str) -> str:
        if not color:
            return text
        return f"{_ANSI.get(key, '')}{text}{_ANSI['reset']}"

    lines: list[str] = []
    header = (
        f"mcpvet v{__version__}  |  Score: {report.score}/100 ({report.grade})  |  "
        f"Tools: {report.tool_count}  Configs: {report.config_count}  "
        f"Prompts: {report.prompt_count}  Resources: {report.resource_count}  |  "
        f"Budget: ~{report.budget.total_tokens} tokens"
    )
    lines.append(paint(header, "bold"))
    lines.append("-" * min(100, len(header)))

    counts = report.count_by_severity()
    summary = "  ".join(
        f"{sev.upper()}: {counts[sev]}"
        for sev in ("critical", "high", "medium", "low", "info")
    )
    lines.append(summary)

    if not report.findings:
        lines.append("")
        lines.append("No issues found.")
    else:
        lines.append("")
        for finding in report.findings:
            tag = paint(f"[{finding.severity.value.upper():8s}]", finding.severity.value)
            loc = finding.location.format()
            lines.append(f"{tag} {finding.rule_id} ({finding.target}) @ {loc}")
            lines.append(f"           {finding.message}")
            lines.append(paint(f"           Fix: {finding.remediation}", "dim"))

    offenders = report.budget.top_offenders(limit=5)
    if offenders:
        lines.append("")
        lines.append(paint("Top Context-Token Tools:", "bold"))
        for usage in offenders:
            lines.append(
                f"  - {usage.tool_name}: ~{usage.total_tokens} tokens "
                f"(desc={usage.description_tokens}, schema={usage.schema_tokens})"
            )

    return "\n".join(lines)


def format_json(report: AuditReport, *, indent: int = 2) -> str:
    """Format an ``AuditReport`` as pretty JSON."""
    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False)


def format_markdown(report: AuditReport) -> str:
    """Format an ``AuditReport`` as a GitHub PR / summary Markdown report."""
    counts = report.count_by_severity()
    lines = [
        f"## mcpvet Audit Report — Score {report.score}/100 (Grade {report.grade})",
        "",
        (
            f"- **Tools audited:** {report.tool_count} | "
            f"**Configs audited:** {report.config_count} | "
            f"**Prompts:** {report.prompt_count} | "
            f"**Resources:** {report.resource_count} | "
            f"**Total context footprint:** ~{report.budget.total_tokens} tokens"
        ),
        (
            f"- **Findings:** {counts['critical']} critical, {counts['high']} high, "
            f"{counts['medium']} medium, {counts['low']} low, {counts['info']} info"
        ),
        "",
    ]
    if not report.findings:
        lines.append("All checks passed with zero findings.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severity | Rule | Target | Location | Message |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for finding in report.findings:
        msg = finding.message.replace("|", "\\|")
        target = finding.target.replace("|", "\\|")
        loc = finding.location.format().replace("|", "\\|")
        lines.append(
            f"| `{finding.severity.value}` | `{finding.rule_id}` | `{target}` | `{loc}` | {msg} |"
        )
    return "\n".join(lines)


def format_sarif(report: AuditReport) -> str:
    """Format an ``AuditReport`` as SARIF 2.1.0 for GitHub Code Scanning."""
    used_rules = {f.rule_id for f in report.findings}
    driver_rules: list[dict[str, Any]] = []
    for rule_id in sorted(used_rules):
        meta = RULE_CATALOG.get(rule_id)
        if meta is None:
            driver_rules.append({"id": rule_id, "name": rule_id})
        else:
            driver_rules.append(
                {
                    "id": meta.rule_id,
                    "name": meta.title,
                    "shortDescription": {"text": meta.title},
                    "fullDescription": {"text": meta.description},
                    "helpUri": meta.help_uri,
                    "properties": {
                        "category": meta.category.value,
                        "defaultSeverity": meta.default_severity.value,
                    },
                }
            )

    results: list[dict[str, Any]] = []
    for finding in report.findings:
        entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": finding.severity.sarif_level,
            "message": {"text": f"{finding.message} Remediation: {finding.remediation}"},
            "properties": {
                "severity": finding.severity.value,
                "category": finding.category.value,
                "target": finding.target,
            },
        }
        if finding.location.file and not finding.location.file.startswith("<"):
            region: dict[str, int] = {
                "startLine": finding.location.line or 1,
            }
            if finding.location.column:
                region["startColumn"] = finding.location.column
            entry["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.location.file.replace("\\", "/")},
                        "region": region,
                    }
                }
            ]
        results.append(entry)

    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcpvet",
                        "version": __version__,
                        "informationUri": "https://github.com/hanymindouud-cmyk/mcpvet",
                        "rules": driver_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


def format_html(report: AuditReport) -> str:
    """Format an ``AuditReport`` as a standalone self-contained HTML report."""
    counts = report.count_by_severity()
    grade_color = {
        "A": "#16a34a",
        "B": "#2563eb",
        "C": "#d97706",
        "D": "#ea580c",
        "F": "#dc2626",
    }.get(report.grade, "#475569")

    rows: list[str] = []
    for f in report.findings:
        sev = html.escape(f.severity.value)
        rows.append(
            "<tr>"
            f"<td><span class='badge sev-{sev}'>{sev.upper()}</span></td>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td><code>{html.escape(f.target)}</code></td>"
            f"<td><code>{html.escape(f.location.format())}</code></td>"
            f"<td>{html.escape(f.message)}<br><small>{html.escape(f.remediation)}</small></td>"
            "</tr>"
        )

    findings_block = (
        "<p class='clean'>All checks passed with zero findings.</p>"
        if not rows
        else (
            "<table><thead><tr><th>Severity</th><th>Rule</th><th>Target</th>"
            "<th>Location</th><th>Details</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )
    )

    budget_rows = "".join(
        "<tr>"
        f"<td><code>{html.escape(u.tool_name)}</code></td>"
        f"<td>{u.total_tokens}</td>"
        f"<td>{u.description_tokens}</td>"
        f"<td>{u.schema_tokens}</td>"
        "</tr>"
        for u in report.budget.top_offenders(limit=15)
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mcpvet Audit Report</title>
<style>
  body {{
    font-family: system-ui, -apple-system, sans-serif;
    margin: 2rem auto; max-width: 1120px; padding: 0 1rem;
    color: #0f172a; background: #f8fafc;
  }}
  .hero {{
    display: flex; flex-wrap: wrap; justify-content: space-between;
    align-items: center; background: #fff; border: 1px solid #e2e8f0;
    border-radius: 12px; padding: 1.25rem 1.5rem; margin-bottom: 1.25rem;
  }}
  .score {{ font-size: 2rem; font-weight: 800; color: {grade_color}; }}
  .stats {{ display: flex; gap: 1rem; flex-wrap: wrap; color: #475569; font-size: 0.95rem; }}
  .badge {{
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 0.75rem; font-weight: 700; color: #fff;
  }}
  .sev-critical {{ background: #b91c1c; }}
  .sev-high {{ background: #dc2626; }}
  .sev-medium {{ background: #d97706; }}
  .sev-low {{ background: #0284c7; }}
  .sev-info {{ background: #64748b; }}
  table {{
    width: 100%; border-collapse: collapse; background: #fff;
    border: 1px solid #e2e8f0; border-radius: 8px;
    overflow: hidden; margin-bottom: 1.5rem;
  }}
  th, td {{
    text-align: left; padding: 0.65rem 0.75rem;
    border-bottom: 1px solid #e2e8f0; vertical-align: top; font-size: 0.9rem;
  }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  small {{ color: #475569; }}
  .clean {{
    background: #dcfce7; color: #166534; padding: 1rem;
    border-radius: 8px; font-weight: 600;
  }}
</style>
</head>
<body>
  <div class="hero">
    <div>
      <h1 style="margin:0 0 0.25rem 0;">mcpvet Audit Report</h1>
      <div class="stats">
        <span>Tools: <strong>{report.tool_count}</strong></span>
        <span>Configs: <strong>{report.config_count}</strong></span>
        <span>Prompts: <strong>{report.prompt_count}</strong></span>
        <span>Resources: <strong>{report.resource_count}</strong></span>
        <span>Budget: <strong>~{report.budget.total_tokens} tokens</strong></span>
      </div>
    </div>
    <div class="score">{report.score}/100 ({html.escape(report.grade)})</div>
  </div>
  <div class="stats" style="margin-bottom:1rem;">
    <span>Critical: <strong>{counts['critical']}</strong></span>
    <span>High: <strong>{counts['high']}</strong></span>
    <span>Medium: <strong>{counts['medium']}</strong></span>
    <span>Low: <strong>{counts['low']}</strong></span>
    <span>Info: <strong>{counts['info']}</strong></span>
  </div>
  <h2>Findings</h2>
  {findings_block}
  <h2>Context Token Budget</h2>
  <table><thead><tr><th>Tool</th><th>Total</th><th>Description</th><th>Schema</th></tr></thead>
  <tbody>{budget_rows}</tbody></table>
</body>
</html>"""
