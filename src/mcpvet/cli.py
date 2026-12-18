"""Command-line interface for mcpvet."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from mcpvet import __version__
from mcpvet.doctor import run_doctor
from mcpvet.engine import (
    audit_bundle,
    audit_paths,
    filter_baseline,
    load_baseline,
    save_baseline,
)
from mcpvet.fixer import fix_paths
from mcpvet.loaders import load_targets
from mcpvet.models import AuditReport, PolicyConfig, Severity
from mcpvet.prober import ProbeError, probe_http, probe_stdio
from mcpvet.reporters import (
    format_html,
    format_json,
    format_markdown,
    format_sarif,
    format_terminal,
)
from mcpvet.rules import list_rules
from mcpvet.tokens import summarize_budget


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level mcpvet argument parser."""
    parser = argparse.ArgumentParser(
        prog="mcpvet",
        description=(
            "Static security scanner, JSON Schema linter, context-budget auditor, "
            "and runtime guard for MCP servers and AI tools."
        ),
    )
    parser.add_argument("--version", action="version", version=f"mcpvet {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    check_p = subparsers.add_parser("check", help="Audit MCP Python files, manifests, or configs.")
    check_p.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Files or directories to scan (default: current directory).",
    )
    check_p.add_argument(
        "-f",
        "--format",
        choices=("terminal", "json", "markdown", "sarif", "html"),
        default="terminal",
        help="Output report format (default: terminal).",
    )
    check_p.add_argument("-o", "--output", help="Write formatted output to a file path.")
    check_p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info", "none"),
        default=None,
        help="Minimum severity that triggers non-zero exit code (default: high).",
    )
    check_p.add_argument(
        "--disable",
        action="append",
        default=[],
        help="Comma-separated rule IDs to suppress (e.g., MV005,MV105).",
    )
    check_p.add_argument("--max-tool-tokens", type=int, default=None)
    check_p.add_argument("--max-total-tokens", type=int, default=None)
    check_p.add_argument(
        "-c",
        "--config",
        default=None,
        help="Path to policy config JSON (defaults to .mcpvet.json if present).",
    )
    check_p.add_argument(
        "--baseline",
        default=None,
        help="Path to baseline JSON; suppress previously recorded findings.",
    )
    check_p.add_argument(
        "--write-baseline",
        default=None,
        help="Write current findings to a baseline JSON file.",
    )
    check_p.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")

    probe_p = subparsers.add_parser(
        "probe",
        help="Probe a live MCP server over stdio or HTTP and audit its tools/list output.",
    )
    probe_target = probe_p.add_mutually_exclusive_group(required=True)
    probe_target.add_argument("--stdio", help="Command to launch stdio MCP server.")
    probe_target.add_argument("--url", help="HTTP/HTTPS URL of Streamable MCP server.")
    probe_p.add_argument("--timeout", type=float, default=10.0)
    probe_p.add_argument(
        "--header",
        action="append",
        default=[],
        help="Optional HTTP header 'Key: Value' (repeatable).",
    )
    probe_p.add_argument(
        "-f",
        "--format",
        choices=("terminal", "json", "markdown", "sarif", "html"),
        default="terminal",
    )
    probe_p.add_argument("-o", "--output", help="Write formatted output to a file path.")
    probe_p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info", "none"),
        default=None,
    )
    probe_p.add_argument("--disable", action="append", default=[])
    probe_p.add_argument("--no-color", action="store_true")

    budget_p = subparsers.add_parser("budget", help="Show context-window token usage breakdown.")
    budget_p.add_argument("paths", nargs="*", default=["."])
    budget_p.add_argument("--json", action="store_true", dest="as_json")

    subparsers.add_parser("rules", help="List all built-in mcpvet rules and severities.")

    init_p = subparsers.add_parser("init", help="Create a starter .mcpvet.json policy file.")
    init_p.add_argument("-o", "--output", default=".mcpvet.json")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing config file.")

    fix_p = subparsers.add_parser(
        "fix",
        help="Preview or apply safe deterministic fixes (MV002, MV102, MV201).",
    )
    fix_p.add_argument("paths", nargs="*", default=["."])
    fix_p.add_argument("--write", action="store_true", help="Write changes to disk.")

    doctor_p = subparsers.add_parser(
        "doctor",
        help="Discover and audit local MCP client configs (Claude, Cursor, Windsurf, VS Code).",
    )
    doctor_p.add_argument("paths", nargs="*", default=[], help="Extra config paths to include.")
    doctor_p.add_argument(
        "-f",
        "--format",
        choices=("terminal", "json", "markdown", "sarif", "html"),
        default="terminal",
    )
    doctor_p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info", "none"),
        default=None,
    )
    doctor_p.add_argument("--no-color", action="store_true")

    return parser


def _load_policy(args: argparse.Namespace) -> tuple[PolicyConfig, Severity | None]:
    policy = PolicyConfig()
    config_path: Path | None = None
    if getattr(args, "config", None):
        config_path = Path(args.config)
    elif Path(".mcpvet.json").exists():
        config_path = Path(".mcpvet.json")

    if config_path is not None:
        raw: dict[str, Any] = json.loads(config_path.read_text(encoding="utf-8"))
        if "max_tool_tokens" in raw:
            policy.max_tool_tokens = int(raw["max_tool_tokens"])
        if "max_total_tokens" in raw:
            policy.max_total_tokens = int(raw["max_total_tokens"])
        if "max_enum_values" in raw:
            policy.max_enum_values = int(raw["max_enum_values"])
        if "max_name_length" in raw:
            policy.max_name_length = int(raw["max_name_length"])
        if "similarity_threshold" in raw:
            policy.similarity_threshold = float(raw["similarity_threshold"])
        if isinstance(raw.get("disabled_rules"), list):
            policy.disabled_rules.update(str(r).upper() for r in raw["disabled_rules"])
        if isinstance(raw.get("fail_on"), str) and raw["fail_on"].lower() != "none":
            policy.fail_on = Severity(raw["fail_on"].lower())

    for entry in getattr(args, "disable", []):
        for rule_id in str(entry).split(","):
            cleaned = rule_id.strip().upper()
            if cleaned:
                policy.disabled_rules.add(cleaned)

    if getattr(args, "max_tool_tokens", None) is not None:
        policy.max_tool_tokens = int(args.max_tool_tokens)
    if getattr(args, "max_total_tokens", None) is not None:
        policy.max_total_tokens = int(args.max_total_tokens)

    fail_on_arg = getattr(args, "fail_on", None)
    if fail_on_arg == "none":
        return policy, None
    if isinstance(fail_on_arg, str):
        sev = Severity(fail_on_arg)
        policy.fail_on = sev
        return policy, sev
    return policy, policy.fail_on


def _render_report(report: AuditReport, fmt: str, *, color: bool) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "markdown":
        return format_markdown(report)
    if fmt == "sarif":
        return format_sarif(report)
    if fmt == "html":
        return format_html(report)
    return format_terminal(report, color=color)


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        policy, fail_on = _load_policy(args)
        report = audit_paths(args.paths, policy=policy)
        if args.write_baseline:
            save_baseline(report, args.write_baseline)
        if args.baseline:
            baseline = load_baseline(args.baseline)
            report = filter_baseline(report, baseline)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"mcpvet error: {exc}", file=sys.stderr)
        return 2

    use_color = not args.no_color and sys.stdout.isatty() and args.output is None
    rendered = _render_report(report, args.format, color=use_color)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if fail_on is None:
        return 0
    return 0 if report.passed(fail_on) else 1


def _cmd_probe(args: argparse.Namespace) -> int:
    try:
        policy, fail_on = _load_policy(args)
        if args.stdio:
            bundle = probe_stdio(args.stdio, timeout=args.timeout)
        else:
            headers: dict[str, str] = {}
            for raw_hdr in args.header:
                if ":" not in raw_hdr:
                    raise ValueError(f"Invalid --header format (expected 'Key: Value'): {raw_hdr}")
                k, v = raw_hdr.split(":", 1)
                headers[k.strip()] = v.strip()
            bundle = probe_http(args.url, headers=headers or None, timeout=args.timeout)
        report = audit_bundle(bundle, policy=policy)
    except (ProbeError, FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"mcpvet error: {exc}", file=sys.stderr)
        return 2

    use_color = not args.no_color and sys.stdout.isatty() and args.output is None
    rendered = _render_report(report, args.format, color=use_color)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if fail_on is None:
        return 0
    return 0 if report.passed(fail_on) else 1


def _cmd_budget(args: argparse.Namespace) -> int:
    try:
        bundle = load_targets(args.paths)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"mcpvet error: {exc}", file=sys.stderr)
        return 2

    summary = summarize_budget(bundle.tools)
    if args.as_json:
        print(json.dumps(summary.to_dict(), indent=2))
        return 0

    print(
        f"Total tools: {summary.tool_count}  |  Total tokens: ~{summary.total_tokens}  |  "
        f"Avg/tool: {summary.avg_tokens_per_tool:.1f}"
    )
    if not summary.per_tool:
        print("No tools discovered.")
        return 0

    print(f"{'Tool':32s}  {'Total':>7s}  {'Desc':>7s}  {'Schema':>7s}")
    print("-" * 60)
    for item in summary.top_offenders(limit=len(summary.per_tool)):
        print(
            f"{item.tool_name[:32]:32s}  {item.total_tokens:7d}  "
            f"{item.description_tokens:7d}  {item.schema_tokens:7d}"
        )
    return 0


def _cmd_rules() -> int:
    for meta in list_rules():
        print(
            f"{meta.rule_id}  [{meta.default_severity.value:8s}]  ({meta.category.value:8s})  "
            f"{meta.title}"
        )
        print(f"       {meta.description}")
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.output)
    if target.exists() and not args.force:
        print(
            f"mcpvet error: {target} already exists (use --force to overwrite).",
            file=sys.stderr,
        )
        return 2

    starter = {
        "fail_on": "high",
        "max_tool_tokens": 450,
        "max_total_tokens": 6000,
        "max_enum_values": 25,
        "max_name_length": 64,
        "similarity_threshold": 0.86,
        "disabled_rules": [],
    }
    target.write_text(json.dumps(starter, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {target}")
    return 0


def _cmd_fix(args: argparse.Namespace) -> int:
    try:
        results = fix_paths(args.paths, write=bool(args.write))
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"mcpvet error: {exc}", file=sys.stderr)
        return 2

    if not results:
        print("No auto-fixable issues found.")
        return 0

    for res in results:
        status = "APPLIED" if res.wrote else "DRY-RUN"
        print(f"[{status}] {res.file}")
        for change in res.changes:
            print(f"  - {change}")
        if res.diff:
            print(res.diff.rstrip())
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    try:
        policy, fail_on = _load_policy(args)
        discovered, report = run_doctor(extra_paths=args.paths, policy=policy)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"mcpvet error: {exc}", file=sys.stderr)
        return 2

    if not discovered or report is None:
        print("No local MCP client configs discovered.")
        return 0

    if args.format == "terminal":
        print("Discovered MCP configurations:")
        for item in discovered:
            print(f"  - {item.client}: {item.path}")
        print("")

    use_color = not args.no_color and sys.stdout.isatty()
    print(_render_report(report, args.format, color=use_color))
    if fail_on is None:
        return 0
    return 0 if report.passed(fail_on) else 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "check":
        return _cmd_check(args)
    if args.command == "probe":
        return _cmd_probe(args)
    if args.command == "budget":
        return _cmd_budget(args)
    if args.command == "rules":
        return _cmd_rules()
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "fix":
        return _cmd_fix(args)
    if args.command == "doctor":
        return _cmd_doctor(args)
    return 2
