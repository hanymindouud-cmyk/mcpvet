"""mcpvet: Static analyzer, schema linter, budget auditor, and runtime guard for MCP tools."""

from __future__ import annotations

__version__ = "0.1.0"

from mcpvet.doctor import DiscoveredConfig, discover_client_configs, run_doctor
from mcpvet.engine import (
    audit_bundle,
    audit_object,
    audit_paths,
    compute_score,
    filter_baseline,
    load_baseline,
    save_baseline,
)
from mcpvet.fixer import FixResult, fix_file, fix_paths
from mcpvet.loaders import load_from_objects, load_json_file, load_python_ast, load_targets
from mcpvet.models import (
    AuditBundle,
    AuditReport,
    BudgetSummary,
    Category,
    ConfigEntry,
    Finding,
    PolicyConfig,
    PromptSpec,
    ResourceSpec,
    Severity,
    SourceLocation,
    TokenUsage,
    ToolSpec,
)
from mcpvet.prober import ProbeError, probe_http, probe_stdio
from mcpvet.reporters import (
    format_html,
    format_json,
    format_markdown,
    format_sarif,
    format_terminal,
)
from mcpvet.rules import RULE_CATALOG, RuleMeta, list_rules
from mcpvet.runtime import ToolGuard, ToolGuardError, guard_tool
from mcpvet.tokens import (
    estimate_json_tokens,
    estimate_tokens,
    measure_tool_tokens,
    summarize_budget,
)

__all__ = [
    "RULE_CATALOG",
    "AuditBundle",
    "AuditReport",
    "BudgetSummary",
    "Category",
    "ConfigEntry",
    "DiscoveredConfig",
    "Finding",
    "FixResult",
    "PolicyConfig",
    "ProbeError",
    "PromptSpec",
    "ResourceSpec",
    "RuleMeta",
    "Severity",
    "SourceLocation",
    "TokenUsage",
    "ToolGuard",
    "ToolGuardError",
    "ToolSpec",
    "__version__",
    "audit_bundle",
    "audit_object",
    "audit_paths",
    "compute_score",
    "discover_client_configs",
    "estimate_json_tokens",
    "estimate_tokens",
    "filter_baseline",
    "fix_file",
    "fix_paths",
    "format_html",
    "format_json",
    "format_markdown",
    "format_sarif",
    "format_terminal",
    "guard_tool",
    "list_rules",
    "load_baseline",
    "load_from_objects",
    "load_json_file",
    "load_python_ast",
    "load_targets",
    "measure_tool_tokens",
    "probe_http",
    "probe_stdio",
    "run_doctor",
    "save_baseline",
    "summarize_budget",
]
