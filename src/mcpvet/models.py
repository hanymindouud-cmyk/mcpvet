"""Core data models for mcpvet static analysis, budgeting, and reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity ordered from highest to lowest impact."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Return numeric priority rank (higher means more severe)."""
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }[self]

    @property
    def penalty(self) -> int:
        """Return score deduction weight for a finding of this severity."""
        return {
            Severity.CRITICAL: 25,
            Severity.HIGH: 15,
            Severity.MEDIUM: 7,
            Severity.LOW: 3,
            Severity.INFO: 0,
        }[self]

    @property
    def sarif_level(self) -> str:
        """Map severity to SARIF 2.1.0 result level."""
        return {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


class Category(str, Enum):
    """Rule domain category."""

    SECURITY = "security"
    SCHEMA = "schema"
    CONFIG = "config"
    BUDGET = "budget"


@dataclass(frozen=True, slots=True)
class SourceLocation:
    """Optional source file and line location for a tool or config entry."""

    file: str | None = None
    line: int | None = None
    column: int | None = None

    def format(self) -> str:
        """Format location as file:line[:col]."""
        if not self.file:
            return "<memory>"
        if self.line is None:
            return self.file
        if self.column is None:
            return f"{self.file}:{self.line}"
        return f"{self.file}:{self.line}:{self.column}"


@dataclass(slots=True)
class ToolSpec:
    """Normalized representation of an MCP or LLM function-calling tool."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] = field(default_factory=dict)
    location: SourceLocation = field(default_factory=SourceLocation)
    suppressed_rules: set[str] = field(default_factory=set)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ConfigEntry:
    """Normalized representation of a configured MCP server entry."""

    name: str
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    transport: str | None = None
    location: SourceLocation = field(default_factory=SourceLocation)
    suppressed_rules: set[str] = field(default_factory=set)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class PromptSpec:
    """Normalized representation of an MCP prompt template."""

    name: str
    description: str = ""
    arguments: list[dict[str, Any]] = field(default_factory=list)
    location: SourceLocation = field(default_factory=SourceLocation)
    suppressed_rules: set[str] = field(default_factory=set)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ResourceSpec:
    """Normalized representation of an MCP resource or URI template."""

    uri: str
    name: str = ""
    description: str = ""
    mime_type: str | None = None
    location: SourceLocation = field(default_factory=SourceLocation)
    suppressed_rules: set[str] = field(default_factory=set)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class AuditBundle:
    """Collection of tools, prompts, resources, and server configs from inspected targets."""

    tools: list[ToolSpec] = field(default_factory=list)
    configs: list[ConfigEntry] = field(default_factory=list)
    prompts: list[PromptSpec] = field(default_factory=list)
    resources: list[ResourceSpec] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    def extend(self, other: AuditBundle) -> None:
        """Merge another bundle into this one in-place."""
        self.tools.extend(other.tools)
        self.configs.extend(other.configs)
        self.prompts.extend(other.prompts)
        self.resources.extend(other.resources)
        for src in other.sources:
            if src not in self.sources:
                self.sources.append(src)


@dataclass(frozen=True, slots=True)
class Finding:
    """Single static analysis finding produced by a rule."""

    rule_id: str
    title: str
    severity: Severity
    category: Category
    message: str
    target: str
    remediation: str
    location: SourceLocation = field(default_factory=SourceLocation)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Return a stable, line-independent identifier for baseline matching."""
        file_part = (self.location.file or "").replace("\\", "/")
        return f"{self.rule_id}|{self.target}|{file_part}"

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category.value,
            "message": self.message,
            "target": self.target,
            "remediation": self.remediation,
            "location": {
                "file": self.location.file,
                "line": self.location.line,
                "column": self.location.column,
            },
            "metadata": self.metadata,
        }


@dataclass(frozen=True, slots=True)
class TokenUsage:
    """Token breakdown for a single tool definition."""

    tool_name: str
    total_tokens: int
    name_tokens: int
    description_tokens: int
    schema_tokens: int


@dataclass(frozen=True, slots=True)
class BudgetSummary:
    """Aggregate context-window token usage across all audited tools."""

    total_tokens: int
    tool_count: int
    avg_tokens_per_tool: float
    per_tool: list[TokenUsage]

    def top_offenders(self, limit: int = 5) -> list[TokenUsage]:
        """Return the highest-token tools sorted descending."""
        return sorted(self.per_tool, key=lambda item: item.total_tokens, reverse=True)[:limit]

    def to_dict(self) -> dict[str, Any]:
        """Serialize budget summary to JSON-compatible dictionary."""
        return {
            "total_tokens": self.total_tokens,
            "tool_count": self.tool_count,
            "avg_tokens_per_tool": round(self.avg_tokens_per_tool, 2),
            "per_tool": [
                {
                    "tool_name": item.tool_name,
                    "total_tokens": item.total_tokens,
                    "name_tokens": item.name_tokens,
                    "description_tokens": item.description_tokens,
                    "schema_tokens": item.schema_tokens,
                }
                for item in self.per_tool
            ],
        }


@dataclass(slots=True)
class PolicyConfig:
    """Configurable thresholds and suppression policy for an audit run."""

    max_tool_tokens: int = 450
    max_total_tokens: int = 6000
    max_enum_values: int = 25
    max_name_length: int = 64
    similarity_threshold: float = 0.86
    disabled_rules: set[str] = field(default_factory=set)
    fail_on: Severity = Severity.HIGH


@dataclass(slots=True)
class AuditReport:
    """Complete result of an mcpvet audit run."""

    findings: list[Finding]
    budget: BudgetSummary
    score: int
    grade: str
    sources: list[str]
    tool_count: int
    config_count: int
    prompt_count: int = 0
    resource_count: int = 0

    def count_by_severity(self) -> dict[str, int]:
        """Return finding counts keyed by severity value."""
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def passed(self, fail_on: Severity = Severity.HIGH) -> bool:
        """Return True if no findings meet or exceed ``fail_on`` severity."""
        return not any(f.severity >= fail_on for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete report to a JSON-compatible dictionary."""
        return {
            "score": self.score,
            "grade": self.grade,
            "tool_count": self.tool_count,
            "config_count": self.config_count,
            "prompt_count": self.prompt_count,
            "resource_count": self.resource_count,
            "sources": self.sources,
            "counts": self.count_by_severity(),
            "budget": self.budget.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }
