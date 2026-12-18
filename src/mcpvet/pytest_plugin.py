"""Pytest plugin and assertion helpers for validating MCP servers in CI tests."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from mcpvet.engine import audit_object
from mcpvet.models import AuditReport, PolicyConfig, Severity
from mcpvet.reporters import format_terminal


def assert_mcp_clean(
    source: Any,
    *,
    fail_on: Severity = Severity.HIGH,
    policy: PolicyConfig | None = None,
) -> AuditReport:
    """Audit a FastMCP app, manifest dict, or tool callables and assert no failing findings."""
    report = audit_object(source, policy=policy)
    if not report.passed(fail_on):
        raise AssertionError(
            f"mcpvet check failed (threshold={fail_on.value}):\n"
            + format_terminal(report, color=False)
        )
    return report


try:
    import pytest
except ImportError:  # pragma: no cover - optional when pytest isn't installed
    pytest = None  # type: ignore[assignment]


if pytest is not None:

    @pytest.fixture
    def mcpvet_assert_clean() -> Callable[..., AuditReport]:
        """Fixture returning ``assert_mcp_clean`` for concise MCP contract tests."""
        return assert_mcp_clean
