"""Local environment MCP configuration discovery and health auditing."""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from mcpvet.engine import audit_paths
from mcpvet.models import AuditReport, PolicyConfig


@dataclass(frozen=True, slots=True)
class DiscoveredConfig:
    """A discovered client MCP configuration file on the local system."""

    client: str
    path: Path


def default_client_config_candidates(
    *,
    home: Path | None = None,
    cwd: Path | None = None,
) -> list[DiscoveredConfig]:
    """Return candidate MCP configuration paths for popular local AI clients."""
    home_dir = home or Path.home()
    work_dir = cwd or Path.cwd()
    candidates: list[DiscoveredConfig] = [
        DiscoveredConfig("Project .mcp.json", work_dir / ".mcp.json"),
        DiscoveredConfig("VS Code MCP", work_dir / ".vscode" / "mcp.json"),
        DiscoveredConfig("Claude Code (~/.claude.json)", home_dir / ".claude.json"),
        DiscoveredConfig("Cursor", home_dir / ".cursor" / "mcp.json"),
        DiscoveredConfig(
            "Windsurf",
            home_dir / ".codeium" / "windsurf" / "mcp_config.json",
        ),
    ]

    appdata = os.environ.get("APPDATA") if home is None else None
    if appdata:
        candidates.append(
            DiscoveredConfig(
                "Claude Desktop (Windows)",
                Path(appdata) / "Claude" / "claude_desktop_config.json",
            )
        )
    candidates.extend(
        [
            DiscoveredConfig(
                "Claude Desktop (macOS)",
                home_dir
                / "Library"
                / "Application Support"
                / "Claude"
                / "claude_desktop_config.json",
            ),
            DiscoveredConfig(
                "Claude Desktop (Linux)",
                home_dir / ".config" / "Claude" / "claude_desktop_config.json",
            ),
        ]
    )
    return candidates


def discover_client_configs(
    *,
    home: Path | None = None,
    cwd: Path | None = None,
    extra_paths: Sequence[str | Path] = (),
) -> list[DiscoveredConfig]:
    """Return only existing MCP config files found on the machine."""
    seen: set[Path] = set()
    found: list[DiscoveredConfig] = []

    for candidate in default_client_config_candidates(home=home, cwd=cwd):
        resolved = candidate.path.resolve()
        if candidate.path.is_file() and resolved not in seen:
            seen.add(resolved)
            found.append(candidate)

    for raw in extra_paths:
        path = Path(raw)
        resolved = path.resolve()
        if path.is_file() and resolved not in seen:
            seen.add(resolved)
            found.append(DiscoveredConfig("Custom", path))

    return found


def run_doctor(
    *,
    home: Path | None = None,
    cwd: Path | None = None,
    extra_paths: Sequence[str | Path] = (),
    policy: PolicyConfig | None = None,
) -> tuple[list[DiscoveredConfig], AuditReport | None]:
    """Discover local MCP configs and audit all found files together."""
    discovered = discover_client_configs(home=home, cwd=cwd, extra_paths=extra_paths)
    if not discovered:
        return [], None
    report = audit_paths([item.path for item in discovered], policy=policy)
    return discovered, report
