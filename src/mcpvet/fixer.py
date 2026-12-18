"""Safe, deterministic auto-remediation engine for common MCP issues."""

from __future__ import annotations

import difflib
import json
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcpvet.loaders import _IGNORED_DIRS, _looks_like_mcp_json

_INVISIBLE_CHAR_RE = re.compile(
    r"[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\U000E0000-\U000E007F]"
)
_LITERAL_SECRET_RE = re.compile(
    r"(?:sk-ant-[A-Za-z0-9_-]{12,}|"
    r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}|"
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"xox[baprs]-[A-Za-z0-9-]{12,}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
)


@dataclass(frozen=True, slots=True)
class FixResult:
    """Result of auto-fixing a single file."""

    file: str
    changes: list[str] = field(default_factory=list)
    diff: str = ""
    wrote: bool = False


def fix_paths(
    targets: Sequence[str | Path],
    *,
    write: bool = False,
) -> list[FixResult]:
    """Scan ``targets`` and apply safe deterministic fixes (dry-run unless ``write=True``)."""
    files: list[Path] = []
    for target in targets:
        path = Path(target)
        if not path.exists():
            raise FileNotFoundError(f"Target path does not exist: {path}")
        if path.is_dir():
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs if d not in _IGNORED_DIRS)
                for name in sorted(names):
                    candidate = Path(root) / name
                    if name.lower().endswith(".py") or (
                        name.lower().endswith(".json") and _looks_like_mcp_json(candidate)
                    ):
                        files.append(candidate)
        else:
            files.append(path)

    results: list[FixResult] = []
    for file_path in files:
        res = fix_file(file_path, write=write)
        if res.changes:
            results.append(res)
    return results


def fix_file(path: str | Path, *, write: bool = False) -> FixResult:
    """Apply safe fixes to a single Python or MCP JSON file."""
    file_path = Path(path)
    original = file_path.read_text(encoding="utf-8")
    updated = original
    changes: list[str] = []

    # 1. Strip hidden/invisible Unicode smuggling chars (MV002)
    stripped_unicode, count_unicode = _INVISIBLE_CHAR_RE.subn("", updated)
    if count_unicode > 0:
        updated = stripped_unicode
        changes.append(f"MV002: removed {count_unicode} invisible/bidi Unicode character(s)")

    # 2. Structural & credential fixes for JSON manifests and MCP configs
    if file_path.suffix.lower() == ".json":
        try:
            data = json.loads(updated)
        except json.JSONDecodeError:
            data = None

        if data is not None:
            json_changes: list[str] = []
            _fix_json_in_place(data, json_changes)
            if json_changes:
                updated = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
                changes.extend(json_changes)

    if not changes:
        return FixResult(file=str(file_path))

    diff_text = "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
        )
    )
    if write:
        file_path.write_text(updated, encoding="utf-8")

    return FixResult(
        file=str(file_path),
        changes=changes,
        diff=diff_text,
        wrote=write,
    )


def _fix_json_in_place(data: Any, changes: list[str]) -> None:
    if isinstance(data, list):
        for item in data:
            _fix_tool_dict(item, changes)
        return
    if not isinstance(data, dict):
        return

    if isinstance(data.get("result"), dict):
        _fix_json_in_place(data["result"], changes)

    if isinstance(data.get("tools"), list):
        for item in data["tools"]:
            _fix_tool_dict(item, changes)

    for key in ("mcpServers", "servers"):
        servers = data.get(key)
        if isinstance(servers, dict):
            for srv_name, cfg in servers.items():
                if isinstance(cfg, dict):
                    _fix_config_dict(str(srv_name), cfg, changes)

    if "name" in data and (
        "inputSchema" in data or "input_schema" in data or "parameters" in data
    ):
        _fix_tool_dict(data, changes)


def _fix_tool_dict(item: Any, changes: list[str]) -> None:
    if not isinstance(item, dict):
        return
    name = str(item.get("name") or "<tool>")
    desc = item.get("description")
    if isinstance(desc, str):
        cleaned_desc, n = _INVISIBLE_CHAR_RE.subn("", desc)
        if n > 0:
            item["description"] = cleaned_desc
            changes.append(
                f"MV002: removed {n} invisible/bidi Unicode character(s) from {name}.description"
            )
    for schema_key in ("inputSchema", "input_schema", "outputSchema", "output_schema"):
        schema = item.get(schema_key)
        if isinstance(schema, dict) and "type" not in schema and "properties" in schema:
            schema["type"] = "object"
            changes.append(f"MV102: added missing 'type': 'object' on {name}.{schema_key}")


def _fix_config_dict(server_name: str, cfg: dict[str, Any], changes: list[str]) -> None:
    env = cfg.get("env")
    if isinstance(env, dict):
        for key, val in list(env.items()):
            if isinstance(val, str) and _LITERAL_SECRET_RE.search(val):
                env_var = re.sub(r"[^A-Za-z0-9_]", "_", str(key).upper()) or "MCP_SECRET"
                env[key] = f"${{{env_var}}}"
                changes.append(
                    f"MV201: replaced hardcoded secret in {server_name}.env.{key} with "
                    f"${{{env_var}}} (rotate the exposed credential)"
                )

    headers = cfg.get("headers")
    if isinstance(headers, dict):
        for key, val in list(headers.items()):
            if isinstance(val, str) and _LITERAL_SECRET_RE.search(val):
                env_var = re.sub(r"[^A-Za-z0-9_]", "_", str(key).upper()) or "MCP_AUTH_TOKEN"
                prefix = "Bearer " if val.lower().startswith("bearer ") else ""
                headers[key] = f"{prefix}${{{env_var}}}"
                changes.append(
                    f"MV201: replaced hardcoded secret in {server_name}.headers.{key} with "
                    f"placeholder (rotate the exposed credential)"
                )
