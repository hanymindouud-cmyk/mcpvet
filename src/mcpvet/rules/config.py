"""MCP client configuration hygiene rules (MV201-MV205)."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from mcpvet.models import Category, ConfigEntry, Finding, PolicyConfig, Severity

_SECRET_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_-]{12,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    (
        "GitHub token",
        re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
    ),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{12,}")),
    ("JWT token", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("Private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?:api[_-]?key|token|secret|password|passwd|auth|bearer|credential)",
    re.I,
)
_ENV_REF_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$")
_PINNED_PKG_RE = re.compile(r"^(?:@[^/]+/)?[^@=]+@(?:v?\d+\.\d+|[0-9a-f]{7,40})|.+==\d+")
_BROAD_ROOT_VALUES = frozenset({"/", "\\", "c:\\", "c:/", "~", "$home", "${home}"})
_SHELL_NAMES = frozenset({"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"})


def check_config_rules(configs: list[ConfigEntry], policy: PolicyConfig) -> list[Finding]:
    """Run all MV201-MV205 checks over configured MCP server entries."""
    findings: list[Finding] = []
    for cfg in configs:
        cfg_findings: list[Finding] = []
        cfg_findings.extend(_check_hardcoded_secrets(cfg))
        cfg_findings.extend(_check_unpinned_runner(cfg))
        cfg_findings.extend(_check_network_exposure(cfg))
        cfg_findings.extend(_check_broad_filesystem(cfg))
        cfg_findings.extend(_check_shell_wrapper(cfg))
        findings.extend(f for f in cfg_findings if f.rule_id not in cfg.suppressed_rules)
    return [f for f in findings if f.rule_id not in policy.disabled_rules]


def _is_placeholder(value: str) -> bool:
    stripped = value.strip()
    if not stripped or _ENV_REF_RE.match(stripped):
        return True
    lower = stripped.lower()
    return any(
        marker in lower
        for marker in ("your_", "replace_me", "changeme", "example", "<your", "${input:")
    )


def _check_hardcoded_secrets(cfg: ConfigEntry) -> list[Finding]:
    findings: list[Finding] = []
    candidates: list[tuple[str, str]] = [
        *(("env", f"{k}={v}") for k, v in cfg.env.items()),
        *(("headers", f"{k}: {v}") for k, v in cfg.headers.items()),
        *(("args", a) for a in cfg.args),
    ]

    for source_field, raw_text in candidates:
        for label, pattern in _SECRET_VALUE_PATTERNS:
            if pattern.search(raw_text):
                findings.append(
                    Finding(
                        rule_id="MV201",
                        title="Hardcoded Credential in MCP Config",
                        severity=Severity.CRITICAL,
                        category=Category.CONFIG,
                        message=(
                            f"MCP server '{cfg.name}' appears to contain a literal {label} "
                            f"in {source_field}."
                        ),
                        target=cfg.name,
                        remediation=(
                            "Replace literal secrets with environment variable placeholders "
                            "(e.g., ${API_KEY}) and rotate any committed credentials."
                        ),
                        location=cfg.location,
                        metadata={"field": source_field, "secret_type": label},
                    )
                )
                return findings

    for key, val in {**cfg.env, **cfg.headers}.items():
        if _SENSITIVE_KEY_RE.search(key) and not _is_placeholder(val):
            findings.append(
                Finding(
                    rule_id="MV201",
                    title="Hardcoded Credential in MCP Config",
                    severity=Severity.CRITICAL,
                    category=Category.CONFIG,
                    message=(
                        f"MCP server '{cfg.name}' stores a non-placeholder value for sensitive "
                        f"key '{key}'."
                    ),
                    target=cfg.name,
                    remediation=(
                        f"Reference an external secret via '${{{key}}}' instead of hardcoding "
                        "credentials in JSON."
                    ),
                    location=cfg.location,
                    metadata={"key": key},
                )
            )
            break
    return findings


def _check_unpinned_runner(cfg: ConfigEntry) -> list[Finding]:
    if not cfg.command:
        return []
    cmd_base = cfg.command.replace("\\", "/").split("/")[-1].lower()
    if cmd_base not in {"npx", "npx.cmd", "bunx", "uvx", "pipx"}:
        return []

    pkg_arg: str | None = None
    for arg in cfg.args:
        if arg.startswith("-"):
            continue
        pkg_arg = arg
        break

    if pkg_arg and not _PINNED_PKG_RE.match(pkg_arg):
        return [
            Finding(
                rule_id="MV202",
                title="Unpinned Package Runner in MCP Config",
                severity=Severity.HIGH,
                category=Category.CONFIG,
                message=(
                    f"MCP server '{cfg.name}' launches '{cmd_base} {pkg_arg}' without a "
                    "pinned package version."
                ),
                target=cfg.name,
                remediation=(
                    f"Pin an explicit version (e.g., '{pkg_arg}@1.2.3' or '==1.2.3') to prevent "
                    "supply-chain drift on auto-install."
                ),
                location=cfg.location,
                metadata={"command": cmd_base, "package": pkg_arg},
            )
        ]
    return []


def _check_network_exposure(cfg: ConfigEntry) -> list[Finding]:
    findings: list[Finding] = []
    if cfg.url:
        parsed = urlparse(cfg.url)
        host = (parsed.hostname or "").lower()
        is_local = host in {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme == "http" and not is_local:
            findings.append(
                Finding(
                    rule_id="MV203",
                    title="Insecure Network Exposure in MCP Config",
                    severity=Severity.CRITICAL,
                    category=Category.CONFIG,
                    message=(
                        f"MCP server '{cfg.name}' uses unencrypted HTTP URL '{cfg.url}' "
                        "to a non-localhost endpoint."
                    ),
                    target=cfg.name,
                    remediation="Use https:// for all remote MCP endpoints.",
                    location=cfg.location,
                )
            )

    joined_args = " ".join(cfg.args)
    if "0.0.0.0" in joined_args:
        has_auth = any(
            "auth" in k.lower() or "token" in k.lower() for k in (*cfg.env, *cfg.headers)
        )
        if not has_auth:
            findings.append(
                Finding(
                    rule_id="MV203",
                    title="Insecure Network Exposure in MCP Config",
                    severity=Severity.CRITICAL,
                    category=Category.CONFIG,
                    message=(
                        f"MCP server '{cfg.name}' binds to 0.0.0.0 without visible "
                        "authentication configuration."
                    ),
                    target=cfg.name,
                    remediation=(
                        "Bind to 127.0.0.1 for local servers or enforce bearer authentication."
                    ),
                    location=cfg.location,
                )
            )
    return findings


def _check_broad_filesystem(cfg: ConfigEntry) -> list[Finding]:
    for arg in cfg.args:
        normalized = arg.strip().lower()
        if normalized in _BROAD_ROOT_VALUES:
            return [
                Finding(
                    rule_id="MV204",
                    title="Overly Broad Filesystem Root Exposure",
                    severity=Severity.HIGH,
                    category=Category.CONFIG,
                    message=(
                        f"MCP server '{cfg.name}' exposes overly broad root path {arg!r} in args."
                    ),
                    target=cfg.name,
                    remediation=(
                        "Restrict filesystem access to a narrow project directory instead of "
                        "filesystem root or home directory."
                    ),
                    location=cfg.location,
                    metadata={"arg": arg},
                )
            ]
    return []


def _check_shell_wrapper(cfg: ConfigEntry) -> list[Finding]:
    if not cfg.command:
        return []
    cmd_base = cfg.command.replace("\\", "/").split("/")[-1].lower()
    if cmd_base in _SHELL_NAMES and any(flag in cfg.args for flag in ("-c", "/c", "-Command")):
        return [
            Finding(
                rule_id="MV205",
                title="Shell Wrapper Execution in MCP Config",
                severity=Severity.HIGH,
                category=Category.CONFIG,
                message=(
                    f"MCP server '{cfg.name}' invokes a shell interpreter ({cmd_base}) "
                    "to launch the server."
                ),
                target=cfg.name,
                remediation=(
                    "Invoke the target executable directly in 'command' and pass discrete "
                    "'args' instead of wrapping with sh -c / cmd /c."
                ),
                location=cfg.location,
            )
        ]
    return []
