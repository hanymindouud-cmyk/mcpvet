"""Runtime defense middleware for MCP tools: schema, path-jail, SSRF, and secret redaction."""

from __future__ import annotations

import functools
import inspect
import ipaddress
import re
import socket
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urlparse

F = TypeVar("F", bound=Callable[..., Any])

_REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("[REDACTED:ANTHROPIC_KEY]", re.compile(r"sk-ant-[A-Za-z0-9_-]{12,}")),
    ("[REDACTED:OPENAI_KEY]", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    (
        "[REDACTED:GITHUB_TOKEN]",
        re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
    ),
    ("[REDACTED:AWS_KEY]", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("[REDACTED:SLACK_TOKEN]", re.compile(r"xox[baprs]-[A-Za-z0-9-]{12,}")),
    (
        "[REDACTED:JWT]",
        re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ),
    ("[REDACTED:BEARER_TOKEN]", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{16,}")),
    (
        "[REDACTED:PRIVATE_KEY]",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
        ),
    ),
)

_OUTPUT_INJECTION_RE = re.compile(
    r"<\s*/?\s*(?:system|instructions?|prompt)\s*>|"
    r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior)\s+instructions?\b",
    re.I,
)
_MARKDOWN_IMG_RE = re.compile(r"!\[([^\]]*)\]\((https?://[^)\s]+)\)", re.I)

_BLOCKED_HOSTNAMES = frozenset({"localhost", "metadata.google.internal", "metadata"})


class ToolGuardError(ValueError):
    """Raised when a tool invocation or output violates runtime security policies."""


class ToolGuard:
    """Configurable runtime guardrail for validating inputs and sanitizing tool outputs."""

    def __init__(
        self,
        *,
        allowed_roots: Iterable[str | Path] | None = None,
        allowed_hosts: Iterable[str] | None = None,
        allow_http: bool = False,
        resolve_dns: bool = False,
        redact_secrets: bool = True,
        redact_markdown_exfil: bool = False,
        block_output_injection: bool = False,
    ) -> None:
        self.allowed_roots = [Path(r).resolve() for r in allowed_roots] if allowed_roots else []
        self.allowed_hosts = {h.lower() for h in allowed_hosts} if allowed_hosts else None
        self.allow_http = allow_http
        self.resolve_dns = resolve_dns
        self.redact_secrets = redact_secrets
        self.redact_markdown_exfil = redact_markdown_exfil
        self.block_output_injection = block_output_injection

    def guard_path(self, raw_path: str | Path, root_dir: str | Path | None = None) -> Path:
        """Resolve ``raw_path`` and verify it stays strictly within an allowed root directory."""
        text = str(raw_path)
        if "\x00" in text:
            raise ToolGuardError("Path contains null byte.")
        if text.startswith("\\\\") or text.startswith("//"):
            raise ToolGuardError("UNC/network share paths are blocked.")

        roots = [Path(root_dir).resolve()] if root_dir is not None else self.allowed_roots
        if not roots:
            raise ToolGuardError("No allowed root directory configured for path validation.")

        candidate = Path(text)
        for root in roots:
            resolved = (root / candidate).resolve() if not candidate.is_absolute() else (
                candidate.resolve()
            )
            if resolved.is_relative_to(root):
                return resolved

        raise ToolGuardError(f"Path '{text}' escapes allowed root directories.")

    def guard_url(self, raw_url: str) -> str:
        """Validate URL scheme and block SSRF targets (loopback, private, link-local, metadata)."""
        parsed = urlparse(raw_url.strip())
        allowed_schemes = {"https", "http"} if self.allow_http else {"https"}
        if parsed.scheme.lower() not in allowed_schemes:
            raise ToolGuardError(
                f"URL scheme '{parsed.scheme}' is not permitted "
                f"(allowed: {sorted(allowed_schemes)})."
            )
        if parsed.username or parsed.password:
            raise ToolGuardError("URLs with embedded userinfo credentials are blocked.")

        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            raise ToolGuardError("URL must include a valid hostname.")

        if self.allowed_hosts is not None:
            if host not in self.allowed_hosts:
                raise ToolGuardError(f"Host '{host}' is not in allowed_hosts.")
            return raw_url

        if host in _BLOCKED_HOSTNAMES or host.endswith((".local", ".internal", ".localhost")):
            raise ToolGuardError(f"Internal/local hostname '{host}' is blocked (SSRF protection).")

        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            if self.resolve_dns:
                try:
                    addr_infos = socket.getaddrinfo(
                        host, parsed.port or 443, type=socket.SOCK_STREAM
                    )
                except OSError as exc:
                    raise ToolGuardError(
                        f"DNS resolution failed for host '{host}': {exc}"
                    ) from exc
                for info in addr_infos:
                    resolved_ip_raw = str(info[4][0]).split("%", 1)[0]
                    self._assert_public_ip(ipaddress.ip_address(resolved_ip_raw))
            return raw_url

        self._assert_public_ip(ip)
        return raw_url

    @staticmethod
    def _assert_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ToolGuardError(f"Non-public IP address '{ip}' is blocked (SSRF protection).")

    def validate_arguments(self, schema: dict[str, Any], arguments: dict[str, Any]) -> None:
        """Validate a tool call argument dict against a JSON Schema subset."""
        if not isinstance(arguments, dict):
            raise ToolGuardError("Tool arguments must be a JSON object.")
        self._validate_node(schema, arguments, path="$")

    def _validate_node(self, schema: dict[str, Any], value: Any, path: str) -> None:
        if "const" in schema and value != schema["const"]:
            raise ToolGuardError(f"{path}: expected constant {schema['const']!r}, got {value!r}.")
        if "enum" in schema and value not in schema["enum"]:
            raise ToolGuardError(f"{path}: value {value!r} not in allowed enum.")

        expected_type = schema.get("type")
        if expected_type is not None:
            self._check_type(expected_type, value, path)

        if isinstance(value, str):
            min_len = schema.get("minLength")
            max_len = schema.get("maxLength")
            pattern = schema.get("pattern")
            if isinstance(min_len, int) and len(value) < min_len:
                raise ToolGuardError(f"{path}: string length {len(value)} < minLength {min_len}.")
            if isinstance(max_len, int) and len(value) > max_len:
                raise ToolGuardError(f"{path}: string length {len(value)} > maxLength {max_len}.")
            if isinstance(pattern, str) and not re.search(pattern, value):
                raise ToolGuardError(f"{path}: string does not match pattern {pattern!r}.")

        if isinstance(value, (int, float)) and not isinstance(value, bool):
            minimum = schema.get("minimum")
            maximum = schema.get("maximum")
            if isinstance(minimum, (int, float)) and value < minimum:
                raise ToolGuardError(f"{path}: value {value} < minimum {minimum}.")
            if isinstance(maximum, (int, float)) and value > maximum:
                raise ToolGuardError(f"{path}: value {value} > maximum {maximum}.")

        if isinstance(value, dict):
            props = schema.get("properties")
            required = schema.get("required")
            if isinstance(required, list):
                for req in required:
                    if req not in value:
                        raise ToolGuardError(f"{path}: missing required field '{req}'.")
            if schema.get("additionalProperties") is False and isinstance(props, dict):
                extra = sorted(k for k in value if k not in props)
                if extra:
                    raise ToolGuardError(
                        f"{path}: unexpected properties not allowed: {', '.join(extra)}."
                    )
            if isinstance(props, dict):
                for k, v in value.items():
                    if k in props and isinstance(props[k], dict):
                        self._validate_node(props[k], v, path=f"{path}.{k}")

        if isinstance(value, list) and isinstance(schema.get("items"), dict):
            for idx, item in enumerate(value):
                self._validate_node(schema["items"], item, path=f"{path}[{idx}]")

    def _check_type(self, expected: str, value: Any, path: str) -> None:
        ok = {
            "string": isinstance(value, str),
            "integer": isinstance(value, int) and not isinstance(value, bool),
            "number": isinstance(value, (int, float)) and not isinstance(value, bool),
            "boolean": isinstance(value, bool),
            "array": isinstance(value, list),
            "object": isinstance(value, dict),
            "null": value is None,
        }.get(expected, True)
        if not ok:
            raise ToolGuardError(
                f"{path}: expected type '{expected}', got {type(value).__name__}."
            )

    def sanitize_output(self, payload: Any) -> Any:
        """Recursively redact secrets (and optionally block prompt injections) in tool output."""
        if isinstance(payload, str):
            text = payload
            if self.block_output_injection and _OUTPUT_INJECTION_RE.search(text):
                raise ToolGuardError("Tool output contains potential prompt-injection payload.")
            if self.redact_markdown_exfil:
                text = _MARKDOWN_IMG_RE.sub(r"[REDACTED:EXTERNAL_IMAGE \1]", text)
            if self.redact_secrets:
                for replacement, pattern in _REDACTION_PATTERNS:
                    text = pattern.sub(replacement, text)
            return text
        if isinstance(payload, list):
            return [self.sanitize_output(item) for item in payload]
        if isinstance(payload, dict):
            return {k: self.sanitize_output(v) for k, v in payload.items()}
        return payload


def guard_tool(
    *,
    allowed_roots: Iterable[str | Path] | None = None,
    allowed_hosts: Iterable[str] | None = None,
    path_params: Iterable[str] = (),
    url_params: Iterable[str] = (),
    allow_http: bool = False,
    resolve_dns: bool = False,
    redact_secrets: bool = True,
    redact_markdown_exfil: bool = False,
    block_output_injection: bool = False,
) -> Callable[[F], F]:
    """Decorator that enforces path-jail, SSRF checks, and output sanitization on a tool."""
    guard = ToolGuard(
        allowed_roots=allowed_roots,
        allowed_hosts=allowed_hosts,
        allow_http=allow_http,
        resolve_dns=resolve_dns,
        redact_secrets=redact_secrets,
        redact_markdown_exfil=redact_markdown_exfil,
        block_output_injection=block_output_injection,
    )
    path_set = set(path_params)
    url_set = set(url_params)

    def decorator(fn: F) -> F:
        sig = inspect.signature(fn)

        def _check_bound(args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
            bound = sig.bind_partial(*args, **kwargs)
            for param_name, val in bound.arguments.items():
                if param_name in path_set and val is not None:
                    guard.guard_path(val)
                if param_name in url_set and val is not None:
                    guard.guard_url(str(val))

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                _check_bound(args, kwargs)
                result = await fn(*args, **kwargs)
                return guard.sanitize_output(result)

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            _check_bound(args, kwargs)
            result = fn(*args, **kwargs)
            return guard.sanitize_output(result)

        return sync_wrapper  # type: ignore[return-value]

    return decorator
