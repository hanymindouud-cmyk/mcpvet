"""Live MCP server probing over stdio and HTTP/SSE using Python stdlib only."""

from __future__ import annotations

import contextlib
import json
import shlex
import subprocess
import threading
import urllib.error
import urllib.request
from collections.abc import Sequence
from typing import Any

from mcpvet.loaders import parse_json_payload
from mcpvet.models import AuditBundle

_PROTOCOL_VERSION = "2025-03-26"


class ProbeError(RuntimeError):
    """Raised when probing a live MCP server over stdio or HTTP fails."""


def _split_command(command: str) -> list[str]:
    parts = shlex.split(command, posix=False)
    cleaned: list[str] = []
    for part in parts:
        if len(part) >= 2 and part[0] == part[-1] and part[0] in {'"', "'"}:
            cleaned.append(part[1:-1])
        else:
            cleaned.append(part)
    return cleaned


def probe_stdio(
    command: str | Sequence[str],
    *,
    timeout: float = 10.0,
    env: dict[str, str] | None = None,
) -> AuditBundle:
    """Launch a stdio MCP server, perform MCP handshake + tools/list, and return an AuditBundle."""
    cmd_args = _split_command(command) if isinstance(command, str) else list(command)
    if not cmd_args:
        raise ProbeError("Empty stdio command.")

    proc = subprocess.Popen(
        cmd_args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    assert proc.stdin is not None
    assert proc.stdout is not None

    try:
        _send_jsonrpc(
            proc.stdin,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": _PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcpvet", "version": "0.1.0"},
                },
            },
        )
        init_resp = _read_jsonrpc_response(proc.stdout, expected_id=1, timeout=timeout)
        if "error" in init_resp:
            raise ProbeError(f"MCP initialize failed: {init_resp['error']}")

        _send_jsonrpc(
            proc.stdin,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        _send_jsonrpc(
            proc.stdin,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        tools_resp = _read_jsonrpc_response(proc.stdout, expected_id=2, timeout=timeout)
        if "error" in tools_resp:
            raise ProbeError(f"MCP tools/list failed: {tools_resp['error']}")

        label = f"stdio://{' '.join(cmd_args)}"
        bundle = parse_json_payload(tools_resp, source=label)

        caps = init_resp.get("result", {}).get("capabilities", {})
        if isinstance(caps, dict):
            req_id = 3
            if "prompts" in caps:
                _send_jsonrpc(
                    proc.stdin,
                    {"jsonrpc": "2.0", "id": req_id, "method": "prompts/list", "params": {}},
                )
                prompts_resp = _read_jsonrpc_response(
                    proc.stdout, expected_id=req_id, timeout=timeout
                )
                if "error" not in prompts_resp:
                    bundle.extend(parse_json_payload(prompts_resp, source=label))
                req_id += 1
            if "resources" in caps:
                _send_jsonrpc(
                    proc.stdin,
                    {"jsonrpc": "2.0", "id": req_id, "method": "resources/list", "params": {}},
                )
                resources_resp = _read_jsonrpc_response(
                    proc.stdout, expected_id=req_id, timeout=timeout
                )
                if "error" not in resources_resp:
                    bundle.extend(parse_json_payload(resources_resp, source=label))
        return bundle
    finally:
        with contextlib.suppress(OSError):
            proc.stdin.close()
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)


def probe_http(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> AuditBundle:
    """Query a Streamable HTTP / JSON-RPC MCP endpoint for tools/list."""
    req_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if headers:
        req_headers.update(headers)

    session_id: str | None = None
    init_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": _PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcpvet", "version": "0.1.0"},
            },
        }
    ).encode("utf-8")

    init_req = urllib.request.Request(url, data=init_body, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(init_req, timeout=timeout) as resp:
            session_id = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
            _ = _decode_http_or_sse(resp.read().decode("utf-8", errors="replace"), expected_id=1)
    except urllib.error.URLError as exc:
        raise ProbeError(f"HTTP initialize failed for {url}: {exc}") from exc

    if session_id:
        req_headers["Mcp-Session-Id"] = session_id

    tools_body = json.dumps(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    ).encode("utf-8")
    tools_req = urllib.request.Request(url, data=tools_body, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(tools_req, timeout=timeout) as resp:
            payload_text = resp.read().decode("utf-8", errors="replace")
    except urllib.error.URLError as exc:
        raise ProbeError(f"HTTP tools/list failed for {url}: {exc}") from exc

    tools_resp = _decode_http_or_sse(payload_text, expected_id=2)
    if tools_resp is None:
        raise ProbeError(f"No JSON-RPC tools/list response received from {url}.")
    if "error" in tools_resp:
        raise ProbeError(f"MCP tools/list failed: {tools_resp['error']}")
    return parse_json_payload(tools_resp, source=url)


def _send_jsonrpc(pipe: Any, payload: dict[str, Any]) -> None:
    pipe.write(json.dumps(payload) + "\n")
    pipe.flush()


def _read_jsonrpc_response(
    pipe: Any,
    *,
    expected_id: int,
    timeout: float,
) -> dict[str, Any]:
    result_box: list[dict[str, Any]] = []
    error_box: list[Exception] = []

    def _reader() -> None:
        try:
            while True:
                line = pipe.readline()
                if not line:
                    error_box.append(ProbeError("Server closed stdout before responding."))
                    return
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                if isinstance(msg, dict) and msg.get("id") == expected_id:
                    result_box.append(msg)
                    return
        except Exception as exc:  # pragma: no cover - defensive reader guard
            error_box.append(exc)

    thread = threading.Thread(target=_reader, daemon=True)
    thread.start()
    thread.join(timeout=timeout)
    if thread.is_alive():
        raise ProbeError(f"Timed out after {timeout}s waiting for MCP response id={expected_id}.")
    if error_box:
        raise ProbeError(str(error_box[0])) from error_box[0]
    if not result_box:
        raise ProbeError(f"No MCP response received for id={expected_id}.")
    return result_box[0]


def _decode_http_or_sse(body: str, *, expected_id: int) -> dict[str, Any] | None:
    stripped = body.strip()
    if not stripped:
        return None
    if stripped.startswith("{") or stripped.startswith("["):
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
        if isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, dict) and item.get("id") == expected_id:
                    return item
        return None

    for line in stripped.splitlines():
        if not line.startswith("data:"):
            continue
        data_part = line[5:].strip()
        if not data_part or data_part == "[DONE]":
            continue
        try:
            msg = json.loads(data_part)
        except json.JSONDecodeError:
            continue
        if isinstance(msg, dict) and (msg.get("id") == expected_id or "result" in msg):
            return msg
    return None
