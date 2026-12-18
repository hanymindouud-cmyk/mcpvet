"""Deterministic, zero-dependency token estimation for MCP tool manifests."""

from __future__ import annotations

import json
import math
import re
from typing import Any

from mcpvet.models import BudgetSummary, TokenUsage, ToolSpec

_TOKEN_CHUNK_RE = re.compile(
    r"[A-Za-z]+|\d+|[^\sA-Za-z\d]+|\s+"
)
_CAMEL_OR_SNAKE_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)|_")


def estimate_tokens(text: str) -> int:
    """Estimate LLM BPE token count for ``text`` without external tokenizers.

    Uses a calibrated chunking heuristic across ASCII words, camel/snake
    subtokens, numbers, punctuation clusters, and non-ASCII characters.
    """
    if not text:
        return 0

    total = 0.0
    for match in _TOKEN_CHUNK_RE.finditer(text):
        chunk = match.group(0)
        if chunk.isspace():
            # Single spaces usually merge with the following token; newlines cost ~1.
            total += chunk.count("\n") * 0.8 + max(0, len(chunk) - 1) * 0.25
        elif chunk.isalpha():
            subparts = _CAMEL_OR_SNAKE_RE.findall(chunk)
            if len(subparts) > 1:
                total += sum(max(1.0, len(part) / 4.2) for part in subparts)
            else:
                total += max(1.0, len(chunk) / 4.0)
        elif chunk.isdigit():
            total += max(1.0, math.ceil(len(chunk) / 3.0))
        else:
            # Punctuation / non-ASCII symbols often split into 1+ tokens each.
            non_ascii = sum(1 for ch in chunk if ord(ch) > 127)
            ascii_sym = len(chunk) - non_ascii
            total += non_ascii * 1.5 + max(1.0, ascii_sym * 0.75)

    return max(1, math.ceil(total))


def estimate_json_tokens(obj: Any) -> int:
    """Estimate token footprint of a JSON-serializable object."""
    if obj is None:
        return 0
    serialized = json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    # Compact JSON slightly underestimates pretty-printed/role framing overhead; add 8% framing.
    return max(1, math.ceil(estimate_tokens(serialized) * 1.08))


def measure_tool_tokens(tool: ToolSpec) -> TokenUsage:
    """Compute per-field token footprint for a normalized ``ToolSpec``."""
    name_tokens = estimate_tokens(tool.name) + 2  # JSON key + framing overhead
    desc_tokens = estimate_tokens(tool.description) + (2 if tool.description else 0)
    schema_tokens = estimate_json_tokens(tool.input_schema)
    if tool.output_schema:
        schema_tokens += estimate_json_tokens(tool.output_schema)
    total = name_tokens + desc_tokens + schema_tokens
    return TokenUsage(
        tool_name=tool.name,
        total_tokens=total,
        name_tokens=name_tokens,
        description_tokens=desc_tokens,
        schema_tokens=schema_tokens,
    )


def summarize_budget(tools: list[ToolSpec]) -> BudgetSummary:
    """Summarize total and per-tool token usage across a list of tools."""
    per_tool = [measure_tool_tokens(tool) for tool in tools]
    total_tokens = sum(item.total_tokens for item in per_tool)
    count = len(per_tool)
    avg = (total_tokens / count) if count else 0.0
    return BudgetSummary(
        total_tokens=total_tokens,
        tool_count=count,
        avg_tokens_per_tool=avg,
        per_tool=per_tool,
    )
