# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-17

### Added
- Zero-dependency static analysis engine (`mcpvet.engine`) with scoring (`0-100`) and letter grades.
- Security rules (`MV001`–`MV008`): tool-poisoning/prompt-injection detection, invisible/bidi Unicode smuggling, homoglyph & cross-tool shadowing, capability risk & missing MCP annotations, SSRF/path parameter constraints.
- Schema contract rules (`MV101`–`MV107`): 64-character tool name limits & charset validation, root `object` enforcement, `$ref` resolution & cycle detection, parameter doc coverage, schema looseness, enum bloat, and tool description coverage.
- MCP config hygiene rules (`MV201`–`MV205`): plaintext credential detection, unpinned `npx -y` / `uvx` supply-chain checks, unauthenticated `0.0.0.0` network bindings, broad filesystem root exposure, and dangerous shell invocations.
- Context-budget rules (`MV301`–`MV303`): per-tool token footprint, aggregate manifest context-window budget, and duplicate/near-duplicate tool detection.
- Loaders (`mcpvet.loaders`) for MCP `tools/list` JSON manifests, Anthropic/OpenAI tool schemas, `.mcp.json` / `claude_desktop_config.json`, Python AST static scanning (`@mcp.tool` / `@tool`), and live FastMCP/callable inspection.
- Runtime defense middleware (`mcpvet.runtime.ToolGuard` and `@guard_tool`): schema enforcement, path-jail validation, SSRF IP/hostname blocking, output secret redaction, and output injection detection.
- Reporters (`mcpvet.reporters`) for Terminal, JSON, Markdown, and SARIF 2.1.0.
- CLI (`mcpvet check`, `mcpvet budget`, `mcpvet rules`, `mcpvet init`) and `pytest11` plugin (`mcpvet_assert_clean`).
- Composite GitHub Action (`action.yml`) and CI / OpenSSF Scorecard / Trusted Publishing workflows.
