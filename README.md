# mcpvet

**Zero-dependency static security scanner, JSON Schema contract linter, context-budget auditor, and runtime guard for Model Context Protocol (MCP) servers and AI tools.**

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-brightgreen.svg)](pyproject.toml)
[![Typed: PEP 561](https://img.shields.io/badge/typing-PEP%20561-blue.svg)](src/mcpvet/py.typed)

`mcpvet` catches the bugs that break production MCP servers and AI tool integrations before they ship:

- **Tool poisoning & prompt injection (`MV001`)** hidden inside tool or parameter descriptions (including markdown image exfiltration).
- **Invisible & bidirectional Unicode smuggling (`MV002`)** and **homoglyph identifier spoofing (`MV003`)**.
- **Cross-tool shadowing & name collisions (`MV004`)**, **missing/contradictory MCP annotations (`MV005`)**, **unconstrained shell/SQL/URL/path inputs (`MV006`)**, and **Lethal Trifecta capability combinations (`MV007`)**.
- **LLM API contract violations (`MV101`–`MV107`)**: 64-char tool name limits, broken/circular `$ref`, invalid root input/output schemas, undocumented parameters, and oversized enums.
- **MCP config hygiene (`MV201`–`MV205`)**: literal API keys in `.mcp.json`, unpinned `npx -y` / `uvx` runners, `0.0.0.0` unauthenticated binds, and broad `/` or `~` filesystem scopes.
- **Context-window token bloat (`MV301`–`MV303`)**: measures how many tokens your `tools/list` manifest burns on every prompt and flags near-duplicate tool descriptions.
- **Live MCP server probing (`mcpvet probe`)**: speaks MCP JSON-RPC 2.0 directly over `--stdio` or Streamable HTTP `--url` to audit servers written in Python, Node, Go, Rust, or Zig.
- **Runtime `ToolGuard` & `@guard_tool`**: schema validation, symlink-safe path jails, SSRF IP/hostname + optional DNS resolution blocking, markdown exfil stripping, and automatic secret redaction.

---

## Installation

```bash
pip install mcpvet
```

No third-party runtime dependencies are required (pure Python 3.10+ standard library).

---

## Quickstart

### 1. Audit a repository, Python server, manifest, or `.mcp.json`

```bash
# Scan current project directory
mcpvet check .

# Scan specific targets and emit GitHub Code Scanning SARIF or standalone HTML
mcpvet check src/ .mcp.json --format sarif --output mcpvet.sarif
mcpvet check src/ .mcp.json --format html --output mcpvet-report.html

# Discover and audit local MCP client configs (Claude, Cursor, Windsurf, VS Code)
mcpvet doctor

# Preview or apply safe deterministic fixes (invisible Unicode, missing object types, hardcoded secrets)
mcpvet fix .
mcpvet fix . --write

# Baseline legacy findings and fail only on newly introduced issues
mcpvet check src/ --write-baseline .mcpvet-baseline.json
mcpvet check src/ --baseline .mcpvet-baseline.json

# Probe ANY live MCP server (tools, prompts, resources) over stdio or HTTP
mcpvet probe --stdio "python my_mcp_server.py"
mcpvet probe --url https://mcp.example.com/mcp --header "Authorization: Bearer $TOKEN"

# Inspect context-window token footprint per tool
mcpvet budget examples/sample_manifest.json

# List all 22 built-in rules
mcpvet rules

# Generate a .mcpvet.json policy file
mcpvet init
```

Inline suppressions are supported directly in Python (`# mcpvet: disable=MV006`) and JSON manifests (`"x-mcpvet-disable": ["MV006"]`).

### 2. Use as a Python Library & Runtime Guard

```python
from mcpvet import ToolGuard, audit_paths, guard_tool

# Static audit in Python
report = audit_paths(["examples/sample_server.py"])
print(report.score, report.grade, len(report.findings))

# Runtime protection on your tool functions
@guard_tool(
    allowed_roots=["./workspace"],
    path_params=["file_path"],
    redact_secrets=True,
)
def read_workspace_file(file_path: str) -> str:
    with open(file_path, encoding="utf-8") as fh:
        return fh.read()

# Validate URLs against SSRF (blocks localhost, 127.0.0.1, 169.254.169.254, private CIDRs)
guard = ToolGuard()
guard.guard_url("https://api.github.com/repos/anthropics/anthropic-sdk-python")
```

### 3. Enforce in `pytest` (Automatic `pytest11` Plugin)

Once `mcpvet` is installed, any test suite can use the `mcpvet_assert_clean` fixture or `assert_mcp_clean`:

```python
from mcpvet.pytest_plugin import assert_mcp_clean

def test_my_mcp_server_contract(mcpvet_assert_clean):
    mcpvet_assert_clean(my_fastmcp_app)
```

### 4. Drop into GitHub Actions (with SARIF Upload)

```yaml
- uses: hanymindouud-cmyk/mcpvet@v0.1.0
  with:
    paths: "src/ .mcp.json"
    fail-on: "high"
    format: "sarif"
    output: "mcpvet.sarif"

- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: mcpvet.sarif
```

---

## Architecture

```
  Python Source (AST) ──┐
  MCP JSON / tools/list ┼─▶ loaders.py ─▶ AuditBundle ─▶ rules/{security,schema,config,budget}
  .mcp.json Configs     │                                        │
  FastMCP / Callables ──┘                                        ▼
                                                        AuditReport (0-100 Score, Budget)
                                                                 │
                                           ┌─────────────────────┼─────────────────────┐
                                           ▼                     ▼                     ▼
                                    Terminal / JSON        Markdown PR           SARIF 2.1.0
```

---

## Rule Catalog

| Rule ID | Category | Default Severity | Description |
| --- | --- | --- | --- |
| `MV001` | Security | `critical` | Tool poisoning / prompt injection patterns in metadata |
| `MV002` | Security | `critical` | Invisible zero-width, bidi-override, or tag Unicode characters |
| `MV003` | Security | `high` | Homoglyph / non-ASCII identifier spoofing |
| `MV004` | Security | `high` | Cross-tool shadowing, duplicate names, or redirect claims |
| `MV005` | Security | `medium` | Missing or contradictory MCP capability annotations |
| `MV006` | Security | `high` | Unconstrained high-risk command, SQL, URL, or path parameters |
| `MV007` | Security | `high` | Lethal Trifecta capability combination (private + untrusted + exfil/exec) |
| `MV101` | Schema | `high` | Tool name violates `^[A-Za-z0-9_-]{1,64}$` |
| `MV102` | Schema | `high` | Missing or non-`object` root `inputSchema` |
| `MV103` | Schema | `high` | Broken or circular JSON Schema `$ref` pointer |
| `MV104` | Schema | `medium` | Missing or trivial tool description |
| `MV105` | Schema | `low` | Undocumented `inputSchema.properties` fields |
| `MV106` | Schema | `medium` | Untyped parameters or `required` referencing missing fields |
| `MV107` | Schema | `low` | Oversized inline `enum` list |
| `MV201` | Config | `critical` | Hardcoded credential/token in MCP config |
| `MV202` | Config | `high` | Unpinned `npx -y` / `uvx` / `bunx` package runner |
| `MV203` | Config | `critical` | Plaintext `http://` remote URL or unauthenticated `0.0.0.0` bind |
| `MV204` | Config | `high` | Overly broad filesystem root (`/`, `C:\`, `~`, `$HOME`) |
| `MV205` | Config | `high` | Shell wrapper (`sh -c`, `cmd /c`, `powershell -c`) in config |
| `MV301` | Budget | `medium` | Single tool exceeds token budget threshold |
| `MV302` | Budget | `high` | Total manifest exceeds context-window token threshold |
| `MV303` | Budget | `medium` | Near-duplicate tool descriptions causing routing ambiguity |

---

## Development

```bash
pip install -e ".[dev]"
pytest
mypy src
ruff check src tests
```

## License

MIT — see [LICENSE](LICENSE).
