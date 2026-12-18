# Contributing to mcpvet

Thank you for helping make MCP servers and AI tool ecosystems safer, leaner, and more reliable.

## Design Principles

1. **Zero runtime dependencies.** Core library and CLI code in `src/mcpvet/` must use only the Python 3.10+ standard library so any project can depend on `mcpvet` without dependency conflicts.
2. **Deterministic and fast.** Rules must never execute untrusted code (Python scanning uses `ast`, never `import` unless explicitly requested by the caller).
3. **High signal-to-noise.** Every rule must explain *why* it triggered and *how* to fix it (`remediation`), with minimal false positives.
4. **Strict typing.** All code in `src/mcpvet/` must pass `mypy --strict`.

## Development Setup

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows:     .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Running Checks

```bash
pytest
mypy src
ruff check src tests
```

## Adding a New Rule

1. Pick the next rule ID in the appropriate category (`MV0xx` security, `MV1xx` schema, `MV2xx` config, `MV3xx` budget).
2. Register its `RuleMeta` in `src/mcpvet/rules/__init__.py`.
3. Implement the check in `src/mcpvet/rules/<category>.py`.
4. Add both positive (triggers finding) and negative (clean input) unit tests in `tests/`.
5. Run `pytest`, `mypy src`, and `ruff check src tests`.
