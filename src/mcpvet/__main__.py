"""Module execution entrypoint for `python -m mcpvet`."""

from __future__ import annotations

import sys

from mcpvet.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
