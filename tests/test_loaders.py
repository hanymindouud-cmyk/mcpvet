"""Tests for JSON, AST, directory, and live-object loaders."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Literal

from mcpvet import load_from_objects, load_json_file, load_python_ast, load_targets


class LoadersTests(unittest.TestCase):
    def test_load_json_rpc_tools_list_and_openai_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rpc_file = Path(tmp) / "rpc.json"
            rpc_file.write_text(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "tools": [
                                {
                                    "name": "ping",
                                    "description": "Ping the service health endpoint.",
                                    "inputSchema": {"type": "object", "properties": {}},
                                }
                            ]
                        },
                    }
                ),
                encoding="utf-8",
            )
            bundle = load_json_file(rpc_file)
            self.assertEqual(len(bundle.tools), 1)
            self.assertEqual(bundle.tools[0].name, "ping")

            openai_file = Path(tmp) / "openai.json"
            openai_file.write_text(
                json.dumps(
                    [
                        {
                            "type": "function",
                            "function": {
                                "name": "lookup_user",
                                "description": "Look up a user profile.",
                                "parameters": {
                                    "type": "object",
                                    "properties": {
                                        "user_id": {"type": "string", "description": "User ID."}
                                    },
                                    "required": ["user_id"],
                                },
                            },
                        }
                    ]
                ),
                encoding="utf-8",
            )
            bundle2 = load_json_file(openai_file)
            self.assertEqual(bundle2.tools[0].name, "lookup_user")
            self.assertEqual(bundle2.tools[0].input_schema["required"], ["user_id"])

    def test_load_python_ast_without_executing_code(self) -> None:
        sample = (
            'raise RuntimeError("AST loader must never execute file")\n'
            "from typing import Annotated, Literal\n"
            "@mcp.tool(read_only_hint=True)\n"
            "async def query_items(limit: Annotated[int, 'Max items'] = 10, "
            "mode: Literal['a', 'b'] = 'a') -> list[str]:\n"
            '    """Query items from index."""\n'
            "    return []\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            py_file = Path(tmp) / "srv.py"
            py_file.write_text(sample, encoding="utf-8")
            bundle = load_python_ast(py_file)
            self.assertEqual(len(bundle.tools), 1)
            tool = bundle.tools[0]
            self.assertEqual(tool.name, "query_items")
            self.assertEqual(tool.annotations.get("readOnlyHint"), True)
            props = tool.input_schema["properties"]
            self.assertEqual(props["limit"]["type"], "integer")
            self.assertEqual(props["limit"]["description"], "Max items")
            self.assertEqual(props["mode"]["enum"], ["a", "b"])
            self.assertIsNotNone(tool.location.line)

    def test_load_targets_directory_walks_python_and_mcp_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"local": {"command": "python", "args": ["app.py"]}}}),
                encoding="utf-8",
            )
            (root / "tools.py").write_text(
                '@tool()\ndef ping_pong() -> str:\n    """Return pong."""\n    return "pong"\n',
                encoding="utf-8",
            )
            bundle = load_targets([root])
            self.assertEqual(len(bundle.configs), 1)
            self.assertEqual(len(bundle.tools), 1)

    def test_load_from_objects_callables(self) -> None:
        def calc(x: int, mode: Literal["add", "sub"] = "add") -> int:
            """Calculate result for x."""
            return x

        bundle = load_from_objects([calc])
        self.assertEqual(len(bundle.tools), 1)
        self.assertEqual(bundle.tools[0].input_schema["required"], ["x"])
        self.assertEqual(bundle.tools[0].input_schema["properties"]["mode"]["enum"], ["add", "sub"])

    def test_ast_extracts_pydantic_field_and_inline_suppressions(self) -> None:
        src = (
            "from typing import Annotated\n"
            "# mcpvet: disable=MV005\n"
            "@mcp.tool()\n"
            "def safe_run(\n"
            "    command: Annotated[\n"
            "        str, Field(description='Allowed cmd', pattern=r'^(ls|pwd)$')\n"
            "    ],\n"
            "    limit: int = Field(default=5, ge=1, le=50, description='Max lines'),\n"
            ") -> str:\n"
            '    """Run an allowlisted status command safely."""\n'
            "    return command\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            py_file = Path(tmp) / "guarded.py"
            py_file.write_text(src, encoding="utf-8")
            bundle = load_python_ast(py_file)
            self.assertEqual(len(bundle.tools), 1)
            tool = bundle.tools[0]
            self.assertIn("MV005", tool.suppressed_rules)
            props = tool.input_schema["properties"]
            self.assertEqual(props["command"]["pattern"], "^(ls|pwd)$")
            self.assertEqual(props["limit"]["minimum"], 1)
            self.assertEqual(props["limit"]["maximum"], 50)
            self.assertEqual(tool.input_schema["required"], ["command"])

            from mcpvet import audit_bundle

            report = audit_bundle(bundle)
            self.assertEqual(report.findings, [])
