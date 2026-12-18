"""Loaders for MCP manifests, client configs, Python AST sources, and live objects."""

from __future__ import annotations

import ast
import inspect
import json
import os
import re
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, Literal, Union, get_args, get_origin, get_type_hints

from mcpvet.models import (
    AuditBundle,
    ConfigEntry,
    PromptSpec,
    ResourceSpec,
    SourceLocation,
    ToolSpec,
)

_INLINE_DISABLE_RE = re.compile(r"#\s*mcpvet:\s*disable=([A-Za-z0-9_,\s-]+)", re.I)

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)

_TOOL_DECORATOR_NAMES = frozenset({"tool"})


def load_targets(targets: Sequence[str | Path]) -> AuditBundle:
    """Load tools and configs from one or more file/directory paths."""
    bundle = AuditBundle()
    for target in targets:
        path = Path(target)
        if not path.exists():
            raise FileNotFoundError(f"Target path does not exist: {path}")
        if path.is_dir():
            bundle.extend(_load_directory(path))
        elif path.suffix.lower() == ".py":
            bundle.extend(load_python_ast(path))
        elif path.suffix.lower() == ".json":
            bundle.extend(load_json_file(path))
        else:
            raise ValueError(f"Unsupported file type '{path.suffix}' for {path}")
    return bundle


def _load_directory(directory: Path) -> AuditBundle:
    bundle = AuditBundle()
    for root, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d not in _IGNORED_DIRS and not d.startswith(".egg"))
        root_path = Path(root)
        for filename in sorted(files):
            file_path = root_path / filename
            lower = filename.lower()
            if lower.endswith(".py"):
                bundle.extend(load_python_ast(file_path))
            elif lower.endswith(".json") and _looks_like_mcp_json(file_path):
                bundle.extend(load_json_file(file_path))
    return bundle


def _looks_like_mcp_json(path: Path) -> bool:
    name = path.name.lower()
    if name in {".mcp.json", "mcp.json", "claude_desktop_config.json"} or "mcp" in name:
        return True
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(raw, dict):
        return False
    if "mcpServers" in raw or "servers" in raw or "tools" in raw:
        return True
    result = raw.get("result")
    return isinstance(result, dict) and isinstance(result.get("tools"), list)


def load_json_file(path: str | Path) -> AuditBundle:
    """Load tools and/or MCP server configs from a JSON file."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    data = json.loads(text)
    line_index = _index_json_keys(text)
    return parse_json_payload(data, source=str(file_path), line_index=line_index)


def parse_json_payload(
    data: Any,
    source: str = "<memory>",
    line_index: dict[str, int] | None = None,
) -> AuditBundle:
    """Parse an arbitrary decoded JSON structure into an ``AuditBundle``."""
    bundle = AuditBundle(sources=[source])
    lines = line_index or {}

    if isinstance(data, list):
        for item in data:
            tool = _coerce_tool_dict(item, source=source, line_index=lines)
            if tool is not None:
                bundle.tools.append(tool)
        return bundle

    if not isinstance(data, dict):
        return bundle

    # JSON-RPC 2.0 envelope: {"jsonrpc": "2.0", "result": {"tools"|"prompts"|"resources": [...]}}
    result_obj = data.get("result")
    if isinstance(result_obj, dict):
        if isinstance(result_obj.get("tools"), list):
            for item in result_obj["tools"]:
                tool = _coerce_tool_dict(item, source=source, line_index=lines)
                if tool is not None:
                    bundle.tools.append(tool)
        if isinstance(result_obj.get("prompts"), list):
            for item in result_obj["prompts"]:
                prompt = _coerce_prompt_dict(item, source=source, line_index=lines)
                if prompt is not None:
                    bundle.prompts.append(prompt)
        for res_key in ("resources", "resourceTemplates"):
            if isinstance(result_obj.get(res_key), list):
                for item in result_obj[res_key]:
                    res = _coerce_resource_dict(item, source=source, line_index=lines)
                    if res is not None:
                        bundle.resources.append(res)

    # Direct manifest keys
    if isinstance(data.get("tools"), list):
        for item in data["tools"]:
            tool = _coerce_tool_dict(item, source=source, line_index=lines)
            if tool is not None:
                bundle.tools.append(tool)
    if isinstance(data.get("prompts"), list):
        for item in data["prompts"]:
            prompt = _coerce_prompt_dict(item, source=source, line_index=lines)
            if prompt is not None:
                bundle.prompts.append(prompt)
    for res_key in ("resources", "resourceTemplates"):
        if isinstance(data.get(res_key), list):
            for item in data[res_key]:
                res = _coerce_resource_dict(item, source=source, line_index=lines)
                if res is not None:
                    bundle.resources.append(res)

    # Client config: {"mcpServers": {...}} or VS Code {"servers": {...}}
    for key in ("mcpServers", "servers"):
        servers = data.get(key)
        if isinstance(servers, dict):
            for server_name, cfg in servers.items():
                if isinstance(cfg, dict):
                    bundle.configs.append(
                        _coerce_config_dict(
                            str(server_name), cfg, source=source, line_index=lines
                        )
                    )

    # Single tool object fallback
    if "name" in data and (
        "inputSchema" in data or "input_schema" in data or "parameters" in data
    ):
        tool = _coerce_tool_dict(data, source=source, line_index=lines)
        if tool is not None:
            bundle.tools.append(tool)

    return bundle


def _index_json_keys(text: str) -> dict[str, int]:
    """Build a best-effort map of JSON string values/keys to 1-based line numbers."""
    index: dict[str, int] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if '"' in stripped:
            # Index `"name": "foo"` and `"foo": {`
            parts = stripped.split('"')
            if len(parts) >= 4 and parts[1] == "name":
                index.setdefault(f"name:{parts[3]}", lineno)
            if len(parts) >= 2 and parts[1]:
                index.setdefault(f"key:{parts[1]}", lineno)
    return index


def _coerce_tool_dict(
    item: Any,
    source: str,
    line_index: dict[str, int],
) -> ToolSpec | None:
    if not isinstance(item, dict):
        return None

    # OpenAI function tool envelope: {"type": "function", "function": {...}}
    if item.get("type") == "function" and isinstance(item.get("function"), dict):
        fn = item["function"]
        name = str(fn.get("name", ""))
        description = str(fn.get("description") or "")
        schema = fn.get("parameters") if isinstance(fn.get("parameters"), dict) else {}
        raw_fn_ann = fn.get("annotations")
        fn_annotations: dict[str, Any] = dict(raw_fn_ann) if isinstance(raw_fn_ann, dict) else {}
        line = line_index.get(f"name:{name}")
        return ToolSpec(
            name=name,
            description=description,
            input_schema=schema,
            annotations=fn_annotations,
            location=SourceLocation(file=source, line=line),
            suppressed_rules=_extract_json_suppressions(fn) | _extract_json_suppressions(item),
            raw=item,
        )

    name = str(item.get("name", ""))
    if not name and "inputSchema" not in item and "input_schema" not in item:
        return None

    description = str(item.get("description") or "")
    raw_schema = item.get("inputSchema")
    if raw_schema is None:
        raw_schema = item.get("input_schema")
    if raw_schema is None:
        raw_schema = item.get("parameters")
    schema = raw_schema if isinstance(raw_schema, dict) else {}

    out_schema = item.get("outputSchema") or item.get("output_schema")
    output_schema = out_schema if isinstance(out_schema, dict) else None
    raw_ann = item.get("annotations")
    annotations: dict[str, Any] = dict(raw_ann) if isinstance(raw_ann, dict) else {}
    line = line_index.get(f"name:{name}")
    return ToolSpec(
        name=name,
        description=description,
        input_schema=schema,
        output_schema=output_schema,
        annotations=annotations,
        location=SourceLocation(file=source, line=line),
        suppressed_rules=_extract_json_suppressions(item),
        raw=item,
    )


def _coerce_prompt_dict(
    item: Any,
    source: str,
    line_index: dict[str, int],
) -> PromptSpec | None:
    if not isinstance(item, dict) or not item.get("name"):
        return None
    name = str(item["name"])
    raw_args = item.get("arguments")
    arguments = [a for a in raw_args if isinstance(a, dict)] if isinstance(raw_args, list) else []
    return PromptSpec(
        name=name,
        description=str(item.get("description") or ""),
        arguments=arguments,
        location=SourceLocation(file=source, line=line_index.get(f"name:{name}")),
        suppressed_rules=_extract_json_suppressions(item),
        raw=item,
    )


def _coerce_resource_dict(
    item: Any,
    source: str,
    line_index: dict[str, int],
) -> ResourceSpec | None:
    if not isinstance(item, dict):
        return None
    uri = item.get("uri") or item.get("uriTemplate")
    if not uri:
        return None
    name = str(item.get("name") or uri)
    return ResourceSpec(
        uri=str(uri),
        name=name,
        description=str(item.get("description") or ""),
        mime_type=str(item["mimeType"]) if item.get("mimeType") is not None else None,
        location=SourceLocation(file=source, line=line_index.get(f"name:{name}")),
        suppressed_rules=_extract_json_suppressions(item),
        raw=item,
    )


def _extract_json_suppressions(obj: dict[str, Any]) -> set[str]:
    disabled: set[str] = set()
    for key in ("x-mcpvet-disable", "x-mcpvet-ignore"):
        val = obj.get(key)
        if isinstance(val, list):
            disabled.update(str(r).strip().upper() for r in val if str(r).strip())
        elif isinstance(val, str):
            disabled.update(part.strip().upper() for part in val.split(",") if part.strip())
    return disabled


def _coerce_config_dict(
    name: str,
    cfg: dict[str, Any],
    source: str,
    line_index: dict[str, int],
) -> ConfigEntry:
    raw_args = cfg.get("args")
    args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
    raw_env = cfg.get("env")
    env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else {}
    raw_headers = cfg.get("headers")
    headers = (
        {str(k): str(v) for k, v in raw_headers.items()} if isinstance(raw_headers, dict) else {}
    )
    command = str(cfg["command"]) if cfg.get("command") is not None else None
    url = str(cfg["url"]) if cfg.get("url") is not None else None
    transport = str(cfg["type"]) if cfg.get("type") is not None else (
        str(cfg["transport"]) if cfg.get("transport") is not None else None
    )
    line = line_index.get(f"key:{name}")
    return ConfigEntry(
        name=name,
        command=command,
        args=args,
        env=env,
        url=url,
        headers=headers,
        transport=transport,
        location=SourceLocation(file=source, line=line),
        suppressed_rules=_extract_json_suppressions(cfg),
        raw=cfg,
    )


def load_python_ast(path: str | Path) -> AuditBundle:
    """Statically parse a Python file for MCP/AI tool decorators without executing code."""
    file_path = Path(path)
    source_text = file_path.read_text(encoding="utf-8")
    source_lines = source_text.splitlines()
    tree = ast.parse(source_text, filename=str(file_path))
    bundle = AuditBundle(sources=[str(file_path)])

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        dec_info = _match_mcp_decorator(node.decorator_list)
        if dec_info is None:
            continue

        kind = dec_info["kind"]
        docstring = ast.get_docstring(node, clean=True) or ""
        description = str(dec_info.get("description") or docstring)
        suppressed = _extract_inline_suppressions(source_lines, node)
        loc = SourceLocation(
            file=str(file_path),
            line=node.lineno,
            column=node.col_offset + 1,
        )

        if kind == "tool":
            tool_name = dec_info.get("name") or node.name
            raw_ann = dec_info.get("annotations")
            annotations: dict[str, Any] = dict(raw_ann) if isinstance(raw_ann, dict) else {}
            input_schema = _ast_args_to_schema(node.args, docstring)
            bundle.tools.append(
                ToolSpec(
                    name=str(tool_name),
                    description=description,
                    input_schema=input_schema,
                    annotations=annotations,
                    location=loc,
                    suppressed_rules=suppressed,
                    raw={"ast_function": node.name},
                )
            )
        elif kind == "prompt":
            prompt_name = str(dec_info.get("name") or node.name)
            args_schema = _ast_args_to_schema(node.args, docstring)
            props = args_schema.get("properties", {})
            req = set(args_schema.get("required", []))
            prompt_args = [
                {
                    "name": k,
                    "description": v.get("description", ""),
                    "required": k in req,
                }
                for k, v in props.items()
            ]
            bundle.prompts.append(
                PromptSpec(
                    name=prompt_name,
                    description=description,
                    arguments=prompt_args,
                    location=loc,
                    suppressed_rules=suppressed,
                    raw={"ast_function": node.name},
                )
            )
        elif kind == "resource":
            uri = str(dec_info.get("uri") or dec_info.get("name") or f"resource://{node.name}")
            res_name = str(dec_info.get("name") or node.name)
            bundle.resources.append(
                ResourceSpec(
                    uri=uri,
                    name=res_name,
                    description=description,
                    mime_type=(
                        str(dec_info["mime_type"])
                        if dec_info.get("mime_type") is not None
                        else None
                    ),
                    location=loc,
                    suppressed_rules=suppressed,
                    raw={"ast_function": node.name},
                )
            )

    return bundle


def _extract_inline_suppressions(
    lines: list[str],
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    start_line = min(
        [node.lineno, *(d.lineno for d in node.decorator_list)],
        default=node.lineno,
    )
    check_from = max(1, start_line - 1)
    check_to = min(len(lines), node.lineno)
    disabled: set[str] = set()
    for line_no in range(check_from, check_to + 1):
        match = _INLINE_DISABLE_RE.search(lines[line_no - 1])
        if match:
            for item in match.group(1).split(","):
                cleaned = item.strip().upper()
                if cleaned:
                    disabled.add(cleaned)
    return disabled


def _match_mcp_decorator(decorators: list[ast.expr]) -> dict[str, Any] | None:
    for dec in decorators:
        target = dec.func if isinstance(dec, ast.Call) else dec
        attr_name: str | None = None
        if isinstance(target, ast.Name):
            attr_name = target.id
        elif isinstance(target, ast.Attribute):
            attr_name = target.attr

        if attr_name not in {"tool", "prompt", "resource"}:
            continue

        info: dict[str, Any] = {"kind": attr_name, "annotations": {}}
        if isinstance(dec, ast.Call):
            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(
                dec.args[0].value, str
            ):
                if attr_name == "resource":
                    info["uri"] = dec.args[0].value
                else:
                    info["name"] = dec.args[0].value
            for kw in dec.keywords:
                if kw.arg is None:
                    continue
                val = _safe_literal(kw.value)
                if kw.arg == "name" and isinstance(val, str):
                    info["name"] = val
                elif kw.arg == "uri" and isinstance(val, str):
                    info["uri"] = val
                elif kw.arg == "mime_type" and isinstance(val, str):
                    info["mime_type"] = val
                elif kw.arg == "description" and isinstance(val, str):
                    info["description"] = val
                elif kw.arg == "annotations" and isinstance(val, dict):
                    info["annotations"].update(val)
                elif kw.arg in {
                    "readOnlyHint",
                    "destructiveHint",
                    "idempotentHint",
                    "openWorldHint",
                    "read_only_hint",
                    "destructive_hint",
                    "idempotent_hint",
                    "open_world_hint",
                } and isinstance(val, bool):
                    camel = _snake_to_camel_hint(kw.arg)
                    info["annotations"][camel] = val
        return info
    return None


def _snake_to_camel_hint(name: str) -> str:
    mapping = {
        "read_only_hint": "readOnlyHint",
        "destructive_hint": "destructiveHint",
        "idempotent_hint": "idempotentHint",
        "open_world_hint": "openWorldHint",
    }
    return mapping.get(name, name)


def _safe_literal(node: ast.AST) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.List):
        return [_safe_literal(elt) for elt in node.elts]
    if isinstance(node, ast.Dict):
        out: dict[Any, Any] = {}
        for k, v in zip(node.keys, node.values, strict=True):
            if k is not None:
                out[_safe_literal(k)] = _safe_literal(v)
        return out
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and (
        node.func.id == "ToolAnnotations"
    ):
        return {
            _snake_to_camel_hint(kw.arg): _safe_literal(kw.value)
            for kw in node.keywords
            if kw.arg is not None
        }
    return None


def _ast_args_to_schema(args: ast.arguments, docstring: str) -> dict[str, Any]:
    param_docs = _parse_docstring_params(docstring)
    positional = list(args.posonlyargs) + list(args.args)
    default_offset = len(positional) - len(args.defaults)

    properties: dict[str, Any] = {}
    required: list[str] = []

    for idx, arg in enumerate(positional):
        if arg.arg in {"self", "cls", "ctx", "context"}:
            continue
        prop = _ast_annotation_to_schema(arg.annotation)
        default_node = args.defaults[idx - default_offset] if idx >= default_offset else None
        has_default = default_node is not None
        if default_node is not None:
            field_meta, field_required = _extract_pydantic_field(default_node)
            if field_meta is not None:
                prop.update({k: v for k, v in field_meta.items() if v is not None})
                has_default = not field_required
        if arg.arg in param_docs:
            prop.setdefault("description", param_docs[arg.arg])
        properties[arg.arg] = prop
        if not has_default:
            required.append(arg.arg)

    for kw_arg, kw_default in zip(args.kwonlyargs, args.kw_defaults, strict=True):
        prop = _ast_annotation_to_schema(kw_arg.annotation)
        has_default = kw_default is not None
        if kw_default is not None:
            field_meta, field_required = _extract_pydantic_field(kw_default)
            if field_meta is not None:
                prop.update({k: v for k, v in field_meta.items() if v is not None})
                has_default = not field_required
        if kw_arg.arg in param_docs:
            prop.setdefault("description", param_docs[kw_arg.arg])
        properties[kw_arg.arg] = prop
        if not has_default:
            required.append(kw_arg.arg)

    schema: dict[str, Any] = {
        "type": "object",
        "properties": properties,
    }
    if required:
        schema["required"] = required
    return schema


def _extract_pydantic_field(node: ast.AST) -> tuple[dict[str, Any] | None, bool]:
    """Extract JSON Schema constraints from a Pydantic Field(...) AST call."""
    if not isinstance(node, ast.Call):
        return None, False
    fn_name = ""
    if isinstance(node.func, ast.Name):
        fn_name = node.func.id
    elif isinstance(node.func, ast.Attribute):
        fn_name = node.func.attr
    if fn_name != "Field":
        return None, False

    meta: dict[str, Any] = {}
    is_required = True
    if node.args:
        first = node.args[0]
        if isinstance(first, ast.Constant) and first.value is not Ellipsis:
            is_required = False
            meta["default"] = first.value

    kw_map = {
        "description": "description",
        "pattern": "pattern",
        "min_length": "minLength",
        "max_length": "maxLength",
        "ge": "minimum",
        "le": "maximum",
        "gt": "exclusiveMinimum",
        "lt": "exclusiveMaximum",
    }
    for kw in node.keywords:
        if kw.arg is None:
            continue
        val = _safe_literal(kw.value)
        if kw.arg == "default":
            if not (isinstance(kw.value, ast.Constant) and kw.value.value is Ellipsis):
                is_required = False
                if val is not None:
                    meta["default"] = val
        elif kw.arg == "default_factory":
            is_required = False
        elif kw.arg in kw_map and val is not None:
            meta[kw_map[kw.arg]] = val
    return meta, is_required


def _parse_docstring_params(docstring: str) -> dict[str, str]:
    """Extract parameter descriptions from Google/Sphinx/NumPy style docstrings."""
    docs: dict[str, str] = {}
    if not docstring:
        return docs

    lines = docstring.splitlines()
    in_args = False
    for raw_line in lines:
        stripped = raw_line.strip()
        if stripped.lower() in {"args:", "arguments:", "parameters:"}:
            in_args = True
            continue
        if stripped.endswith(":") and stripped[:-1].lower() in {
            "returns",
            "yields",
            "raises",
            "examples",
            "notes",
        }:
            in_args = False
            continue
        if stripped.startswith(":param "):
            rest = stripped[len(":param ") :]
            if ":" in rest:
                name_part, desc_part = rest.split(":", 1)
                param_name = name_part.strip().split()[-1]
                docs[param_name] = desc_part.strip()
            continue
        if in_args and ":" in stripped:
            name_part, desc_part = stripped.split(":", 1)
            param_name = name_part.split("(", 1)[0].strip()
            if param_name.isidentifier() and desc_part.strip():
                docs[param_name] = desc_part.strip()
    return docs


def _ast_annotation_to_schema(annotation: ast.expr | None) -> dict[str, Any]:
    if annotation is None:
        return {}
    if isinstance(annotation, ast.Name):
        return _primitive_type_schema(annotation.id)
    if isinstance(annotation, ast.Attribute):
        return _primitive_type_schema(annotation.attr)
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        left = _ast_annotation_to_schema(annotation.left)
        right = _ast_annotation_to_schema(annotation.right)
        variants = [v for v in (left, right) if v and v != {"type": "null"}]
        if len(variants) == 1:
            return variants[0]
        return {"anyOf": [left, right]} if left and right else {}
    if isinstance(annotation, ast.Subscript):
        base = ""
        if isinstance(annotation.value, ast.Name):
            base = annotation.value.id
        elif isinstance(annotation.value, ast.Attribute):
            base = annotation.value.attr
        if base in {"list", "List", "Sequence", "Iterable", "set", "Set"}:
            return {
                "type": "array",
                "items": _ast_annotation_to_schema(annotation.slice),
            }
        if base in {"dict", "Dict", "Mapping"}:
            return {"type": "object"}
        if base == "Optional":
            return _ast_annotation_to_schema(annotation.slice)
        if base == "Literal":
            elts = (
                annotation.slice.elts
                if isinstance(annotation.slice, ast.Tuple)
                else [annotation.slice]
            )
            values = [_safe_literal(e) for e in elts]
            return {"enum": [v for v in values if v is not None]}
        if base == "Annotated" and isinstance(annotation.slice, ast.Tuple) and (
            annotation.slice.elts
        ):
            base_schema = _ast_annotation_to_schema(annotation.slice.elts[0])
            for meta in annotation.slice.elts[1:]:
                if isinstance(meta, ast.Constant) and isinstance(meta.value, str):
                    base_schema.setdefault("description", meta.value)
                else:
                    field_meta, _ = _extract_pydantic_field(meta)
                    if field_meta is not None:
                        base_schema.update({k: v for k, v in field_meta.items() if v is not None})
            return base_schema
    return {}


def _primitive_type_schema(type_name: str) -> dict[str, Any]:
    mapping = {
        "str": {"type": "string"},
        "int": {"type": "integer"},
        "float": {"type": "number"},
        "bool": {"type": "boolean"},
        "list": {"type": "array"},
        "List": {"type": "array"},
        "dict": {"type": "object"},
        "Dict": {"type": "object"},
        "None": {"type": "null"},
        "NoneType": {"type": "null"},
        "Path": {"type": "string"},
        "Any": {},
    }
    return dict(mapping.get(type_name, {}))


def load_from_objects(source: Any) -> AuditBundle:
    """Load tools from an in-memory FastMCP app, dict manifest, or Python callables."""
    if isinstance(source, AuditBundle):
        return source
    if isinstance(source, dict):
        return parse_json_payload(source, source="<object>")

    # FastMCP / official MCP Python server introspection
    tool_manager = getattr(source, "_tool_manager", None)
    if tool_manager is not None:
        tools_map = getattr(tool_manager, "_tools", None)
        if isinstance(tools_map, dict):
            specs: list[ToolSpec] = []
            for name, tool_obj in tools_map.items():
                specs.append(
                    ToolSpec(
                        name=str(getattr(tool_obj, "name", name)),
                        description=str(getattr(tool_obj, "description", "") or ""),
                        input_schema=dict(getattr(tool_obj, "parameters", {}) or {}),
                        annotations=_coerce_annotations_obj(
                            getattr(tool_obj, "annotations", None)
                        ),
                        location=SourceLocation(file="<runtime>"),
                    )
                )
            return AuditBundle(tools=specs, sources=["<runtime>"])

    if callable(source):
        return AuditBundle(tools=[callable_to_tool_spec(source)], sources=["<callable>"])

    if isinstance(source, Iterable):
        items = list(source)
        if all(isinstance(item, ToolSpec) for item in items):
            return AuditBundle(tools=items, sources=["<tools>"])
        if all(callable(item) for item in items):
            return AuditBundle(
                tools=[callable_to_tool_spec(fn) for fn in items],
                sources=["<callables>"],
            )
        return parse_json_payload(items, source="<list>")

    raise TypeError(f"Unsupported audit input object: {type(source).__name__}")


def _coerce_annotations_obj(ann: Any) -> dict[str, Any]:
    if ann is None:
        return {}
    if isinstance(ann, dict):
        return dict(ann)
    model_dump = getattr(ann, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump(exclude_none=True)
        if isinstance(dumped, dict):
            return dumped
    return {}


def callable_to_tool_spec(fn: Any) -> ToolSpec:
    """Convert a live Python function into a normalized ``ToolSpec``."""
    sig = inspect.signature(fn)
    try:
        hints = get_type_hints(fn, include_extras=True)
    except Exception:
        hints = {}
    doc = inspect.getdoc(fn) or ""
    param_docs = _parse_docstring_params(doc)
    properties: dict[str, Any] = {}
    required: list[str] = []

    for param_name, param in sig.parameters.items():
        if param_name in {"self", "cls", "ctx", "context"}:
            continue
        ann = hints.get(param_name)
        prop = _python_type_to_schema(ann)
        if param_name in param_docs:
            prop.setdefault("description", param_docs[param_name])
        properties[param_name] = prop
        if param.default is inspect.Parameter.empty:
            required.append(param_name)

    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required

    src_file: str | None = None
    src_line: int | None = None
    try:
        src_file = inspect.getsourcefile(fn)
        _, src_line = inspect.getsourcelines(fn)
    except (OSError, TypeError):
        pass

    return ToolSpec(
        name=getattr(fn, "__name__", "unnamed_tool"),
        description=doc,
        input_schema=schema,
        location=SourceLocation(file=src_file, line=src_line),
    )


def _python_type_to_schema(ann: Any) -> dict[str, Any]:
    if ann is None or ann is Any:
        return {}
    if ann is str:
        return {"type": "string"}
    if ann is int:
        return {"type": "integer"}
    if ann is float:
        return {"type": "number"}
    if ann is bool:
        return {"type": "boolean"}
    if ann is Path:
        return {"type": "string"}
    origin = get_origin(ann)
    args = get_args(ann)
    if origin in {list, set, tuple, Sequence, Iterable}:
        item_schema = _python_type_to_schema(args[0]) if args else {}
        return {"type": "array", "items": item_schema}
    if origin is dict:
        return {"type": "object"}
    if origin is Literal:
        return {"enum": list(args)}
    if origin is Union or str(origin) == "types.UnionType":
        non_none = [a for a in args if a is not type(None)]
        if len(non_none) == 1:
            return _python_type_to_schema(non_none[0])
        return {"anyOf": [_python_type_to_schema(a) for a in non_none]}
    return {}
