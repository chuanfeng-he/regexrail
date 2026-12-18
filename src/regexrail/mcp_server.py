"""Built-in stdio JSON-RPC 2.0 Model Context Protocol (MCP) server for `regexrail`.

Exposes `regex_analyze_safety`, `regex_render_railroad_svg`, and `regex_scan_codebase`
over both NDJSON and `Content-Length` framed stdio streams.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, BinaryIO

from regexrail.railroad_svg import layout_railroad_ast, render_railroad_svg
from regexrail.redos_nfa import analyze_redos, scan_directory_for_redos
from regexrail.regex_ast import RegexSyntaxError, explain_regex, parse_regex
from regexrail.studio_server import evaluate_test_matches

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_VERSION = "0.1.0"

_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "regex_analyze_safety",
        "description": (
            "Analyze a regular expression for catastrophic backtracking (ReDoS) complexity "
            "(O(n), O(n^2), O(n^3), O(2^n)) using Thompson-NFA & star-height static analysis, "
            "returning safety grade, bounded witness (prefix, pump_unit, fail_suffix), empirical "
            "step growth at n=4..16, concrete safe rewrite, and plain-English AST explanation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Regular expression pattern to inspect.",
                },
                "test_string": {
                    "type": "string",
                    "description": "Optional sample input string to test matches and capture groups safely.",
                },
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
    },
    {
        "name": "regex_render_railroad_svg",
        "description": (
            "Render a regular expression into a pure XML-valid Dark-Glass Vector SVG Railroad "
            "(syntax) diagram suitable for GitHub READMEs, PR comments, and documentation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Regular expression pattern to visualize.",
                },
                "theme": {
                    "type": "string",
                    "enum": ["cyber", "amber", "blueprint"],
                    "default": "cyber",
                    "description": "Dark-glass SVG color theme.",
                },
                "output_path": {
                    "type": "string",
                    "description": "Optional file path where the rendered .svg file should be written.",
                },
                "show_header": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include top pattern & group count header bar in the SVG.",
                },
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
    },
    {
        "name": "regex_scan_codebase",
        "description": (
            "Audit a Python (.py) and JavaScript/TypeScript (.js, .ts, .tsx, .jsx) file or "
            "directory for vulnerable ReDoS regular expression literals."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "File or directory path to scan for ReDoS regex literals.",
                },
                "ignore_rules": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional rule IDs to ignore (e.g. ['REDOS003']).",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
]


class McpRegexRailServer:
    """Zero-dependency MCP server exposing RegexRail ReDoS analysis, SVG rendering, and repo scanning."""

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request or notification."""
        method = message.get("method")
        has_id = "id" in message
        req_id = message.get("id")

        if not isinstance(method, str):
            if has_id:
                return _jsonrpc_error(req_id, -32600, "Invalid Request: missing 'method'")
            return None

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "regexrail",
                        "version": SERVER_VERSION,
                    },
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": _TOOL_DEFINITIONS},
            }

        if method == "tools/call":
            params = message.get("params")
            if not isinstance(params, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: expected object")
            tool_name = params.get("name")
            raw_args = params.get("arguments")
            arguments = raw_args if isinstance(raw_args, dict) else {}
            result_payload = self._dispatch_tool(str(tool_name), arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result_payload,
            }

        if has_id:
            return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")
        return None

    def _dispatch_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            if tool_name == "regex_analyze_safety":
                raw_pattern = arguments.get("pattern")
                if not isinstance(raw_pattern, str):
                    return _tool_result_payload("Missing required string parameter 'pattern'", is_error=True)
                parsed = parse_regex(raw_pattern)
                report = analyze_redos(parsed)
                steps = explain_regex(parsed)
                out: dict[str, Any] = {
                    **report.to_dict(),
                    "group_count": parsed.group_count,
                    "named_groups": parsed.named_groups,
                    "explanation": [s.to_dict() for s in steps],
                }
                raw_test = arguments.get("test_string")
                if isinstance(raw_test, str) and raw_test:
                    out["test_matches"] = evaluate_test_matches(
                        raw_pattern,
                        raw_test,
                        flags_str="".join(sorted(parsed.inline_flags)),
                        risk_level=report.risk_level,
                        named_groups=parsed.named_groups,
                    )
                return _tool_result_payload(json.dumps(out, indent=2, ensure_ascii=False))

            if tool_name == "regex_render_railroad_svg":
                raw_pattern = arguments.get("pattern")
                if not isinstance(raw_pattern, str):
                    return _tool_result_payload("Missing required string parameter 'pattern'", is_error=True)
                theme = str(arguments.get("theme", "cyber")).lower()
                show_header = bool(arguments.get("show_header", True))
                parsed = parse_regex(raw_pattern)
                box, pal = layout_railroad_ast(parsed, theme=theme)
                svg = render_railroad_svg(parsed, theme=pal.name, show_header=show_header)
                raw_out_path = arguments.get("output_path")
                saved_to: str | None = None
                if isinstance(raw_out_path, str) and raw_out_path.strip():
                    dest = Path(raw_out_path.strip())
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_text(svg, encoding="utf-8")
                    saved_to = dest.as_posix()

                payload = {
                    "pattern": raw_pattern,
                    "theme": pal.name,
                    "inner_width": round(box.width, 1),
                    "inner_height": round(box.height, 1),
                    "saved_to": saved_to,
                    "svg": svg,
                }
                return _tool_result_payload(json.dumps(payload, indent=2, ensure_ascii=False))

            if tool_name == "regex_scan_codebase":
                raw_path = arguments.get("path")
                if not isinstance(raw_path, str) or not raw_path.strip():
                    return _tool_result_payload("Missing required string parameter 'path'", is_error=True)
                raw_ignore = arguments.get("ignore_rules", [])
                ignore_set = (
                    {str(x).upper() for x in raw_ignore}
                    if isinstance(raw_ignore, list)
                    else set()
                )
                scan_report = scan_directory_for_redos(raw_path.strip(), ignore_rules=ignore_set)
                return _tool_result_payload(
                    json.dumps(scan_report.to_dict(), indent=2, ensure_ascii=False)
                )

            return _tool_result_payload(f"Unknown tool: {tool_name}", is_error=True)
        except (RegexSyntaxError, FileNotFoundError, OSError) as exc:
            return _tool_result_payload(str(exc), is_error=True)


def _tool_result_payload(text: str, *, is_error: bool = False) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "content": [{"type": "text", "text": text}],
    }
    if is_error:
        payload["isError"] = True
    return payload


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _write_rpc_response(writer: BinaryIO, payload: dict[str, Any], *, use_headers: bool) -> None:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if use_headers:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        writer.write(header + encoded)
    else:
        writer.write(encoded + b"\n")
    writer.flush()


def serve_mcp_stdio(
    *,
    instream: BinaryIO | None = None,
    outstream: BinaryIO | None = None,
) -> None:
    """Run the MCP JSON-RPC 2.0 server over stdio (supports both NDJSON and Content-Length framing)."""
    reader = instream if instream is not None else sys.stdin.buffer
    writer = outstream if outstream is not None else sys.stdout.buffer
    server = McpRegexRailServer()

    while True:
        first_line = reader.readline()
        if not first_line:
            break
        stripped = first_line.strip()
        if not stripped:
            continue

        use_headers = False
        if stripped.lower().startswith(b"content-length:"):
            use_headers = True
            _, _, len_part = stripped.partition(b":")
            try:
                content_length = int(len_part.strip())
            except ValueError:
                continue
            while True:
                hdr = reader.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            raw_payload = reader.read(content_length)
        else:
            raw_payload = stripped

        try:
            decoded = json.loads(raw_payload.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            err_resp = _jsonrpc_error(None, -32700, "Parse error: invalid JSON")
            _write_rpc_response(writer, err_resp, use_headers=use_headers)
            continue

        if not isinstance(decoded, dict):
            err_resp = _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object")
            _write_rpc_response(writer, err_resp, use_headers=use_headers)
            continue

        response = server.handle_message(decoded)
        if response is not None:
            _write_rpc_response(writer, response, use_headers=use_headers)
