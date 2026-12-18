"""Tests for Browser Studio HTTP server, HTML export, stdio MCP server, and CLI."""

from __future__ import annotations

import io
import json
import threading
import urllib.request
from pathlib import Path

import pytest

from regexrail.cli import main
from regexrail.mcp_server import serve_mcp_stdio
from regexrail.studio_server import create_studio_server


def test_cli_inspect_svg_and_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    svg_out = tmp_path / "diagram.svg"
    rc = main(
        [
            "inspect",
            r"^https?://(?P<host>[a-z0-9.-]+)$",
            "--svg",
            str(svg_out),
            "--theme",
            "amber",
            "--format",
            "json",
            "--test-string",
            "https://api.example.com",
        ]
    )
    assert rc == 0
    assert svg_out.is_file()
    assert svg_out.read_text(encoding="utf-8").startswith("<svg")

    out = json.loads(capsys.readouterr().out)
    assert out["redos"]["is_safe"] is True
    assert out["named_groups"] == {"host": 1}
    assert len(out["test_matches"]["matches"]) == 1
    assert out["test_matches"]["matches"][0]["groups"][0]["value"] == "api.example.com"


def test_cli_inspect_demo_and_markdown(capsys: pytest.CaptureFixture[str]) -> None:
    rc_demo = main(["inspect", "--demo"])
    assert rc_demo == 0
    term_out = capsys.readouterr().out
    assert "RegexRail Inspection" in term_out
    assert "REDOS001" in term_out

    rc_md = main(["inspect", r"^(\w+\s?)+$", "--format", "markdown"])
    assert rc_md == 0
    md_out = capsys.readouterr().out
    assert "## RegexRail Report" in md_out
    assert "REDOS001" in md_out


def test_cli_scan_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad_py = tmp_path / "bad.py"
    bad_py.write_text("import re\nPAT = re.compile(r'^(a+)+$')\n", encoding="utf-8")

    rc_fail = main(["scan", str(tmp_path), "--fail-on", "high"])
    assert rc_fail == 1
    capsys.readouterr()

    rc_pass = main(["scan", str(tmp_path), "--fail-on", "none", "--format", "json"])
    assert rc_pass == 0
    scan_data = json.loads(capsys.readouterr().out)
    assert len(scan_data["findings"]) == 1


def test_cli_studio_export_html(tmp_path: Path) -> None:
    html_path = tmp_path / "playground.html"
    rc = main(["studio", "--demo", "--export-html", str(html_path)])
    assert rc == 0
    assert html_path.is_file()
    html = html_path.read_text(encoding="utf-8")
    assert "RegexRail Studio" in html
    assert "<svg" in html


def test_live_studio_http_server_and_redos_shield() -> None:
    server = create_studio_server(host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"

        with urllib.request.urlopen(f"{base_url}/api/health", timeout=3.0) as resp:
            health = json.loads(resp.read().decode("utf-8"))
            assert health["status"] == "ok"

        with urllib.request.urlopen(f"{base_url}/", timeout=3.0) as resp:
            index_html = resp.read().decode("utf-8")
            assert "RegexRail Studio" in index_html

        req_payload = json.dumps(
            {
                "pattern": r"^([a-zA-Z0-9]+)*$",
                "theme": "blueprint",
                "flags": "i",
                "test_string": "a" * 40 + "!",
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{base_url}/api/inspect",
            data=req_payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            inspected = json.loads(resp.read().decode("utf-8"))
            assert inspected["ok"] is True
            assert inspected["redos"]["risk_level"] == "critical"
            assert inspected["match_result"]["shield_notice"] is not None
            assert "<svg" in inspected["svg"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_mcp_server_ndjson_framing(tmp_path: Path) -> None:
    sample_py = tmp_path / "app.py"
    sample_py.write_text("import re\nX = re.compile(r'^(\\w|\\d)+$')\n", encoding="utf-8")
    svg_file = tmp_path / "mcp_out.svg"

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "regex_analyze_safety",
                "arguments": {"pattern": r"^([a-z]+)*$"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "regex_render_railroad_svg",
                "arguments": {
                    "pattern": r"^tok_[a-f0-9]{8}$",
                    "theme": "cyber",
                    "output_path": str(svg_file),
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "regex_scan_codebase",
                "arguments": {"path": str(tmp_path)},
            },
        },
    ]

    in_buf = io.BytesIO(
        "\n".join(json.dumps(r) for r in requests).encode("utf-8") + b"\n"
    )
    out_buf = io.BytesIO()
    serve_mcp_stdio(instream=in_buf, outstream=out_buf)

    lines = [
        json.loads(line.decode("utf-8"))
        for line in out_buf.getvalue().splitlines()
        if line.strip()
    ]
    assert len(lines) == 5
    assert lines[0]["result"]["serverInfo"]["name"] == "regexrail"
    tool_names = [t["name"] for t in lines[1]["result"]["tools"]]
    assert tool_names == [
        "regex_analyze_safety",
        "regex_render_railroad_svg",
        "regex_scan_codebase",
    ]

    safety_res = json.loads(lines[2]["result"]["content"][0]["text"])
    assert safety_res["risk_level"] == "critical"

    svg_res = json.loads(lines[3]["result"]["content"][0]["text"])
    assert svg_file.is_file()
    assert svg_res["svg"].startswith("<svg")

    scan_res = json.loads(lines[4]["result"]["content"][0]["text"])
    assert len(scan_res["findings"]) == 1


def test_mcp_server_content_length_framing() -> None:
    msg = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
    framed = f"Content-Length: {len(msg)}\r\n\r\n".encode("ascii") + msg
    in_buf = io.BytesIO(framed)
    out_buf = io.BytesIO()

    serve_mcp_stdio(instream=in_buf, outstream=out_buf)
    raw_resp = out_buf.getvalue()
    assert raw_resp.startswith(b"Content-Length:")
    _, _, json_part = raw_resp.partition(b"\r\n\r\n")
    parsed = json.loads(json_part.decode("utf-8"))
    assert parsed == {"jsonrpc": "2.0", "id": 99, "result": {}}
