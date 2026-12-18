"""Command-line interface for `regexrail`."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from regexrail.mcp_server import serve_mcp_stdio
from regexrail.railroad_svg import render_railroad_svg
from regexrail.redos_nfa import (
    CodebaseScanReport,
    RedosAnalysisReport,
    RiskLevel,
    analyze_redos,
    scan_directory_for_redos,
)
from regexrail.regex_ast import (
    ExplanationStep,
    ParsedRegex,
    RegexSyntaxError,
    ast_to_dict,
    explain_regex,
    format_explanation_text,
    parse_regex,
)
from regexrail.studio_server import (
    DEMO_SAFE_PATTERN,
    DEMO_SAFE_TEST_STRING,
    DEMO_VULN_PATTERN,
    evaluate_test_matches,
    export_studio_html,
    run_studio_server,
)

__version__ = "0.1.0"

_FAIL_ON_RANKS: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
    "none": 99,
}

_RISK_RANKS: dict[RiskLevel, int] = {
    "safe": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _format_inspect_terminal(
    parsed: ParsedRegex,
    report: RedosAnalysisReport,
    steps: list[ExplanationStep],
    *,
    svg_saved: Path | None = None,
) -> str:
    lines: list[str] = [
        "========================================================================",
        f"  RegexRail Inspection · Grade {report.grade} ({report.score}/100) · {report.risk_level.upper()} {report.complexity}",
        "========================================================================",
        f"  Pattern      : {parsed.pattern}",
        f"  Groups       : {parsed.group_count}"
        + (f" (named: {', '.join(parsed.named_groups)})" if parsed.named_groups else ""),
        f"  Thompson NFA : {report.nfa_states} states, {report.nfa_transitions} transitions",
    ]
    if svg_saved is not None:
        lines.append(f"  SVG Diagram  : {svg_saved.as_posix()}")

    lines.append("")
    if report.is_safe:
        lines.append("  [SAFE O(n)] Zero catastrophic backtracking vulnerabilities detected.")
    else:
        for f in report.findings:
            lines.extend(
                [
                    f"  [{f.rule_id}] {f.severity.upper()} {f.complexity} — {f.title}",
                    f"    Vulnerable : {f.vulnerable_token} (span {f.span[0]}..{f.span[1]})",
                    f"    Detail     : {f.explanation}",
                    f"    Safe Fix   : {f.safe_rewrite}",
                ]
            )
        if report.witness is not None:
            curve_str = ", ".join(
                f"n={pt.pump_count}:{pt.steps}{'+' if pt.capped else ''} steps"
                for pt in report.witness.curve
            )
            lines.extend(
                [
                    f"    Witness    : {report.witness.preview_input!r}",
                    f"    NFA Curve  : {curve_str} ({report.witness.growth_ratio:.1f}x growth in {report.witness.sim_elapsed_ms:.2f} ms)",
                ]
            )

    lines.extend(["", "  Plain-English AST Breakdown:", "  ----------------------------"])
    for line in format_explanation_text(steps).splitlines():
        lines.append(f"  {line}")
    return "\n".join(lines)


def _format_inspect_markdown(
    parsed: ParsedRegex,
    report: RedosAnalysisReport,
    steps: list[ExplanationStep],
) -> str:
    lines: list[str] = [
        f"## RegexRail Report: `{parsed.pattern}`",
        "",
        f"- **Safety Grade**: **{report.grade}** ({report.score}/100) — `{report.risk_level.upper()} {report.complexity}`",
        f"- **Thompson NFA**: {report.nfa_states} states, {report.nfa_transitions} transitions",
        f"- **Capture Groups**: {parsed.group_count}",
        "",
    ]
    if not report.is_safe:
        lines.append("### ReDoS Vulnerabilities")
        lines.append("")
        for f in report.findings:
            lines.append(f"- **`{f.rule_id}` ({f.severity.upper()} `{f.complexity}`)**: {f.title}")
            lines.append(f"  - Vulnerable Sub-expression: `{f.vulnerable_token}`")
            lines.append(f"  - Recommended Safe Rewrite: `{f.safe_rewrite}`")
        if report.witness is not None:
            lines.append(f"  - Bounded Witness Preview: `{report.witness.preview_input!r}`")
        lines.append("")

    lines.append("### Plain-English AST Explanation")
    lines.append("")
    lines.append(format_explanation_text(steps))
    return "\n".join(lines)


def _format_scan_terminal(report: CodebaseScanReport) -> str:
    lines: list[str] = [
        "========================================================================",
        f"  RegexRail Codebase ReDoS Audit · Grade {report.grade} ({report.score}/100)",
        "========================================================================",
        f"  Target            : {report.target}",
        f"  Files Scanned     : {report.files_scanned}",
        f"  Regexes Inspected : {report.regexes_inspected}",
        f"  Vulnerabilities   : {len(report.findings)}",
    ]
    if not report.findings:
        lines.append("\n  All inspected regular expressions are linear-time ReDoS safe!")
        return "\n".join(lines)

    lines.append("")
    for item in report.findings:
        lines.extend(
            [
                f"  [{item.rule_id}] {item.severity.upper()} {item.complexity} at {item.file_path}:{item.line}:{item.column}",
                f"    Pattern  : {item.pattern}",
                f"    Safe Fix : {item.safe_rewrite}",
            ]
        )
    return "\n".join(lines)


def _format_scan_markdown(report: CodebaseScanReport) -> str:
    lines: list[str] = [
        f"## RegexRail Codebase Audit (`{report.target}`)",
        "",
        f"- **Score**: **{report.score}/100 ({report.grade})**",
        f"- **Files Scanned**: {report.files_scanned} · **Regexes Inspected**: {report.regexes_inspected}",
        "",
    ]
    if not report.findings:
        lines.append("Zero ReDoS vulnerabilities detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Location | Rule | Complexity | Pattern | Recommended Safe Rewrite |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for f in report.findings:
        pat_esc = f.pattern.replace("|", r"\|")
        rw_esc = f.safe_rewrite.replace("|", r"\|")
        lines.append(
            f"| `{f.file_path}:{f.line}` | `{f.rule_id}` | **{f.severity.upper()}** `{f.complexity}` | `{pat_esc}` | `{rw_esc}` |"
        )
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="regexrail",
        description=(
            "Visual Regex Dark-Glass SVG Railroad Diagram Renderer, Thompson-NFA ReDoS "
            "Complexity Analyzer, Safe Witness Synthesizer, Browser Studio & MCP Server."
        ),
    )
    parser.add_argument("--version", action="version", version=f"regexrail {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    # regexrail inspect
    p_inspect = subparsers.add_parser(
        "inspect",
        help="Parse a regex, render an SVG railroad diagram, analyze ReDoS safety, and explain AST.",
    )
    p_inspect.add_argument("pattern", nargs="?", help="Regular expression pattern to inspect.")
    p_inspect.add_argument(
        "--demo",
        action="store_true",
        help="Run inspection on curated safe + vulnerable demo patterns.",
    )
    p_inspect.add_argument("--svg", type=str, default=None, help="Write SVG railroad diagram to path.")
    p_inspect.add_argument(
        "--theme",
        choices=("cyber", "amber", "blueprint"),
        default="cyber",
        help="Dark-glass SVG color theme (default: cyber).",
    )
    p_inspect.add_argument(
        "--format",
        choices=("terminal", "json", "markdown"),
        default="terminal",
        help="Report output format (default: terminal).",
    )
    p_inspect.add_argument(
        "--test-string",
        type=str,
        default=None,
        help="Optional sample input string to match against the pattern.",
    )

    # regexrail scan
    p_scan = subparsers.add_parser(
        "scan",
        help="Scan Python and JS/TS source files for vulnerable ReDoS regular expressions.",
    )
    p_scan.add_argument(
        "path",
        nargs="?",
        default=".",
        help="File or directory path to audit (default: current directory).",
    )
    p_scan.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Minimum severity that triggers non-zero exit code 1 (default: high).",
    )
    p_scan.add_argument(
        "--format",
        choices=("terminal", "json", "markdown"),
        default="terminal",
        help="Audit report output format (default: terminal).",
    )

    # regexrail studio
    p_studio = subparsers.add_parser(
        "studio",
        help="Launch interactive Browser Regex Railroad & ReDoS Studio on 127.0.0.1 (or export HTML).",
    )
    p_studio.add_argument("pattern", nargs="?", default=None, help="Optional initial regex pattern.")
    p_studio.add_argument("--demo", action="store_true", help="Preload interactive demo preset.")
    p_studio.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind address (default: 127.0.0.1).",
    )
    p_studio.add_argument("--port", type=int, default=8765, help="Bind TCP port (default: 8765).")
    p_studio.add_argument(
        "--theme",
        choices=("cyber", "amber", "blueprint"),
        default="cyber",
        help="Initial SVG railroad theme.",
    )
    p_studio.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the default web browser.",
    )
    p_studio.add_argument(
        "--export-html",
        type=str,
        default=None,
        help="Export a standalone offline HTML playground file and exit.",
    )

    # regexrail mcp
    subparsers.add_parser(
        "mcp",
        help="Start built-in stdio JSON-RPC 2.0 MCP server for coding agents.",
    )

    return parser


def _cmd_inspect(args: argparse.Namespace) -> int:
    if not args.pattern and not args.demo:
        print("Error: provide a PATTERN or pass `--demo`.", file=sys.stderr)
        return 2

    target_pattern = args.pattern if args.pattern is not None else DEMO_VULN_PATTERN
    try:
        parsed = parse_regex(target_pattern)
    except RegexSyntaxError as exc:
        print(f"RegexSyntaxError: {exc}", file=sys.stderr)
        return 2

    report = analyze_redos(parsed)
    steps = explain_regex(parsed)

    svg_saved: Path | None = None
    if args.svg:
        svg_saved = Path(args.svg)
        svg_saved.parent.mkdir(parents=True, exist_ok=True)
        svg_text = render_railroad_svg(parsed, theme=args.theme, show_header=True)
        svg_saved.write_text(svg_text, encoding="utf-8")

    if args.format == "json":
        payload: dict[str, object] = {
            "pattern": parsed.pattern,
            "group_count": parsed.group_count,
            "named_groups": parsed.named_groups,
            "inline_flags": sorted(parsed.inline_flags),
            "ast": ast_to_dict(parsed.root),
            "redos": report.to_dict(),
            "explanation": [s.to_dict() for s in steps],
            "svg_path": svg_saved.as_posix() if svg_saved else None,
        }
        if args.test_string is not None:
            payload["test_matches"] = evaluate_test_matches(
                parsed.pattern,
                args.test_string,
                flags_str="".join(sorted(parsed.inline_flags)),
                risk_level=report.risk_level,
                named_groups=parsed.named_groups,
            )
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    if args.format == "markdown":
        print(_format_inspect_markdown(parsed, report, steps))
        return 0

    print(_format_inspect_terminal(parsed, report, steps, svg_saved=svg_saved))
    if args.demo and args.pattern is None:
        safe_parsed = parse_regex(DEMO_SAFE_PATTERN)
        safe_report = analyze_redos(safe_parsed)
        safe_steps = explain_regex(safe_parsed)
        print("")
        print(_format_inspect_terminal(safe_parsed, safe_report, safe_steps))
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        report = scan_directory_for_redos(args.path)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    elif args.format == "markdown":
        print(_format_scan_markdown(report))
    else:
        print(_format_scan_terminal(report))

    threshold = _FAIL_ON_RANKS[args.fail_on]
    should_fail = any(_RISK_RANKS[f.severity] >= threshold for f in report.findings)
    return 1 if should_fail else 0


def _cmd_studio(args: argparse.Namespace) -> int:
    init_pattern = args.pattern if args.pattern is not None else DEMO_SAFE_PATTERN
    init_test = DEMO_SAFE_TEST_STRING if args.pattern is None else ""

    if args.export_html:
        out_file = export_studio_html(
            args.export_html,
            initial_pattern=init_pattern,
            initial_test_string=init_test,
            theme=args.theme,
        )
        print(f"Exported standalone RegexRail Playground HTML to {out_file.as_posix()}")
        return 0

    run_studio_server(
        host=args.host,
        port=args.port,
        initial_pattern=init_pattern,
        initial_test_string=init_test,
        theme=args.theme,
        open_browser=not args.no_browser,
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for `regexrail`."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "inspect":
        return _cmd_inspect(args)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "studio":
        return _cmd_studio(args)
    if args.command == "mcp":
        serve_mcp_stdio()
        return 0

    parser.print_help()
    return 0
