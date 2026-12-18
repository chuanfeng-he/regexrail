# AGENTS.md — Coding Agent Guide for `regexrail`

## Overview
`regexrail` is a zero-dependency Python (`>=3.10`) CLI, library, interactive Browser Studio, and `stdio` MCP server that parses regular expressions into a forward-compatible recursive-descent AST, renders XML-valid dark-glass vector SVG railroad diagrams, and statically detects catastrophic backtracking (ReDoS) complexity (`O(n^2)`, `O(n^3)`, `O(2^n)`) with bounded witness synthesis and safe rewrites.

## Repository Layout
- `pyproject.toml`: Hatchling build config, strict `mypy` (`3.10`), `ruff`, and `pytest` settings.
- `src/regexrail/regex_ast.py`: Pure-Python deterministic recursive-descent regex AST parser (zero private `sre_parse` / `re._parser` stdlib internals) and plain-English AST explainer (`explain_regex`).
- `src/regexrail/railroad_svg.py`: Bottom-up bounding-box dark-glass SVG railroad diagram renderer (`render_railroad_svg`) with `cyber`, `amber`, and `blueprint` themes.
- `src/regexrail/redos_nfa.py`: Thompson-NFA compiler, bounded step-counting backtracking simulator, static star-height & overlap ReDoS analyzer (`analyze_redos`), safe witness synthesizer, and Python/JS/TS codebase scanner (`scan_directory_for_redos`).
- `src/regexrail/studio_server.py`: Local `127.0.0.1` interactive Browser Regex Railroad & ReDoS Studio plus `--export-html` standalone offline playground generator.
- `src/regexrail/mcp_server.py`: Stdio JSON-RPC 2.0 MCP server (`regex_analyze_safety`, `regex_render_railroad_svg`, `regex_scan_codebase`).
- `src/regexrail/cli.py`: CLI entry point (`regexrail inspect`, `scan`, `studio`, `mcp`).
- `tests/`: Cross-platform `pytest` test suite.

## Engineering Rules
- **Zero runtime dependencies** on Python 3.11+ (stdlib only; `tomli` backport on `<3.11`).
- **No private CPython regex internals**: Never import `sre_parse`, `sre_constants`, or `re._parser`; all AST parsing lives in `src/regexrail/regex_ast.py`.
- **Non-hanging ReDoS safety**: Static complexity analysis and bounded NFA step simulation (`n = 4, 8, 12, 16` with hard step caps) must complete in milliseconds and never feed untrusted exponential inputs to unbounded backtracking engines.
- **Security & Privacy**: Bind Web Studio strictly to `127.0.0.1` by default and never embed local usernames, hostnames, home paths, or real credentials.

## Verification Commands
```bash
ruff check src tests
mypy --strict --python-version 3.10 -p regexrail
pytest -v
```
