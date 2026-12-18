# Changelog

All notable changes to `regexrail` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-18

### Added
- **Pure-Python Recursive-Descent Regex AST Parser (`regexrail.regex_ast`)**: Forward-compatible across Python 3.10–3.15+ with zero `sre_parse` / `re._parser` dependencies; supports alternation, quantifiers (greedy, lazy, possessive `*+`), capturing/named/non-capturing/atomic `(?>...)` groups, inline & scoped flags, lookarounds, POSIX & bracket character classes, backreferences, Unicode escapes, and plain-English AST explanations (`explain_regex`).
- **Dark-Glass Vector SVG Railroad Renderer (`regexrail.railroad_svg`)**: Bottom-up bounding-box layout engine with smooth cubic-Bezier alternation S-curves, bypass & loop-back quantifier rails, group bounding frames, `○──` / `──◎` terminals, and `cyber`, `amber`, and `blueprint` themes.
- **Thompson-NFA ReDoS Complexity Analyzer (`regexrail.redos_nfa`)**: Static detection for nested quantifiers (`REDOS001` $O(2^n)$), overlapping alternation loops (`REDOS002` $O(2^n)$), polynomial overlapping wildcards (`REDOS003` $O(n^2) / O(n^3)$), and backreference risks (`REDOS004`), paired with bounded `(prefix, pump_unit, fail_suffix)` witness synthesis (`n = 4, 8, 12, 16`) and safe rewrites.
- **Codebase ReDoS Scanner (`regexrail scan`)**: Python `ast` and JS/TS regex-literal scanner for repository-wide CI auditing.
- **Interactive Browser Playground (`regexrail studio`) & Standalone HTML Export (`--export-html`)**: Live `127.0.0.1` dark-glass railroad diagram studio, ReDoS radar, and capture-group highlighter.
- **Stdio MCP Server (`regexrail mcp`)**: Exposes `regex_analyze_safety`, `regex_render_railroad_svg`, and `regex_scan_codebase` over NDJSON and `Content-Length` framing.
