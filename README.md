<div align="center">

# `regexrail`

**Visual Regex Dark-Glass SVG Railroad Diagram Renderer, Thompson-NFA Catastrophic-Backtracking (ReDoS) Complexity Analyzer, Safe Witness Synthesizer, Interactive Browser Playground & `stdio` MCP Server — zero dependencies.**

[![CI](https://github.com/chuanfeng-he/regexrail/actions/workflows/ci.yml/badge.svg)](https://github.com/chuanfeng-he/regexrail/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-38bdf8.svg)](https://github.com/chuanfeng-he/regexrail)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-34d399.svg)](https://github.com/chuanfeng-he/regexrail)
[![License: MIT](https://img.shields.io/badge/license-MIT-a78bfa.svg)](LICENSE)
![ReDoS Safe Badge](assets/badge.svg)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-chuanfeng-he-regexrail-955a7ead/badge.svg)](https://www.tensorblock.co/mcp/servers/github-chuanfeng-he-regexrail-955a7ead)

[English](README.md) · [简体中文](README.zh-CN.md)

<img src="assets/demo.svg" alt="RegexRail Visual SVG Railroad Diagram and Thompson-NFA ReDoS Complexity Radar" width="100%"/>

</div>

---

## Why `regexrail`?

Opaque regular expressions fail in two expensive ways:
1. **Unreadable syntax walls** during code review — nested lookarounds, named capture groups, and lazy/possessive quantifiers are hard to verify by eye.
2. **Catastrophic Backtracking (ReDoS)** in production — a single nested quantifier (`^([a-zA-Z0-9]+)*$`) or overlapping alternation (`^(\w|\d)+$`) turns a 32-byte malformed request into $2^{32}$ backtracking steps, freezing worker threads.

`regexrail` solves both in a single **zero-dependency** Python (`>=3.10`) tool:

- **100% Forward-Compatible Pure-Python Regex AST (`regex_ast.py`)**: Clean deterministic recursive-descent parser supporting Python, PCRE, and JS constructs (including Python 3.11+ atomic groups `(?>...)` and possessive quantifiers `*+`, `++`) — **zero** reliance on deprecated CPython private `sre_parse` / `re._parser` internals.
- **Dark-Glass Vector SVG Railroad Diagrams (`railroad_svg.py`)**: Exact bottom-up box layout with cubic-Bezier S-curve alternations, bypass & loop-back quantifier rails, group frames, and `cyber`, `amber`, and `blueprint` themes ready to embed directly in GitHub `README.md` and PR comments.
- **Non-Hanging Thompson-NFA ReDoS Analyzer (`redos_nfa.py`)**: Statically detects $O(2^n)$ Star-Height $\ge 2$ nested quantifiers, $O(2^n)$ overlapping alternations, $O(n^2)/O(n^3)$ overlapping unbounded wildcards, and backreference risks — synthesizing a bounded `(prefix, pump_unit, fail_suffix)` witness (`n = 4, 8, 12, 16` step-capped in `<15 ms`) plus a concrete **Safe Rewrite**.
- **Repository Scanner (`regexrail scan`)**: Walks `.py` files (via Python `ast` inspecting `re.compile` / `re.search` / etc.) and `.js`/`.ts`/`.tsx`/`.jsx` files (`/pattern/flags` and `new RegExp(...)`) in CI.
- **Zero-Build Browser Studio & `stdio` MCP Server**: Launch an interactive local playground on `127.0.0.1` (`regexrail studio --demo`), export an offline HTML playground (`--export-html`), or wire `regexrail mcp` into Claude Code, Cursor, or Windsurf so AI agents verify regex safety before committing.

---

## Vector Railroad Diagram Example

Generated directly via `regexrail inspect '^https?://(?P<host>[a-z0-9.-]+)/(?P<id>tok_[a-f0-9]{8,32})$' --svg assets/railroad-example.svg`:

<div align="center">
  <img src="assets/railroad-example.svg" alt="Railroad Diagram Example" width="100%"/>
</div>

---

## Installation

```bash
pip install regexrail
```

Or run instantaneously with `uvx` / `pipx`:

```bash
uvx regexrail inspect --demo
```

---

## Quickstart CLI

### 1. Inspect a Regex, Render an SVG Diagram & Check ReDoS Complexity

```bash
# Render a dark-glass SVG railroad diagram (themes: cyber | amber | blueprint)
regexrail inspect '^https?://(?P<host>[a-z0-9.-]+)/(?P<id>tok_[a-f0-9]{8,32})$' \
  --svg railroad.svg \
  --theme cyber

# Inspect a vulnerable nested-quantifier regex and synthesize a bounded witness + safe fix
regexrail inspect '^([a-zA-Z0-9]+)*$' --format terminal

# Emit structured JSON or Markdown for PR review comments
regexrail inspect '^(\w+\s?)+$' --format markdown
```

### 2. Scan an Entire Python / TypeScript Codebase for ReDoS

```bash
# Fail CI if any HIGH (O(n^2)+) or CRITICAL (O(2^n)) regex literal is found
regexrail scan src/ --fail-on high

# Export machine-readable JSON audit report
regexrail scan . --format json --fail-on none
```

### 3. Launch the Interactive Browser Railroad & ReDoS Studio

```bash
# Start live local Studio on http://127.0.0.1:8765
regexrail studio --demo

# Export a 100% standalone offline HTML playground
regexrail studio --demo --export-html playground.html
```

---

## ReDoS Detection Matrix

| Rule ID | Complexity | Severity | Pattern Archetype | Example Vulnerable Regex | Recommended Safe Rewrite |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REDOS001` | $O(2^n)$ | **CRITICAL** | Star-Height $\ge 2$ / Nested Quantifiers | `^([a-zA-Z0-9]+)*$` | `^[a-zA-Z0-9]*$` or `^(?>[a-zA-Z0-9]+)*$` |
| `REDOS002` | $O(2^n)$ | **CRITICAL** | Overlapping Alternation Inside Quantifier | `^(\w\|\d)+$` | `^\w+$` or `^(?>\w\|\d)+$` |
| `REDOS003` | $O(n^2) / O(n^3)$ | **HIGH** | Overlapping Unbounded Wildcards | `\s*.*\s*$` | `^(?>\s*)(?>.*)\s*$` |
| `REDOS004` | $O(n^2)$–$O(2^n)$ | **MEDIUM / CRITICAL** | Backreference Inside / After Repeater | `^((a+)\2)+$` | Refactor via deterministic parser or atomic prefix |

> **Atomic & Possessive Lock Awareness**: `regexrail` models Python 3.11+ / PCRE atomic groups `(?>...)` and possessive quantifiers (`*+`, `++`, `?+`), recognizing that `^(?>a+)+$` and `^(a++)+$` lock inner matches and run in linear $O(n)$ time!

---

## Python Library API

```python
from regexrail import analyze_redos, explain_regex, parse_regex, render_railroad_svg

parsed = parse_regex(r"^([a-zA-Z0-9]+)*$")
svg_markup = render_railroad_svg(parsed, theme="cyber")

report = analyze_redos(parsed)
print(report.risk_level, report.complexity)       # critical O(2^n)
print(report.recommended_pattern)                 # ^[a-zA-Z0-9]*$
if report.witness:
    print(report.witness.preview_input)           # 'aaaaaaaaaaaaaaaa!'
    print([(p.pump_count, p.steps) for p in report.witness.curve])

for step in explain_regex(parsed):
    print("  " * step.depth + f"{step.token}: {step.summary}")
```

---

## Model Context Protocol (`stdio` MCP Server)

Give Claude Code, Cursor, Windsurf, or any MCP-compatible coding agent native regex safety & railroad visualization tools (supports both NDJSON and `Content-Length` framing):

```json
{
  "mcpServers": {
    "regexrail": {
      "command": "regexrail",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP tools:
- `regex_analyze_safety`: Returns ReDoS risk grade (`O(n)` vs `O(2^n)`), NFA state/transition counts, bounded witness curve (`n = 4, 8, 12, 16`), safe rewrite, plain-English AST breakdown, and optional test-string capture groups.
- `regex_render_railroad_svg`: Renders XML-valid dark-glass SVG railroad diagrams (`cyber`, `amber`, `blueprint`).
- `regex_scan_codebase`: Audits `.py` and `.js`/`.ts`/`.tsx`/`.jsx` files for ReDoS regex literals.

---

## GitHub Action Integration

```yaml
- name: Audit repository regexes & render railroad diagram
  uses: chuanfeng-he/regexrail@v0.1.0
  with:
    path: "src"
    fail-on: "high"
    pattern: '^https?://(?P<host>[a-z0-9.-]+)/(?P<id>tok_[a-f0-9]{8,32})$'
    svg-output: "docs/api-route-regex.svg"
    theme: "cyber"
```

---

## Configuration (`.regexrail.toml` or `pyproject.toml`)

```toml
[tool.regexrail]
ignore_paths = ["tests/fixtures/*", "legacy/*"]
ignore_rules = []
```

---

## License

MIT License — see [LICENSE](LICENSE).
