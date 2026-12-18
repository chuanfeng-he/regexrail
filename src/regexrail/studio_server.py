"""Zero-Build Interactive Browser Regex Railroad & ReDoS Studio (`127.0.0.1`) and Standalone HTML Exporter."""

from __future__ import annotations

import json
import re
import webbrowser
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from regexrail.railroad_svg import render_railroad_svg
from regexrail.redos_nfa import analyze_redos
from regexrail.regex_ast import RegexSyntaxError, explain_regex, parse_regex

DEMO_SAFE_PATTERN = (
    r"^https?://(?P<host>[a-z0-9.-]+)/(?P<version>v[1-9]\d*)/items/(?P<token>tok_[a-f0-9]{8,16})$"
)
DEMO_SAFE_TEST_STRING = "https://api.example.com/v2/items/tok_9f8a7b6c5d4e"
DEMO_VULN_PATTERN = r"^([a-zA-Z0-9]+)*$"


@dataclass(frozen=True)
class StudioPreset:
    """Curated interactive example for the RegexRail Browser Studio."""

    key: str
    label: str
    pattern: str
    test_string: str


STUDIO_PRESETS: tuple[StudioPreset, ...] = (
    StudioPreset(
        key="uri_router",
        label="API Token Router · Safe O(n)",
        pattern=DEMO_SAFE_PATTERN,
        test_string=DEMO_SAFE_TEST_STRING,
    ),
    StudioPreset(
        key="semver",
        label="SemVer Release Tag · Safe O(n)",
        pattern=r"^v?(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)(?:-(?P<pre>[0-9A-Za-z.-]+))?$",
        test_string="v2.14.0-rc.1",
    ),
    StudioPreset(
        key="nested_redos",
        label="Nested Quantifier · CRITICAL O(2^n)",
        pattern=DEMO_VULN_PATTERN,
        test_string="aaaaaaaaaaaa!",
    ),
    StudioPreset(
        key="alt_redos",
        label="Overlapping Alternation · CRITICAL O(2^n)",
        pattern=r"^(?P<slug>(\w|\d)+)$",
        test_string="111111111111!",
    ),
    StudioPreset(
        key="poly_redos",
        label="Overlapping Wildcards · HIGH O(n^2)",
        pattern=r"^.*:(?P<key>[a-z]+):.*$",
        test_string="env:prod:region:eu",
    ),
)


def _compile_re_flags(flags_str: str) -> int:
    compiled = 0
    if "i" in flags_str:
        compiled |= re.IGNORECASE
    if "m" in flags_str:
        compiled |= re.MULTILINE
    if "s" in flags_str:
        compiled |= re.DOTALL
    if "x" in flags_str:
        compiled |= re.VERBOSE
    return compiled


def evaluate_test_matches(
    pattern: str,
    test_string: str,
    *,
    flags_str: str = "",
    risk_level: str = "safe",
    named_groups: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Safely evaluate `pattern` against `test_string` with ReDoS length protection."""
    if not test_string:
        return {"matches": [], "shield_notice": None, "engine_note": None}

    shield_notice: str | None = None
    effective_text = test_string
    if risk_level == "critical" and len(test_string) > 20:
        effective_text = test_string[:20]
        shield_notice = (
            "ReDoS Shield active: input truncated to 20 chars because pattern has CRITICAL O(2^n) "
            "backtracking complexity. Apply the Safe Rewrite to test arbitrary-length inputs."
        )
    elif risk_level == "high" and len(test_string) > 160:
        effective_text = test_string[:160]
        shield_notice = (
            "ReDoS Shield active: input truncated to 160 chars because pattern has HIGH polynomial "
            "backtracking complexity."
        )
    elif len(test_string) > 4096:
        effective_text = test_string[:4096]

    index_to_name: dict[int, str] = {}
    if named_groups:
        for g_name, g_idx in named_groups.items():
            index_to_name[g_idx] = g_name

    # Convert PCRE `(?<name>...)` to Python `(?P<name>...)` for stdlib `re` compatibility
    py_compat_pattern = re.sub(r"\(\?<([A-Za-z_][A-Za-z0-9_]*)>", r"(?P<\1>", pattern)

    try:
        compiled = re.compile(py_compat_pattern, _compile_re_flags(flags_str))
    except re.error as exc:
        return {
            "matches": [],
            "shield_notice": shield_notice,
            "engine_note": f"Python stdlib `re` note: {exc} (AST diagram & NFA analysis remain active)",
        }

    matches_out: list[dict[str, Any]] = []
    for idx, match in enumerate(compiled.finditer(effective_text)):
        if idx >= 25:
            break
        groups_list: list[dict[str, Any]] = []
        for g_idx in range(1, compiled.groups + 1):
            g_span = match.span(g_idx)
            groups_list.append(
                {
                    "index": g_idx,
                    "name": index_to_name.get(g_idx),
                    "value": match.group(g_idx),
                    "span": [g_span[0], g_span[1]],
                }
            )
        m_span = match.span(0)
        matches_out.append(
            {
                "match_index": idx + 1,
                "value": match.group(0),
                "span": [m_span[0], m_span[1]],
                "groups": groups_list,
            }
        )

    return {
        "matches": matches_out,
        "shield_notice": shield_notice,
        "engine_note": None,
    }


def evaluate_studio_payload(
    pattern: str,
    *,
    theme: str = "cyber",
    flags: str = "",
    test_string: str = "",
) -> dict[str, Any]:
    """Compute complete Studio inspection payload (SVG, ReDoS report, AST explanation, and live matches)."""
    clean_flags = "".join(ch for ch in flags if ch in "imsx")
    try:
        parsed = parse_regex(pattern, verbose=("x" in clean_flags))
    except RegexSyntaxError as exc:
        return {
            "ok": False,
            "error": str(exc),
            "position": exc.position,
            "pattern": pattern,
        }

    svg = render_railroad_svg(parsed, theme=theme, show_header=True)
    redos = analyze_redos(parsed)
    steps = explain_regex(parsed)
    effective_flags = clean_flags + "".join(sorted(parsed.inline_flags))
    match_info = evaluate_test_matches(
        pattern,
        test_string,
        flags_str=effective_flags,
        risk_level=redos.risk_level,
        named_groups=parsed.named_groups,
    )

    return {
        "ok": True,
        "pattern": pattern,
        "theme": theme,
        "flags": clean_flags,
        "group_count": parsed.group_count,
        "named_groups": parsed.named_groups,
        "svg": svg,
        "redos": redos.to_dict(),
        "explanation": [step.to_dict() for step in steps],
        "match_result": match_info,
    }


def build_studio_html(
    *,
    initial_pattern: str = DEMO_SAFE_PATTERN,
    initial_test_string: str = DEMO_SAFE_TEST_STRING,
    theme: str = "cyber",
    standalone: bool = False,
) -> str:
    """Render the self-contained single-page RegexRail Dark-Glass Studio HTML."""
    initial_payload = evaluate_studio_payload(
        initial_pattern,
        theme=theme,
        test_string=initial_test_string,
    )
    presets_bundle: list[dict[str, Any]] = []
    for preset in STUDIO_PRESETS:
        item: dict[str, Any] = {
            "key": preset.key,
            "label": preset.label,
            "pattern": preset.pattern,
            "test_string": preset.test_string,
        }
        if standalone:
            item["precomputed"] = evaluate_studio_payload(
                preset.pattern,
                theme=theme,
                test_string=preset.test_string,
            )
        presets_bundle.append(item)

    boot_json = json.dumps(
        {
            "standalone": standalone,
            "initial": initial_payload,
            "initialTestString": initial_test_string,
            "presets": presets_bundle,
        },
        ensure_ascii=False,
    ).replace("</", "<\\/")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>RegexRail Studio — Visual Railroad Diagram &amp; ReDoS Complexity Analyzer</title>
<style>
  :root {{
    --bg: #050914;
    --panel: #0b1325;
    --panel-alt: #0f1b33;
    --border: #1e3354;
    --cyan: #22d3ee;
    --emerald: #34d399;
    --amber: #f59e0b;
    --rose: #fb7185;
    --violet: #a78bfa;
    --text: #f1f5f9;
    --muted: #94a3b8;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: radial-gradient(circle at 15% 0%, #0d1d3a 0%, var(--bg) 55%);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    min-height: 100vh;
  }}
  header {{
    padding: 16px 24px;
    border-bottom: 1px solid var(--border);
    background: rgba(8, 15, 30, 0.85);
    backdrop-filter: blur(10px);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }}
  .brand {{
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 800;
    font-size: 18px;
    letter-spacing: -0.02em;
  }}
  .brand-dot {{
    width: 11px;
    height: 11px;
    border-radius: 50%;
    background: var(--emerald);
    box-shadow: 0 0 12px var(--cyan);
  }}
  .preset-bar {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }}
  button, select {{
    background: var(--panel-alt);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 7px 12px;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    transition: border-color 0.15s, background 0.15s;
  }}
  button:hover, select:hover {{
    border-color: var(--cyan);
    background: #132342;
  }}
  .container {{
    max-width: 1380px;
    margin: 0 auto;
    padding: 20px 24px 40px;
    display: flex;
    flex-direction: column;
    gap: 18px;
  }}
  .control-card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 16px;
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
  }}
  .regex-input-wrap {{
    flex: 1 1 520px;
    display: flex;
    align-items: center;
    background: #050b18;
    border: 1.5px solid #26436e;
    border-radius: 10px;
    padding: 6px 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  .regex-input-wrap:focus-within {{
    border-color: var(--cyan);
    box-shadow: 0 0 0 3px rgba(34, 211, 238, 0.14);
  }}
  .slash-delim {{
    color: var(--cyan);
    font-weight: 700;
    font-size: 16px;
    user-select: none;
  }}
  #pattern-input {{
    flex: 1;
    background: transparent;
    border: none;
    outline: none;
    color: #ecfeff;
    font-family: inherit;
    font-size: 14.5px;
    padding: 4px 8px;
  }}
  .flag-group {{
    display: flex;
    gap: 5px;
  }}
  .flag-btn.active {{
    background: rgba(34, 211, 238, 0.18);
    border-color: var(--cyan);
    color: var(--cyan);
  }}
  .panel {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px;
  }}
  .panel-header {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 12px;
    gap: 10px;
  }}
  .panel-title {{
    font-size: 13px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
  }}
  #svg-viewport {{
    overflow-x: auto;
    padding: 6px 0;
    text-align: center;
  }}
  #svg-viewport svg {{
    max-width: 100%;
    height: auto;
  }}
  .grid-two {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
    gap: 18px;
  }}
  .badge {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 11px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 800;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  .badge-safe {{ background: rgba(52, 211, 153, 0.16); color: #6ee7b7; border: 1px solid #10b981; }}
  .badge-medium {{ background: rgba(251, 191, 36, 0.16); color: #fcd34d; border: 1px solid #f59e0b; }}
  .badge-high {{ background: rgba(251, 146, 60, 0.18); color: #fdba74; border: 1px solid #f97316; }}
  .badge-critical {{ background: rgba(251, 113, 133, 0.18); color: #fda4af; border: 1px solid #f43f5e; }}
  .error-banner {{
    display: none;
    background: rgba(244, 63, 94, 0.15);
    border: 1px solid #f43f5e;
    color: #fecdd3;
    padding: 10px 14px;
    border-radius: 10px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 13px;
  }}
  .rewrite-box {{
    margin-top: 12px;
    padding: 12px;
    border-radius: 10px;
    background: #071426;
    border: 1px solid #1e3a5f;
    font-size: 13px;
  }}
  .mono {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  .curve-bars {{
    display: flex;
    align-items: flex-end;
    gap: 12px;
    height: 74px;
    margin-top: 12px;
    padding: 8px 12px;
    background: #060d1b;
    border-radius: 8px;
    border: 1px solid #172a46;
  }}
  .bar-col {{
    flex: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 4px;
  }}
  .bar-fill {{
    width: 100%;
    max-width: 44px;
    border-radius: 4px 4px 0 0;
    background: linear-gradient(180deg, var(--rose), #be123c);
    min-height: 4px;
  }}
  #test-input {{
    width: 100%;
    min-height: 68px;
    background: #050b18;
    color: var(--text);
    border: 1px solid #26436e;
    border-radius: 10px;
    padding: 10px 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 13.5px;
    resize: vertical;
  }}
  .highlight-box {{
    margin-top: 10px;
    padding: 10px 12px;
    border-radius: 10px;
    background: #060e1d;
    border: 1px solid #192e4d;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 13.5px;
    white-space: pre-wrap;
    word-break: break-all;
  }}
  mark.match-hl {{
    background: rgba(34, 211, 238, 0.25);
    color: #ecfeff;
    border-bottom: 2px solid var(--cyan);
    border-radius: 3px;
    padding: 1px 2px;
  }}
  table.groups-tbl {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 10px;
    font-size: 12.5px;
  }}
  table.groups-tbl th, table.groups-tbl td {{
    text-align: left;
    padding: 6px 8px;
    border-bottom: 1px solid #172a46;
  }}
  .ast-list {{
    list-style: none;
    padding: 0;
    margin: 0;
    max-height: 320px;
    overflow-y: auto;
    font-size: 13px;
  }}
  .ast-list li {{
    padding: 5px 8px;
    border-bottom: 1px solid rgba(30, 51, 84, 0.45);
  }}
  .ast-tok {{
    color: var(--cyan);
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-weight: 600;
  }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <span class="brand-dot"></span>
    <span>RegexRail Studio</span>
    <span style="font-size:12px;color:var(--muted);font-weight:500;">SVG Railroad &amp; Thompson-NFA ReDoS Lab</span>
  </div>
  <div class="preset-bar" id="preset-bar"></div>
</header>

<div class="container">
  <div class="control-card">
    <div class="regex-input-wrap">
      <span class="slash-delim">/</span>
      <input id="pattern-input" type="text" spellcheck="false" autocomplete="off" aria-label="Regular expression pattern"/>
      <span class="slash-delim">/</span>
    </div>
    <div class="flag-group" id="flag-group">
      <button type="button" class="flag-btn" data-flag="i" title="Case-insensitive (i)">i</button>
      <button type="button" class="flag-btn" data-flag="m" title="Multiline ^$ (m)">m</button>
      <button type="button" class="flag-btn" data-flag="s" title="Dot matches newline (s)">s</button>
      <button type="button" class="flag-btn" data-flag="x" title="Verbose mode (x)">x</button>
    </div>
    <select id="theme-select" aria-label="Diagram theme">
      <option value="cyber">Theme: Cyber</option>
      <option value="amber">Theme: Amber</option>
      <option value="blueprint">Theme: Blueprint</option>
    </select>
    <button type="button" id="download-svg-btn">Export .SVG</button>
  </div>

  <div id="error-banner" class="error-banner"></div>

  <div class="panel">
    <div class="panel-header">
      <span class="panel-title">Vector SVG Railroad Syntax Diagram</span>
      <span id="nfa-stats" class="mono" style="font-size:12px;color:var(--muted);"></span>
    </div>
    <div id="svg-viewport"></div>
  </div>

  <div class="grid-two">
    <div class="panel">
      <div class="panel-header">
        <span class="panel-title">Thompson-NFA ReDoS Complexity Radar</span>
        <span id="redos-badge" class="badge badge-safe">SAFE · O(n)</span>
      </div>
      <div id="redos-body"></div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <span class="panel-title">Live Test-String &amp; Capture-Group Workbench</span>
        <span id="match-count" class="mono" style="font-size:12px;color:var(--cyan);">0 matches</span>
      </div>
      <textarea id="test-input" spellcheck="false" placeholder="Enter sample text to test matches and inspect numbered/named capture groups..."></textarea>
      <div id="shield-msg" style="display:none;margin-top:8px;font-size:12px;color:#fcd34d;"></div>
      <div id="highlight-preview" class="highlight-box"></div>
      <div id="groups-container"></div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header">
      <span class="panel-title">Plain-English Step-by-Step AST Breakdown</span>
    </div>
    <ul id="ast-list" class="ast-list"></ul>
  </div>
</div>

<script id="regexrail-boot" type="application/json">{boot_json}</script>
<script>
(() => {{
  const boot = JSON.parse(document.getElementById("regexrail-boot").textContent);
  const patternInput = document.getElementById("pattern-input");
  const testInput = document.getElementById("test-input");
  const themeSelect = document.getElementById("theme-select");
  const svgViewport = document.getElementById("svg-viewport");
  const errorBanner = document.getElementById("error-banner");
  const redosBadge = document.getElementById("redos-badge");
  const redosBody = document.getElementById("redos-body");
  const nfaStats = document.getElementById("nfa-stats");
  const astList = document.getElementById("ast-list");
  const highlightPreview = document.getElementById("highlight-preview");
  const groupsContainer = document.getElementById("groups-container");
  const matchCount = document.getElementById("match-count");
  const shieldMsg = document.getElementById("shield-msg");

  let currentSvg = "";
  let activeFlags = new Set();
  let lastPayload = boot.initial;
  let debounceTimer = null;

  function escHtml(str) {{
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }}

  // Build preset buttons
  const presetBar = document.getElementById("preset-bar");
  boot.presets.forEach((p) => {{
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = p.label;
    btn.addEventListener("click", () => {{
      patternInput.value = p.pattern;
      testInput.value = p.test_string;
      if (boot.standalone && p.precomputed) {{
        renderPayload(p.precomputed);
      }} else {{
        scheduleInspect();
      }}
    }});
    presetBar.appendChild(btn);
  }});

  document.querySelectorAll(".flag-btn").forEach((btn) => {{
    btn.addEventListener("click", () => {{
      const f = btn.dataset.flag;
      if (activeFlags.has(f)) {{
        activeFlags.delete(f);
        btn.classList.remove("active");
      }} else {{
        activeFlags.add(f);
        btn.classList.add("active");
      }}
      scheduleInspect();
    }});
  }});

  themeSelect.value = (boot.initial && boot.initial.theme) || "cyber";
  themeSelect.addEventListener("change", scheduleInspect);
  patternInput.value = (boot.initial && boot.initial.pattern) || "";
  testInput.value = boot.initialTestString || "";

  patternInput.addEventListener("input", scheduleInspect);
  testInput.addEventListener("input", () => {{
    if (boot.standalone) {{
      runClientSideMatch();
    }} else {{
      scheduleInspect();
    }}
  }});

  document.getElementById("download-svg-btn").addEventListener("click", () => {{
    if (!currentSvg) return;
    const blob = new Blob([currentSvg], {{ type: "image/svg+xml;charset=utf-8" }});
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "regexrail-diagram.svg";
    a.click();
    URL.revokeObjectURL(url);
  }});

  function scheduleInspect() {{
    if (boot.standalone) {{
      runClientSideMatch();
      return;
    }}
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(fetchInspect, 110);
  }}

  async function fetchInspect() {{
    try {{
      const resp = await fetch("/api/inspect", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{
          pattern: patternInput.value,
          theme: themeSelect.value,
          flags: Array.from(activeFlags).join(""),
          test_string: testInput.value,
        }}),
      }});
      const data = await resp.json();
      renderPayload(data);
    }} catch (err) {{
      errorBanner.style.display = "block";
      errorBanner.textContent = "Studio API connection error: " + String(err);
    }}
  }}

  function renderMatchHighlight(text, matches) {{
    if (!text) {{
      highlightPreview.innerHTML = '<span style="color:var(--muted);">Empty test string</span>';
      matchCount.textContent = "0 matches";
      groupsContainer.innerHTML = "";
      return;
    }}
    matchCount.textContent = matches.length + (matches.length === 1 ? " match" : " matches");
    let html = "";
    let cursor = 0;
    matches.forEach((m) => {{
      const s = m.span[0];
      const e = m.span[1];
      if (s >= cursor && e >= s) {{
        html += escHtml(text.slice(cursor, s));
        html += '<mark class="match-hl">' + escHtml(text.slice(s, e)) + "</mark>";
        cursor = e;
      }}
    }});
    html += escHtml(text.slice(cursor));
    highlightPreview.innerHTML = html;

    if (!matches.length) {{
      groupsContainer.innerHTML = "";
      return;
    }}
    let tbl = '<table class="groups-tbl"><thead><tr><th>Match</th><th>Group</th><th>Span</th><th>Captured Value</th></tr></thead><tbody>';
    matches.forEach((m) => {{
      tbl += `<tr><td class="mono">#${{m.match_index}}</td><td class="mono" style="color:var(--cyan);">Full (#0)</td><td class="mono">[${{m.span[0]}}, ${{m.span[1]}}]</td><td class="mono">${{escHtml(m.value)}}</td></tr>`;
      (m.groups || []).forEach((g) => {{
        const gLabel = g.name ? `#${{g.index}} &lt;${{escHtml(g.name)}}&gt;` : `#${{g.index}}`;
        const gVal = g.value === null || g.value === undefined ? '<span style="color:var(--muted);">unmatched</span>' : escHtml(g.value);
        tbl += `<tr><td></td><td class="mono" style="color:var(--emerald);">${{gLabel}}</td><td class="mono">[${{g.span[0]}}, ${{g.span[1]}}]</td><td class="mono">${{gVal}}</td></tr>`;
      }});
    }});
    tbl += "</tbody></table>";
    groupsContainer.innerHTML = tbl;
  }}

  function runClientSideMatch() {{
    const text = testInput.value;
    const pat = patternInput.value.replace(/\\(\\?P<([A-Za-z_][A-Za-z0-9_]*)>/g, "(?<$1>");
    const risk = (lastPayload && lastPayload.redos && lastPayload.redos.risk_level) || "safe";
    const cappedText = (risk === "critical" && text.length > 20) ? text.slice(0, 20) : text;
    try {{
      const jsFlags = "g" + Array.from(activeFlags).filter((f) => "ims".includes(f)).join("");
      const rx = new RegExp(pat, jsFlags);
      const out = [];
      let m;
      let idx = 0;
      while ((m = rx.exec(cappedText)) !== null && idx < 25) {{
        idx += 1;
        const groups = [];
        for (let i = 1; i < m.length; i++) {{
          groups.push({{ index: i, name: null, value: m[i] ?? null, span: [m.index, m.index + (m[i] ? m[i].length : 0)] }});
        }}
        out.push({{ match_index: idx, value: m[0], span: [m.index, m.index + m[0].length], groups }});
        if (m[0].length === 0) rx.lastIndex += 1;
      }}
      renderMatchHighlight(cappedText, out);
    }} catch (_e) {{
      // Keep last state on unsupported JS syntax
    }}
  }}

  function renderPayload(data) {{
    if (!data.ok) {{
      errorBanner.style.display = "block";
      errorBanner.textContent = "Syntax Error: " + data.error;
      return;
    }}
    lastPayload = data;
    errorBanner.style.display = "none";
    currentSvg = data.svg;
    svgViewport.innerHTML = data.svg;

    const r = data.redos;
    nfaStats.textContent = `Thompson NFA: ${{r.nfa_states}} states · ${{r.nfa_transitions}} transitions · Grade ${{r.grade}} (${{r.score}}/100)`;

    const levelClass = {{
      safe: "badge-safe",
      low: "badge-safe",
      medium: "badge-medium",
      high: "badge-high",
      critical: "badge-critical",
    }}[r.risk_level] || "badge-safe";

    redosBadge.className = "badge " + levelClass;
    redosBadge.textContent = `${{r.risk_level.toUpperCase()}} · ${{r.complexity}}`;

    if (r.is_safe) {{
      redosBody.innerHTML = `
        <div style="color:#6ee7b7;font-size:14px;font-weight:600;margin-bottom:6px;">
          Linear-time Thompson-NFA compatible — zero catastrophic backtracking paths detected.
        </div>
        <div style="color:var(--muted);font-size:13px;">
          Every quantifier loop has bounded ambiguity (Star-Height &le; 1 or guarded by disjoint tokens / atomic locks).
        </div>`;
    }} else {{
      const f = r.findings[0];
      let witnessHtml = "";
      if (r.witness) {{
        const maxSteps = Math.max(...r.witness.curve.map((c) => c.steps), 1);
        const bars = r.witness.curve.map((c) => {{
          const hPct = Math.max(8, Math.round((c.steps / maxSteps) * 44));
          return `<div class="bar-col">
            <span class="mono" style="font-size:10px;color:#fda4af;">${{c.steps}}${{c.capped ? "+" : ""}}</span>
            <div class="bar-fill" style="height:${{hPct}}px;"></div>
            <span class="mono" style="font-size:10px;color:var(--muted);">n=${{c.pump_count}}</span>
          </div>`;
        }}).join("");
        witnessHtml = `
          <div style="margin-top:10px;font-size:12.5px;color:var(--muted);">
            Bounded Witness: <code class="mono" style="color:#fda4af;">${{escHtml(JSON.stringify(r.witness.preview_input))}}</code>
            (growth: <strong style="color:#fda4af;">${{r.witness.growth_ratio}}x</strong> in ${{r.witness.sim_elapsed_ms}} ms)
          </div>
          <div class="curve-bars">${{bars}}</div>`;
      }}
      redosBody.innerHTML = `
        <div style="font-size:14px;font-weight:700;color:#fda4af;">[${{escHtml(f.rule_id)}}] ${{escHtml(f.title)}}</div>
        <div style="margin-top:6px;font-size:13px;color:var(--text);">${{escHtml(f.explanation)}}</div>
        <div style="margin-top:6px;font-size:12.5px;color:var(--muted);">
          Vulnerable Sub-Expression: <code class="mono" style="color:#fbbf24;">${{escHtml(f.vulnerable_token)}}</code>
        </div>
        ${{witnessHtml}}
        <div class="rewrite-box">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <span style="color:var(--emerald);font-weight:700;">Recommended Safe Rewrite:</span>
            <button type="button" id="apply-rewrite-btn" style="border-color:var(--emerald);color:var(--emerald);">Apply Safe Rewrite</button>
          </div>
          <div class="mono" style="margin-top:6px;color:#ecfeff;word-break:break-all;">${{escHtml(r.recommended_pattern)}}</div>
        </div>`;
      const applyBtn = document.getElementById("apply-rewrite-btn");
      if (applyBtn) {{
        applyBtn.addEventListener("click", () => {{
          patternInput.value = r.recommended_pattern;
          scheduleInspect();
        }});
      }}
    }}

    if (data.match_result) {{
      if (data.match_result.shield_notice) {{
        shieldMsg.style.display = "block";
        shieldMsg.textContent = data.match_result.shield_notice;
      }} else if (data.match_result.engine_note) {{
        shieldMsg.style.display = "block";
        shieldMsg.textContent = data.match_result.engine_note;
      }} else {{
        shieldMsg.style.display = "none";
      }}
      renderMatchHighlight(testInput.value, data.match_result.matches || []);
    }}

    astList.innerHTML = (data.explanation || []).map((step) => {{
      const pad = step.depth * 18;
      const tok = step.token ? escHtml(step.token) : "ε";
      return `<li style="padding-left:${{8 + pad}}px;"><span class="ast-tok">${{tok}}</span> &mdash; ${{escHtml(step.summary)}}</li>`;
    }}).join("");
  }}

  renderPayload(boot.initial);
}})();
</script>
</body>
</html>
"""


def export_studio_html(
    output_path: str | Path,
    *,
    initial_pattern: str = DEMO_SAFE_PATTERN,
    initial_test_string: str = DEMO_SAFE_TEST_STRING,
    theme: str = "cyber",
) -> Path:
    """Export a standalone zero-server HTML Regex Railroad & ReDoS Playground."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    html = build_studio_html(
        initial_pattern=initial_pattern,
        initial_test_string=initial_test_string,
        theme=theme,
        standalone=True,
    )
    dest.write_text(html, encoding="utf-8")
    return dest


def create_studio_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    initial_pattern: str = DEMO_SAFE_PATTERN,
    initial_test_string: str = DEMO_SAFE_TEST_STRING,
    theme: str = "cyber",
) -> ThreadingHTTPServer:
    """Create a `ThreadingHTTPServer` bound to `host:port` serving RegexRail Studio."""
    page_html = build_studio_html(
        initial_pattern=initial_pattern,
        initial_test_string=initial_test_string,
        theme=theme,
        standalone=False,
    ).encode("utf-8")

    class StudioRequestHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            # Suppress noisy per-keystroke access logs
            return

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", page_html)
                return
            if path == "/api/health":
                payload = json.dumps({"status": "ok", "service": "regexrail-studio"}).encode("utf-8")
                self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", payload)
                return
            self._send_bytes(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"Not Found")

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path != "/api/inspect":
                self._send_bytes(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"Not Found")
                return

            raw_len = int(self.headers.get("Content-Length", "0") or "0")
            if raw_len < 0 or raw_len > 262_144:
                err = json.dumps({"ok": False, "error": "Payload too large"}).encode("utf-8")
                self._send_bytes(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "application/json", err)
                return

            raw_body = self.rfile.read(raw_len)
            try:
                req = json.loads(raw_body.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                err = json.dumps({"ok": False, "error": "Invalid JSON body"}).encode("utf-8")
                self._send_bytes(HTTPStatus.BAD_REQUEST, "application/json", err)
                return

            if not isinstance(req, dict):
                err = json.dumps({"ok": False, "error": "Expected JSON object"}).encode("utf-8")
                self._send_bytes(HTTPStatus.BAD_REQUEST, "application/json", err)
                return

            pat = str(req.get("pattern", ""))
            req_theme = str(req.get("theme", theme))
            req_flags = str(req.get("flags", ""))
            req_test = str(req.get("test_string", ""))

            result = evaluate_studio_payload(
                pat,
                theme=req_theme,
                flags=req_flags,
                test_string=req_test,
            )
            encoded = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", encoded)

    return ThreadingHTTPServer((host, port), StudioRequestHandler)


def run_studio_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    initial_pattern: str = DEMO_SAFE_PATTERN,
    initial_test_string: str = DEMO_SAFE_TEST_STRING,
    theme: str = "cyber",
    open_browser: bool = True,
) -> None:
    """Start the interactive local RegexRail Studio HTTP server on `127.0.0.1`."""
    server = create_studio_server(
        host=host,
        port=port,
        initial_pattern=initial_pattern,
        initial_test_string=initial_test_string,
        theme=theme,
    )
    raw_host, actual_port = server.server_address[0], server.server_address[1]
    actual_host = (
        raw_host.decode("utf-8", errors="replace")
        if isinstance(raw_host, (bytes, bytearray))
        else str(raw_host)
    )
    url = f"http://{actual_host}:{actual_port}/"
    print(f"RegexRail Studio listening on {url} (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping RegexRail Studio...")
    finally:
        server.server_close()
