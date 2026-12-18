"""Recursive Box-Layout Dark-Glass Vector SVG Railroad (Syntax) Diagram Renderer.

Computes exact bottom-up bounding boxes `(width, height, baseline_y)` for literals,
character classes, parallel alternation branches with smooth cubic-Bezier S-curves,
bypass & loop-back quantifier tracks, group bounding frames, and `○──` / `──◎` terminals.
"""

from __future__ import annotations

from dataclasses import dataclass
from html import escape
from typing import Literal

from regexrail.regex_ast import (
    AlternationNode,
    AnchorNode,
    BackrefNode,
    CharClassNode,
    DotNode,
    FlagsNode,
    GroupNode,
    LiteralNode,
    LookaroundNode,
    ParsedRegex,
    QuantifierNode,
    RegexNode,
    SequenceNode,
    ShorthandNode,
    format_char_display,
    parse_regex,
)

ThemeName = Literal["cyber", "amber", "blueprint"]


@dataclass(frozen=True)
class RailroadTheme:
    """Color palette for SVG railroad diagram themes."""

    name: str
    bg_start: str
    bg_end: str
    grid_dot: str
    panel_border: str
    rail: str
    rail_loop: str
    text_main: str
    text_muted: str
    lit_fill: str
    lit_stroke: str
    lit_text: str
    cls_fill: str
    cls_stroke: str
    cls_text: str
    anc_fill: str
    anc_stroke: str
    anc_text: str
    ref_fill: str
    ref_stroke: str
    ref_text: str
    grp_fill: str
    grp_stroke: str
    grp_label: str
    atomic_stroke: str
    quant_fill: str
    quant_stroke: str
    quant_text: str
    terminal_stroke: str
    terminal_core: str


THEMES: dict[str, RailroadTheme] = {
    "cyber": RailroadTheme(
        name="cyber",
        bg_start="#060b16",
        bg_end="#0b1325",
        grid_dot="#1e293b",
        panel_border="#1e3a5f",
        rail="#38bdf8",
        rail_loop="#34d399",
        text_main="#f1f5f9",
        text_muted="#94a3b8",
        lit_fill="#0c1e35",
        lit_stroke="#22d3ee",
        lit_text="#ecfeff",
        cls_fill="#082824",
        cls_stroke="#34d399",
        cls_text="#d1fae5",
        anc_fill="#1e1538",
        anc_stroke="#a78bfa",
        anc_text="#ede9fe",
        ref_fill="#311326",
        ref_stroke="#fb7185",
        ref_text="#ffe4e6",
        grp_fill="rgba(15, 23, 42, 0.55)",
        grp_stroke="#334155",
        grp_label="#7dd3fc",
        atomic_stroke="#10b981",
        quant_fill="#0f172a",
        quant_stroke="#34d399",
        quant_text="#6ee7b7",
        terminal_stroke="#22d3ee",
        terminal_core="#34d399",
    ),
    "amber": RailroadTheme(
        name="amber",
        bg_start="#0c0a09",
        bg_end="#181310",
        grid_dot="#292524",
        panel_border="#573d1c",
        rail="#f59e0b",
        rail_loop="#fbbf24",
        text_main="#fef3c7",
        text_muted="#a8a29e",
        lit_fill="#26190a",
        lit_stroke="#f59e0b",
        lit_text="#fffbeb",
        cls_fill="#1f2410",
        cls_stroke="#a3e635",
        cls_text="#ecfccb",
        anc_fill="#2b141d",
        anc_stroke="#fb7185",
        anc_text="#ffe4e6",
        ref_fill="#2e160d",
        ref_stroke="#fb923c",
        ref_text="#ffedd5",
        grp_fill="rgba(28, 25, 23, 0.55)",
        grp_stroke="#57534e",
        grp_label="#fcd34d",
        atomic_stroke="#a3e635",
        quant_fill="#1c1917",
        quant_stroke="#fbbf24",
        quant_text="#fde68a",
        terminal_stroke="#f59e0b",
        terminal_core="#fbbf24",
    ),
    "blueprint": RailroadTheme(
        name="blueprint",
        bg_start="#061a2e",
        bg_end="#0a2744",
        grid_dot="#163e64",
        panel_border="#2563eb",
        rail="#93c5fd",
        rail_loop="#7dd3fc",
        text_main="#f0f9ff",
        text_muted="#93c5fd",
        lit_fill="#0d3158",
        lit_stroke="#e0f2fe",
        lit_text="#ffffff",
        cls_fill="#0b3b59",
        cls_stroke="#38bdf8",
        cls_text="#e0f2fe",
        anc_fill="#172d5c",
        anc_stroke="#a5b4fc",
        anc_text="#e0e7ff",
        ref_fill="#2b2554",
        ref_stroke="#c4b5fd",
        ref_text="#ede9fe",
        grp_fill="rgba(8, 32, 56, 0.55)",
        grp_stroke="#3b82f6",
        grp_label="#bae6fd",
        atomic_stroke="#38bdf8",
        quant_fill="#082038",
        quant_stroke="#7dd3fc",
        quant_text="#e0f2fe",
        terminal_stroke="#e0f2fe",
        terminal_core="#38bdf8",
    ),
}


@dataclass(frozen=True)
class LayoutBox:
    """Bottom-up laid-out railroad sub-diagram in local `(0, 0) .. (width, height)` coordinates."""

    width: float
    height: float
    baseline_y: float
    svg: str


def get_theme(theme: str) -> RailroadTheme:
    """Return a `RailroadTheme` by name, defaulting cleanly to `'cyber'`."""
    return THEMES.get(theme.lower(), THEMES["cyber"])


def _xml_text(value: str) -> str:
    return escape(value, quote=True)


def _mono_width(text: str, char_px: float = 7.8) -> float:
    return len(text) * char_px


def _translate(box_svg: str, dx: float, dy: float) -> str:
    if abs(dx) < 0.01 and abs(dy) < 0.01:
        return box_svg
    return f'<g transform="translate({dx:.1f},{dy:.1f})">{box_svg}</g>'


def _render_pill_box(
    *,
    label: str,
    badge: str | None,
    fill: str,
    stroke: str,
    text_color: str,
    badge_color: str,
    rx: float = 8.0,
    min_width: float = 44.0,
    dashed: bool = False,
) -> LayoutBox:
    label_w = _mono_width(label, 8.0) + 22.0
    badge_w = (_mono_width(badge, 6.6) + 18.0) if badge else 0.0
    width = max(min_width, label_w, badge_w)
    height = 42.0 if badge else 32.0
    baseline_y = height / 2.0
    dash_attr = ' stroke-dasharray="4 3"' if dashed else ""

    parts: list[str] = [
        f'<rect x="0" y="0" width="{width:.1f}" height="{height:.1f}" rx="{rx:.1f}" '
        f'fill="{fill}" stroke="{stroke}" stroke-width="1.5"{dash_attr}/>'
    ]
    if badge:
        parts.append(
            f'<text x="{width / 2.0:.1f}" y="13.0" text-anchor="middle" '
            f'fill="{badge_color}" font-size="9.5" font-weight="700" '
            f'font-family="ui-sans-serif,system-ui,-apple-system,sans-serif">{_xml_text(badge)}</text>'
        )
        parts.append(
            f'<text x="{width / 2.0:.1f}" y="30.5" text-anchor="middle" '
            f'fill="{text_color}" font-size="12.5" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace">{_xml_text(label)}</text>'
        )
    else:
        parts.append(
            f'<text x="{width / 2.0:.1f}" y="{baseline_y + 4.5:.1f}" text-anchor="middle" '
            f'fill="{text_color}" font-size="12.5" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace">{_xml_text(label)}</text>'
        )
    return LayoutBox(width=width, height=height, baseline_y=baseline_y, svg="".join(parts))


def _format_quantifier_badge(node: QuantifierNode) -> str:
    lo, hi = node.min_count, node.max_count
    if lo == 0 and hi is None:
        base = "0+"
    elif lo == 1 and hi is None:
        base = "1+"
    elif lo == 0 and hi == 1:
        base = "0..1"
    elif hi is None:
        base = f"{lo}+"
    elif lo == hi:
        base = f"×{lo}"
    else:
        base = f"{lo}..{hi}"

    if node.mode == "lazy":
        return f"{base} · lazy"
    if node.mode == "possessive":
        return f"{base} · possessive"
    return base


def _layout_node(node: RegexNode, theme: RailroadTheme) -> LayoutBox:
    if isinstance(node, LiteralNode):
        disp = f'"{format_char_display(node.char)}"'
        return _render_pill_box(
            label=disp,
            badge=None,
            fill=theme.lit_fill,
            stroke=theme.lit_stroke,
            text_color=theme.lit_text,
            badge_color=theme.text_muted,
            rx=7.0,
            min_width=38.0,
        )

    if isinstance(node, DotNode):
        return _render_pill_box(
            label="ANY",
            badge="WILDCARD .",
            fill=theme.cls_fill,
            stroke=theme.cls_stroke,
            text_color=theme.cls_text,
            badge_color=theme.cls_stroke,
            rx=8.0,
            min_width=74.0,
        )

    if isinstance(node, AnchorNode):
        anchor_titles = {
            "^": "START ^",
            "$": "END $",
            r"\b": r"WORD \b",
            r"\B": r"NON-WORD \B",
            r"\A": r"STR START \A",
            r"\Z": r"STR END \Z",
            r"\z": r"ABS END \z",
        }
        return _render_pill_box(
            label=anchor_titles.get(node.kind, node.raw),
            badge="ANCHOR",
            fill=theme.anc_fill,
            stroke=theme.anc_stroke,
            text_color=theme.anc_text,
            badge_color=theme.anc_stroke,
            rx=14.0,
            min_width=68.0,
        )

    if isinstance(node, ShorthandNode):
        shorthand_names = {
            r"\d": "digit [0-9]",
            r"\D": "non-digit",
            r"\w": "word [A-Za-z0-9_]",
            r"\W": "non-word",
            r"\s": "whitespace",
            r"\S": "non-space",
        }
        return _render_pill_box(
            label=shorthand_names.get(node.code, node.code),
            badge=f"CLASS {node.code}",
            fill=theme.cls_fill,
            stroke=theme.cls_stroke,
            text_color=theme.cls_text,
            badge_color=theme.cls_stroke,
            rx=8.0,
            min_width=86.0,
        )

    if isinstance(node, CharClassNode):
        inner = node.raw
        if inner.startswith("[^") and inner.endswith("]"):
            inner_body = inner[2:-1]
        elif inner.startswith("[") and inner.endswith("]"):
            inner_body = inner[1:-1]
        else:
            inner_body = inner
        if len(inner_body) > 22:
            inner_body = inner_body[:19] + "..."
        badge = "NONE OF [^]" if node.negated else "ONE OF []"
        return _render_pill_box(
            label=f"[{inner_body}]",
            badge=badge,
            fill=theme.cls_fill,
            stroke=theme.cls_stroke,
            text_color=theme.cls_text,
            badge_color=theme.cls_stroke,
            rx=8.0,
            min_width=82.0,
        )

    if isinstance(node, BackrefNode):
        ref_lbl = f"#{node.target}" if isinstance(node.target, int) else f"<{node.target}>"
        return _render_pill_box(
            label=ref_lbl,
            badge="BACKREF",
            fill=theme.ref_fill,
            stroke=theme.ref_stroke,
            text_color=theme.ref_text,
            badge_color=theme.ref_stroke,
            rx=10.0,
            min_width=76.0,
        )

    if isinstance(node, FlagsNode):
        return _render_pill_box(
            label=f"(?{node.flags})",
            badge="FLAGS",
            fill=theme.anc_fill,
            stroke=theme.anc_stroke,
            text_color=theme.anc_text,
            badge_color=theme.anc_stroke,
            rx=12.0,
            min_width=64.0,
            dashed=True,
        )

    if isinstance(node, SequenceNode):
        return _layout_sequence(node, theme)

    if isinstance(node, AlternationNode):
        return _layout_alternation(node, theme)

    if isinstance(node, QuantifierNode):
        return _layout_quantifier(node, theme)

    if isinstance(node, GroupNode):
        return _layout_group(node, theme)

    # LookaroundNode
    return _layout_lookaround(node, theme)


def _layout_sequence(node: SequenceNode, theme: RailroadTheme) -> LayoutBox:
    if not node.items:
        # Empty epsilon track
        svg = (
            f'<line x1="0" y1="12" x2="28" y2="12" stroke="{theme.rail}" '
            f'stroke-width="2" stroke-dasharray="3 3"/>'
        )
        return LayoutBox(width=28.0, height=24.0, baseline_y=12.0, svg=svg)

    # Coalesce consecutive LiteralNodes into compact quoted literal pills
    boxes: list[LayoutBox] = []
    idx = 0
    total = len(node.items)
    while idx < total:
        cur = node.items[idx]
        if isinstance(cur, LiteralNode):
            chars: list[str] = []
            while idx < total and isinstance(node.items[idx], LiteralNode):
                lit = node.items[idx]
                assert isinstance(lit, LiteralNode)
                chars.append(format_char_display(lit.char))
                idx += 1
            joined = "".join(chars)
            boxes.append(
                _render_pill_box(
                    label=f'"{joined}"',
                    badge="LITERAL" if len(joined) > 2 else None,
                    fill=theme.lit_fill,
                    stroke=theme.lit_stroke,
                    text_color=theme.lit_text,
                    badge_color=theme.lit_stroke,
                    rx=7.0,
                    min_width=40.0,
                )
            )
        else:
            boxes.append(_layout_node(cur, theme))
            idx += 1

    if len(boxes) == 1:
        return boxes[0]

    gap = 20.0
    baseline_y = max(b.baseline_y for b in boxes)
    below_y = max(b.height - b.baseline_y for b in boxes)
    height = baseline_y + below_y

    parts: list[str] = []
    cursor_x = 0.0
    for i, box in enumerate(boxes):
        dy = baseline_y - box.baseline_y
        parts.append(_translate(box.svg, cursor_x, dy))
        cursor_x += box.width
        if i + 1 < len(boxes):
            next_x = cursor_x + gap
            mid_x = (cursor_x + next_x) / 2.0
            parts.append(
                f'<line x1="{cursor_x:.1f}" y1="{baseline_y:.1f}" '
                f'x2="{next_x:.1f}" y2="{baseline_y:.1f}" '
                f'stroke="{theme.rail}" stroke-width="2" stroke-linecap="round"/>'
            )
            parts.append(
                f'<polygon points="{mid_x - 2.5:.1f},{baseline_y - 3.5:.1f} '
                f'{mid_x + 3.5:.1f},{baseline_y:.1f} '
                f'{mid_x - 2.5:.1f},{baseline_y + 3.5:.1f}" fill="{theme.rail}"/>'
            )
            cursor_x = next_x

    return LayoutBox(width=cursor_x, height=height, baseline_y=baseline_y, svg="".join(parts))


def _layout_alternation(node: AlternationNode, theme: RailroadTheme) -> LayoutBox:
    branch_boxes = [_layout_node(branch, theme) for branch in node.branches]
    curve_w = 28.0
    v_gap = 14.0
    inner_w = max(b.width for b in branch_boxes)
    total_w = inner_w + 2.0 * curve_w

    y_offsets: list[float] = []
    branch_rails: list[float] = []
    cur_y = 0.0
    for b in branch_boxes:
        y_offsets.append(cur_y)
        branch_rails.append(cur_y + b.baseline_y)
        cur_y += b.height + v_gap
    total_h = cur_y - v_gap

    # Align overall baseline symmetrically between first and last branch rails
    if len(branch_rails) % 2 == 1:
        baseline_y = branch_rails[len(branch_rails) // 2]
    else:
        baseline_y = (branch_rails[0] + branch_rails[-1]) / 2.0

    parts: list[str] = []
    for b, y_off, b_rail in zip(branch_boxes, y_offsets, branch_rails, strict=True):
        bx = curve_w + (inner_w - b.width) / 2.0
        right_join_x = curve_w + inner_w

        # Left cubic Bezier S-curve from (0, baseline_y) -> (curve_w, b_rail)
        parts.append(
            f'<path d="M 0 {baseline_y:.1f} '
            f'C {curve_w * 0.55:.1f} {baseline_y:.1f}, '
            f'{curve_w * 0.45:.1f} {b_rail:.1f}, '
            f'{curve_w:.1f} {b_rail:.1f} '
            f'L {bx:.1f} {b_rail:.1f}" '
            f'fill="none" stroke="{theme.rail}" stroke-width="2" stroke-linecap="round"/>'
        )

        # Render branch box
        parts.append(_translate(b.svg, bx, y_off))

        # Right extension + symmetric cubic Bezier S-curve back to (total_w, baseline_y)
        parts.append(
            f'<path d="M {bx + b.width:.1f} {b_rail:.1f} '
            f'L {right_join_x:.1f} {b_rail:.1f} '
            f'C {total_w - curve_w * 0.45:.1f} {b_rail:.1f}, '
            f'{total_w - curve_w * 0.55:.1f} {baseline_y:.1f}, '
            f'{total_w:.1f} {baseline_y:.1f}" '
            f'fill="none" stroke="{theme.rail}" stroke-width="2" stroke-linecap="round"/>'
        )

    return LayoutBox(width=total_w, height=total_h, baseline_y=baseline_y, svg="".join(parts))


def _layout_quantifier(node: QuantifierNode, theme: RailroadTheme) -> LayoutBox:
    child_box = _layout_node(node.child, theme)
    has_skip = node.min_count == 0
    has_loop = node.max_count is None or node.max_count > 1

    badge_text = _format_quantifier_badge(node)
    pill_w = max(44.0, _mono_width(badge_text, 7.0) + 18.0)
    pill_h = 18.0

    # Exact fixed-1 count `{1}`: render child with subtle badge rail
    if not has_skip and not has_loop:
        pad_x = 14.0
        total_w = child_box.width + 2.0 * pad_x
        parts = [
            f'<line x1="0" y1="{child_box.baseline_y:.1f}" x2="{pad_x:.1f}" y2="{child_box.baseline_y:.1f}" '
            f'stroke="{theme.rail}" stroke-width="2"/>',
            _translate(child_box.svg, pad_x, 0.0),
            f'<line x1="{pad_x + child_box.width:.1f}" y1="{child_box.baseline_y:.1f}" '
            f'x2="{total_w:.1f}" y2="{child_box.baseline_y:.1f}" '
            f'stroke="{theme.rail}" stroke-width="2"/>',
        ]
        return LayoutBox(
            width=total_w,
            height=child_box.height,
            baseline_y=child_box.baseline_y,
            svg="".join(parts),
        )

    pad_x = 28.0
    inner_w = max(child_box.width, pill_w + 26.0)
    total_w = inner_w + 2.0 * pad_x

    top_extra = 24.0 if has_skip else 0.0
    bot_extra = 34.0 if has_loop else (14.0 if node.mode != "greedy" else 0.0)

    child_x = pad_x + (inner_w - child_box.width) / 2.0
    child_y = top_extra
    baseline_y = child_y + child_box.baseline_y
    total_h = top_extra + child_box.height + bot_extra

    parts = [
        # Main straight rail into and out of child
        f'<line x1="0" y1="{baseline_y:.1f}" x2="{child_x:.1f}" y2="{baseline_y:.1f}" '
        f'stroke="{theme.rail}" stroke-width="2" stroke-linecap="round"/>',
        _translate(child_box.svg, child_x, child_y),
        f'<line x1="{child_x + child_box.width:.1f}" y1="{baseline_y:.1f}" '
        f'x2="{total_w:.1f}" y2="{baseline_y:.1f}" '
        f'stroke="{theme.rail}" stroke-width="2" stroke-linecap="round"/>',
    ]

    if has_skip:
        bypass_y = 9.0
        mid_x = total_w / 2.0
        parts.append(
            f'<path d="M 0 {baseline_y:.1f} '
            f'C {pad_x * 0.55:.1f} {baseline_y:.1f}, '
            f'{pad_x * 0.45:.1f} {bypass_y:.1f}, '
            f'{pad_x:.1f} {bypass_y:.1f} '
            f'L {total_w - pad_x:.1f} {bypass_y:.1f} '
            f'C {total_w - pad_x * 0.45:.1f} {bypass_y:.1f}, '
            f'{total_w - pad_x * 0.55:.1f} {baseline_y:.1f}, '
            f'{total_w:.1f} {baseline_y:.1f}" '
            f'fill="none" stroke="{theme.rail}" stroke-width="1.75" stroke-dasharray="5 3"/>'
        )
        parts.append(
            f'<polygon points="{mid_x - 3.0:.1f},{bypass_y - 3.5:.1f} '
            f'{mid_x + 3.5:.1f},{bypass_y:.1f} '
            f'{mid_x - 3.0:.1f},{bypass_y + 3.5:.1f}" fill="{theme.rail}"/>'
        )
        if not has_loop and node.mode != "greedy":
            # Optional `?` with lazy/possessive pill below child
            pill_x = (total_w - pill_w) / 2.0
            pill_y = top_extra + child_box.height + 2.0
            parts.append(
                f'<rect x="{pill_x:.1f}" y="{pill_y:.1f}" width="{pill_w:.1f}" height="15" rx="7.5" '
                f'fill="{theme.quant_fill}" stroke="{theme.quant_stroke}" stroke-width="1"/>'
                f'<text x="{total_w / 2.0:.1f}" y="{pill_y + 10.5:.1f}" text-anchor="middle" '
                f'fill="{theme.quant_text}" font-size="9.5" font-weight="700" '
                f'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace">{_xml_text(badge_text)}</text>'
            )

    if has_loop:
        loop_y = top_extra + child_box.height + 19.0
        loop_color = theme.atomic_stroke if node.mode == "possessive" else theme.rail_loop
        # Smooth loop-back track strictly bounded within [2, total_w - 2]
        parts.append(
            f'<path d="M {total_w - 16.0:.1f} {baseline_y:.1f} '
            f'C {total_w - 2.0:.1f} {baseline_y:.1f}, '
            f'{total_w - 2.0:.1f} {loop_y:.1f}, '
            f'{total_w - 18.0:.1f} {loop_y:.1f} '
            f'L 18.0 {loop_y:.1f} '
            f'C 2.0 {loop_y:.1f}, '
            f'2.0 {baseline_y:.1f}, '
            f'16.0 {baseline_y:.1f}" '
            f'fill="none" stroke="{loop_color}" stroke-width="1.85" stroke-linecap="round"/>'
        )
        # Leftward reverse arrow on the loop-back track
        arrow_x = max(22.0, (total_w - pill_w) / 2.0 - 10.0)
        parts.append(
            f'<polygon points="{arrow_x + 3.5:.1f},{loop_y - 3.8:.1f} '
            f'{arrow_x - 3.5:.1f},{loop_y:.1f} '
            f'{arrow_x + 3.5:.1f},{loop_y + 3.8:.1f}" fill="{loop_color}"/>'
        )
        # Centered quantifier badge pill on the loop-back rail
        pill_x = (total_w - pill_w) / 2.0
        pill_y = loop_y - pill_h / 2.0
        parts.append(
            f'<rect x="{pill_x:.1f}" y="{pill_y:.1f}" width="{pill_w:.1f}" height="{pill_h:.1f}" '
            f'rx="{pill_h / 2.0:.1f}" fill="{theme.quant_fill}" stroke="{loop_color}" stroke-width="1.25"/>'
            f'<text x="{total_w / 2.0:.1f}" y="{loop_y + 3.4:.1f}" text-anchor="middle" '
            f'fill="{theme.quant_text}" font-size="10.0" font-weight="700" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace">{_xml_text(badge_text)}</text>'
        )

    return LayoutBox(width=total_w, height=total_h, baseline_y=baseline_y, svg="".join(parts))


def _layout_group(node: GroupNode, theme: RailroadTheme) -> LayoutBox:
    child_box = _layout_node(node.child, theme)
    if node.kind == "named":
        header = f"Group #{node.index}: <{node.name}>"
        border = theme.grp_stroke
        dash = ' stroke-dasharray="5 3"'
        label_color = theme.grp_label
    elif node.kind == "capture":
        header = f"Group #{node.index}"
        border = theme.grp_stroke
        dash = ' stroke-dasharray="5 3"'
        label_color = theme.grp_label
    elif node.kind == "atomic":
        header = "Atomic (?>...) · lock"
        border = theme.atomic_stroke
        dash = ""
        label_color = theme.atomic_stroke
    elif node.kind == "flags_scoped":
        header = f"Flags (?{node.flags}:...)"
        border = theme.anc_stroke
        dash = ' stroke-dasharray="4 3"'
        label_color = theme.anc_text
    else:
        header = "(?: non-capturing )"
        border = theme.grp_stroke
        dash = ' stroke-dasharray="3 3"'
        label_color = theme.text_muted

    return _wrap_frame_box(
        child_box=child_box,
        header=header,
        fill=theme.grp_fill,
        border=border,
        label_color=label_color,
        dash_attr=dash,
        rail_color=theme.rail,
    )


def _layout_lookaround(node: LookaroundNode, theme: RailroadTheme) -> LayoutBox:
    child_box = _layout_node(node.child, theme)
    if node.direction == "ahead":
        header = "(?= Lookahead )" if node.positive else "(?! Negative Lookahead )"
    else:
        header = "(?<= Lookbehind )" if node.positive else "(?<! Negative Lookbehind )"

    return _wrap_frame_box(
        child_box=child_box,
        header=header,
        fill=theme.grp_fill,
        border=theme.anc_stroke,
        label_color=theme.anc_text,
        dash_attr=' stroke-dasharray="4 2"',
        rail_color=theme.rail,
    )


def _wrap_frame_box(
    *,
    child_box: LayoutBox,
    header: str,
    fill: str,
    border: str,
    label_color: str,
    dash_attr: str,
    rail_color: str,
) -> LayoutBox:
    pad_x = 16.0
    top_head = 24.0
    bot_pad = 12.0

    header_w = _mono_width(header, 7.2) + 20.0
    inner_w = max(child_box.width, header_w)
    total_w = inner_w + 2.0 * pad_x
    total_h = top_head + child_box.height + bot_pad
    child_x = pad_x + (inner_w - child_box.width) / 2.0
    baseline_y = top_head + child_box.baseline_y

    parts = [
        f'<rect x="0" y="4" width="{total_w:.1f}" height="{total_h - 4.0:.1f}" rx="10" '
        f'fill="{fill}" stroke="{border}" stroke-width="1.35"{dash_attr}/>',
        f'<text x="12" y="18.0" fill="{label_color}" font-size="10.5" font-weight="700" '
        f'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace">{_xml_text(header)}</text>',
        f'<line x1="0" y1="{baseline_y:.1f}" x2="{child_x:.1f}" y2="{baseline_y:.1f}" '
        f'stroke="{rail_color}" stroke-width="2"/>',
        _translate(child_box.svg, child_x, top_head),
        f'<line x1="{child_x + child_box.width:.1f}" y1="{baseline_y:.1f}" '
        f'x2="{total_w:.1f}" y2="{baseline_y:.1f}" stroke="{rail_color}" stroke-width="2"/>',
    ]
    return LayoutBox(width=total_w, height=total_h, baseline_y=baseline_y, svg="".join(parts))


def layout_railroad_ast(parsed: ParsedRegex, *, theme: str = "cyber") -> tuple[LayoutBox, RailroadTheme]:
    """Compute the full inner `LayoutBox` and resolved `RailroadTheme` for a parsed regex."""
    resolved_theme = get_theme(theme)
    root_box = _layout_node(parsed.root, resolved_theme)
    return root_box, resolved_theme


def render_railroad_svg(
    pattern_or_parsed: str | ParsedRegex,
    *,
    theme: str = "cyber",
    title: str | None = None,
    show_header: bool = True,
) -> str:
    """Render a regular expression into a pure XML-valid Dark-Glass Vector SVG Railroad Diagram."""
    parsed = (
        parse_regex(pattern_or_parsed)
        if isinstance(pattern_or_parsed, str)
        else pattern_or_parsed
    )
    root_box, pal = layout_railroad_ast(parsed, theme=theme)

    margin_x = 28.0
    terminal_span = 34.0
    header_h = 54.0 if show_header else 18.0
    footer_pad = 24.0

    diagram_w = margin_x * 2.0 + terminal_span * 2.0 + root_box.width
    header_min_w = 0.0
    if show_header:
        shown_pat = title if title is not None else parsed.pattern
        header_min_w = min(920.0, max(360.0, _mono_width(shown_pat, 7.6) + 170.0))

    canvas_w = max(diagram_w, header_min_w)
    # Center the railroad track horizontally when header widens the canvas
    extra_center_x = (canvas_w - diagram_w) / 2.0
    start_cx = margin_x + extra_center_x + 8.0
    body_x = margin_x + extra_center_x + terminal_span
    end_cx = body_x + root_box.width + terminal_span - 8.0

    body_y = header_h + 12.0
    rail_y = body_y + root_box.baseline_y
    canvas_h = body_y + root_box.height + footer_pad

    display_pattern = title if title is not None else parsed.pattern
    if len(display_pattern) > 88:
        display_pattern = display_pattern[:85] + "..."

    meta_badges: list[str] = [f"groups: {parsed.group_count}"]
    if parsed.inline_flags:
        meta_badges.append("flags: " + "".join(sorted(parsed.inline_flags)))
    meta_badges.append(f"theme: {pal.name}")
    meta_str = " · ".join(meta_badges)

    svg_lines: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {canvas_w:.1f} {canvas_h:.1f}" '
        f'width="{canvas_w:.1f}" height="{canvas_h:.1f}" role="img" '
        f'aria-label="Regex Railroad Diagram">',
        "<defs>",
        f'<linearGradient id="rr-bg-{pal.name}" x1="0%" y1="0%" x2="100%" y2="100%">',
        f'<stop offset="0%" stop-color="{pal.bg_start}"/>',
        f'<stop offset="100%" stop-color="{pal.bg_end}"/>',
        "</linearGradient>",
        f'<pattern id="rr-grid-{pal.name}" width="20" height="20" patternUnits="userSpaceOnUse">',
        f'<circle cx="2" cy="2" r="1" fill="{pal.grid_dot}" opacity="0.75"/>',
        "</pattern>",
        "</defs>",
        f'<rect x="0.75" y="0.75" width="{canvas_w - 1.5:.1f}" height="{canvas_h - 1.5:.1f}" '
        f'rx="14" fill="url(#rr-bg-{pal.name})" stroke="{pal.panel_border}" stroke-width="1.5"/>',
        f'<rect x="2" y="2" width="{canvas_w - 4.0:.1f}" height="{canvas_h - 4.0:.1f}" '
        f'rx="13" fill="url(#rr-grid-{pal.name})"/>',
    ]

    if show_header:
        svg_lines.extend(
            [
                f'<line x1="18" y1="{header_h - 4.0:.1f}" x2="{canvas_w - 18.0:.1f}" '
                f'y2="{header_h - 4.0:.1f}" stroke="{pal.panel_border}" stroke-width="1" opacity="0.75"/>',
                f'<circle cx="26" cy="25" r="4.5" fill="{pal.terminal_core}"/>',
                f'<text x="38" y="29" fill="{pal.text_main}" font-size="13" font-weight="700" '
                f'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace">'
                f'{_xml_text(display_pattern or "ε (empty pattern)")}</text>',
                f'<text x="{canvas_w - 22.0:.1f}" y="29" text-anchor="end" fill="{pal.text_muted}" '
                f'font-size="11" font-family="ui-sans-serif,system-ui,-apple-system,sans-serif">'
                f'{_xml_text(meta_str)}</text>',
            ]
        )

    # Start terminal ○──
    svg_lines.extend(
        [
            f'<line x1="{start_cx + 6.5:.1f}" y1="{rail_y:.1f}" x2="{body_x:.1f}" y2="{rail_y:.1f}" '
            f'stroke="{pal.rail}" stroke-width="2.2" stroke-linecap="round"/>',
            f'<circle cx="{start_cx:.1f}" cy="{rail_y:.1f}" r="6.5" '
            f'fill="{pal.bg_start}" stroke="{pal.terminal_stroke}" stroke-width="2"/>',
            f'<circle cx="{start_cx:.1f}" cy="{rail_y:.1f}" r="2.5" fill="{pal.terminal_core}"/>',
        ]
    )

    # Main bottom-up diagram body
    svg_lines.append(_translate(root_box.svg, body_x, body_y))

    # End terminal ──◎
    body_right = body_x + root_box.width
    svg_lines.extend(
        [
            f'<line x1="{body_right:.1f}" y1="{rail_y:.1f}" x2="{end_cx - 7.5:.1f}" y2="{rail_y:.1f}" '
            f'stroke="{pal.rail}" stroke-width="2.2" stroke-linecap="round"/>',
            f'<circle cx="{end_cx:.1f}" cy="{rail_y:.1f}" r="7.5" '
            f'fill="{pal.bg_start}" stroke="{pal.terminal_stroke}" stroke-width="2"/>',
            f'<circle cx="{end_cx:.1f}" cy="{rail_y:.1f}" r="3.6" fill="{pal.terminal_core}"/>',
            "</svg>",
        ]
    )

    return "\n".join(svg_lines)
