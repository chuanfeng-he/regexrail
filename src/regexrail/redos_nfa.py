"""Static Thompson-NFA & Star-Height Ambiguity ReDoS Analyzer, Safe Witness Synthesizer & Codebase Scanner.

Statically detects catastrophic backtracking vulnerabilities without hanging:
  - REDOS001: Exponential O(2^n) Star-Height >= 2 / Nested Quantifiers
  - REDOS002: Exponential O(2^n) Overlapping Alternation / Ambiguous Loop Body
  - REDOS003: Polynomial O(n^2) / O(n^3) Overlapping Unbounded Quantifiers
  - REDOS004: Backreference Nonlinear Backtracking Risk

Includes a deterministic bounded Thompson-NFA backtracking step simulator (`n = 4, 8, 12, 16`),
safe `(prefix, pump_unit, fail_suffix)` witness synthesis, concrete safe rewrite suggestions,
and an AST/lexer codebase scanner for Python and JavaScript/TypeScript repositories.
"""

from __future__ import annotations

import ast
import fnmatch
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # type: ignore[import-not-found]

from regexrail.regex_ast import (
    AlternationNode,
    AnchorNode,
    BackrefNode,
    CharClassNode,
    CharRange,
    CharShorthand,
    CharSingle,
    DotNode,
    FlagsNode,
    GroupNode,
    LiteralNode,
    LookaroundNode,
    ParsedRegex,
    QuantifierNode,
    RegexNode,
    RegexSyntaxError,
    SequenceNode,
    ShorthandNode,
    parse_regex,
)

RiskLevel = Literal["safe", "low", "medium", "high", "critical"]
ComplexityClass = Literal["O(n)", "O(n^2)", "O(n^3)", "O(2^n)"]

# 129-bit character domain: 0..127 ASCII + bit 128 representing non-ASCII Unicode (>= 128)
_UNICODE_SLOT = 128
_ALL_CHARS_MASK = (1 << 129) - 1
_NEWLINE_BIT = 1 << ord("\n")
_DOT_DEFAULT_MASK = _ALL_CHARS_MASK & ~_NEWLINE_BIT


def _build_range_mask(lo_char: str, hi_char: str) -> int:
    lo = ord(lo_char)
    hi = ord(hi_char)
    mask = 0
    ascii_lo = max(0, lo)
    ascii_hi = min(127, hi)
    for code in range(ascii_lo, ascii_hi + 1):
        mask |= 1 << code
    if hi >= 128:
        mask |= 1 << _UNICODE_SLOT
    return mask


def _chars_mask(chars: str) -> int:
    mask = 0
    for ch in chars:
        code = ord(ch)
        mask |= 1 << (code if code < 128 else _UNICODE_SLOT)
    return mask


_DIGIT_MASK = _build_range_mask("0", "9")
_WORD_MASK = (
    _build_range_mask("A", "Z")
    | _build_range_mask("a", "z")
    | _DIGIT_MASK
    | (1 << ord("_"))
)
_SPACE_MASK = _chars_mask(" \t\n\r\f\v")

_PREFERRED_SAMPLE_ORDER: tuple[str, ...] = (
    "a",
    "b",
    "c",
    "x",
    "z",
    "1",
    "0",
    "9",
    "A",
    "Z",
    "_",
    "-",
    ".",
    "/",
    ":",
    "@",
    " ",
    "\t",
    "!",
    "#",
    "~",
)

_PREFERRED_FAIL_ORDER: tuple[str, ...] = (
    "!",
    "@",
    "#",
    "~",
    "X",
    "Z",
    "?",
    ";",
    "0",
    "a",
    "\n",
)


def _expand_casefold_mask(mask: int) -> int:
    out = mask
    for offset in range(26):
        upper_bit = 1 << (ord("A") + offset)
        lower_bit = 1 << (ord("a") + offset)
        if out & (upper_bit | lower_bit):
            out |= upper_bit | lower_bit
    return out


def _pick_char_from_mask(mask: int, *, prefer_fail: bool = False) -> str | None:
    if mask == 0:
        return None
    candidates = _PREFERRED_FAIL_ORDER if prefer_fail else _PREFERRED_SAMPLE_ORDER
    for ch in candidates:
        if mask & (1 << ord(ch)):
            return ch
    for code in range(33, 127):
        if mask & (1 << code):
            return chr(code)
    for code in range(128):
        if mask & (1 << code):
            return chr(code)
    if mask & (1 << _UNICODE_SLOT):
        return "é"
    return None


def _shorthand_mask(code: str) -> int:
    if code == r"\d":
        return _DIGIT_MASK
    if code == r"\D":
        return _ALL_CHARS_MASK & ~_DIGIT_MASK
    if code == r"\w":
        return _WORD_MASK
    if code == r"\W":
        return _ALL_CHARS_MASK & ~_WORD_MASK
    if code == r"\s":
        return _SPACE_MASK
    if code == r"\S":
        return _ALL_CHARS_MASK & ~_SPACE_MASK
    return _ALL_CHARS_MASK


def _node_atom_mask(node: RegexNode, *, ignore_case: bool, dotall: bool) -> int:
    if isinstance(node, LiteralNode):
        code = ord(node.char)
        bit = 1 << (code if code < 128 else _UNICODE_SLOT)
        return _expand_casefold_mask(bit) if ignore_case else bit
    if isinstance(node, DotNode):
        return _ALL_CHARS_MASK if dotall else _DOT_DEFAULT_MASK
    if isinstance(node, ShorthandNode):
        return _shorthand_mask(node.code)
    if isinstance(node, CharClassNode):
        mask = 0
        for item in node.items:
            if isinstance(item, CharSingle):
                c = ord(item.char)
                mask |= 1 << (c if c < 128 else _UNICODE_SLOT)
            elif isinstance(item, CharRange):
                mask |= _build_range_mask(item.start, item.end)
            elif isinstance(item, CharShorthand):
                mask |= _shorthand_mask(item.code)
        if ignore_case:
            mask = _expand_casefold_mask(mask)
        if node.negated:
            return _ALL_CHARS_MASK & ~mask
        return mask
    return 0


def is_nullable(node: RegexNode) -> bool:
    """Return True if `node` can match the empty string (0 characters consumed)."""
    if isinstance(node, (AnchorNode, FlagsNode, LookaroundNode)):
        return True
    if isinstance(node, (LiteralNode, DotNode, ShorthandNode, CharClassNode)):
        return False
    if isinstance(node, BackrefNode):
        # Backreference to an optional/nullable group can match empty, conservatively False for pump
        return False
    if isinstance(node, QuantifierNode):
        return node.min_count == 0 or is_nullable(node.child)
    if isinstance(node, GroupNode):
        return is_nullable(node.child)
    if isinstance(node, SequenceNode):
        return all(is_nullable(item) for item in node.items)
    # AlternationNode
    return any(is_nullable(branch) for branch in node.branches)


def first_chars_mask(node: RegexNode, *, ignore_case: bool = False, dotall: bool = False) -> int:
    """Compute bitmask of all possible starting characters matched by `node`."""
    if isinstance(node, (LiteralNode, DotNode, ShorthandNode, CharClassNode)):
        return _node_atom_mask(node, ignore_case=ignore_case, dotall=dotall)
    if isinstance(node, (AnchorNode, FlagsNode, LookaroundNode)):
        return 0
    if isinstance(node, BackrefNode):
        return _ALL_CHARS_MASK
    if isinstance(node, QuantifierNode):
        if node.max_count == 0:
            return 0
        return first_chars_mask(node.child, ignore_case=ignore_case, dotall=dotall)
    if isinstance(node, GroupNode):
        ic = ignore_case or (node.flags is not None and "i" in node.flags.split("-")[0])
        da = dotall or (node.flags is not None and "s" in node.flags.split("-")[0])
        return first_chars_mask(node.child, ignore_case=ic, dotall=da)
    if isinstance(node, SequenceNode):
        mask = 0
        for item in node.items:
            mask |= first_chars_mask(item, ignore_case=ignore_case, dotall=dotall)
            if not is_nullable(item):
                break
        return mask
    # AlternationNode
    mask = 0
    for branch in node.branches:
        mask |= first_chars_mask(branch, ignore_case=ignore_case, dotall=dotall)
    return mask


def all_chars_mask(node: RegexNode, *, ignore_case: bool = False, dotall: bool = False) -> int:
    """Compute union bitmask of all characters that can be consumed anywhere inside `node`."""
    if isinstance(node, (LiteralNode, DotNode, ShorthandNode, CharClassNode)):
        return _node_atom_mask(node, ignore_case=ignore_case, dotall=dotall)
    if isinstance(node, (AnchorNode, FlagsNode, LookaroundNode)):
        return 0
    if isinstance(node, BackrefNode):
        return _ALL_CHARS_MASK
    if isinstance(node, QuantifierNode):
        if node.max_count == 0:
            return 0
        return all_chars_mask(node.child, ignore_case=ignore_case, dotall=dotall)
    if isinstance(node, GroupNode):
        return all_chars_mask(node.child, ignore_case=ignore_case, dotall=dotall)
    if isinstance(node, SequenceNode):
        mask = 0
        for item in node.items:
            mask |= all_chars_mask(item, ignore_case=ignore_case, dotall=dotall)
        return mask
    # AlternationNode
    mask = 0
    for branch in node.branches:
        mask |= all_chars_mask(branch, ignore_case=ignore_case, dotall=dotall)
    return mask


def single_char_accept_mask(
    node: RegexNode, *, ignore_case: bool = False, dotall: bool = False
) -> int:
    """Bitmask of single characters `c` such that `node` can match the 1-char string `c`."""
    if isinstance(node, (LiteralNode, DotNode, ShorthandNode, CharClassNode)):
        return _node_atom_mask(node, ignore_case=ignore_case, dotall=dotall)
    if isinstance(node, (AnchorNode, FlagsNode, LookaroundNode, BackrefNode)):
        return 0
    if isinstance(node, QuantifierNode):
        if node.min_count <= 1 and (node.max_count is None or node.max_count >= 1):
            return single_char_accept_mask(node.child, ignore_case=ignore_case, dotall=dotall)
        return 0
    if isinstance(node, GroupNode):
        return single_char_accept_mask(node.child, ignore_case=ignore_case, dotall=dotall)
    if isinstance(node, SequenceNode):
        # Single char matched by item `i` while all other items `j != i` are nullable
        non_null_indices = [i for i, it in enumerate(node.items) if not is_nullable(it)]
        if len(non_null_indices) > 1:
            return 0
        if len(non_null_indices) == 1:
            only_idx = non_null_indices[0]
            return single_char_accept_mask(
                node.items[only_idx], ignore_case=ignore_case, dotall=dotall
            )
        # All items are nullable -> union of single_char_accept_mask of each item
        mask = 0
        for it in node.items:
            mask |= single_char_accept_mask(it, ignore_case=ignore_case, dotall=dotall)
        return mask
    # AlternationNode
    mask = 0
    for branch in node.branches:
        mask |= single_char_accept_mask(branch, ignore_case=ignore_case, dotall=dotall)
    return mask


def synthesize_sample(
    node: RegexNode,
    *,
    ignore_case: bool = False,
    dotall: bool = False,
    group_samples: dict[int | str, str] | None = None,
) -> str:
    """Synthesize a deterministic short concrete string matched by `node`."""
    samples = group_samples if group_samples is not None else {}
    if isinstance(node, LiteralNode):
        return node.char
    if isinstance(node, (DotNode, ShorthandNode, CharClassNode)):
        mask = _node_atom_mask(node, ignore_case=ignore_case, dotall=dotall)
        return _pick_char_from_mask(mask) or "a"
    if isinstance(node, (AnchorNode, FlagsNode, LookaroundNode)):
        return ""
    if isinstance(node, BackrefNode):
        return samples.get(node.target, "a")
    if isinstance(node, QuantifierNode):
        repeats = max(1, node.min_count) if node.max_count != 0 else 0
        if node.min_count == 0:
            repeats = 0
        unit = synthesize_sample(
            node.child,
            ignore_case=ignore_case,
            dotall=dotall,
            group_samples=samples,
        )
        return unit * min(repeats, 8)
    if isinstance(node, GroupNode):
        val = synthesize_sample(
            node.child,
            ignore_case=ignore_case,
            dotall=dotall,
            group_samples=samples,
        )
        if node.index is not None:
            samples[node.index] = val
        if node.name is not None:
            samples[node.name] = val
        return val
    if isinstance(node, SequenceNode):
        return "".join(
            synthesize_sample(
                child,
                ignore_case=ignore_case,
                dotall=dotall,
                group_samples=samples,
            )
            for child in node.items
        )
    # AlternationNode
    if not node.branches:
        return ""
    return synthesize_sample(
        node.branches[0],
        ignore_case=ignore_case,
        dotall=dotall,
        group_samples=samples,
    )


# ---------------------------------------------------------------------------
# Explicit Thompson-NFA Construction & Bounded Step-Counting Simulator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NfaEdge:
    """Directed transition inside a Thompson NFA."""

    kind: Literal["epsilon", "char", "anchor", "atomic"]
    target: int
    mask: int = 0
    anchor: str = ""
    atomic_start: int = -1
    atomic_accept: int = -1


@dataclass
class ThompsonNFA:
    """Explicit Thompson NFA graph used for complexity inspection and bounded backtracking simulation."""

    start: int
    accept: int
    edges: list[list[NfaEdge]]
    anchored_start: bool

    @property
    def state_count(self) -> int:
        return len(self.edges)

    @property
    def transition_count(self) -> int:
        return sum(len(out) for out in self.edges)


class _ThompsonBuilder:
    def __init__(self, *, ignore_case: bool, dotall: bool) -> None:
        self.ignore_case = ignore_case
        self.dotall = dotall
        self.edges: list[list[NfaEdge]] = []

    def new_state(self) -> int:
        idx = len(self.edges)
        self.edges.append([])
        return idx

    def add_epsilon(self, src: int, dst: int) -> None:
        self.edges[src].append(NfaEdge(kind="epsilon", target=dst))

    def add_char(self, src: int, dst: int, mask: int) -> None:
        self.edges[src].append(NfaEdge(kind="char", target=dst, mask=mask))

    def add_anchor(self, src: int, dst: int, anchor: str) -> None:
        self.edges[src].append(NfaEdge(kind="anchor", target=dst, anchor=anchor))

    def add_atomic(self, src: int, dst: int, inner_s: int, inner_a: int) -> None:
        self.edges[src].append(
            NfaEdge(
                kind="atomic",
                target=dst,
                atomic_start=inner_s,
                atomic_accept=inner_a,
            )
        )

    def build_fragment(self, node: RegexNode) -> tuple[int, int]:
        if isinstance(node, (LiteralNode, DotNode, ShorthandNode, CharClassNode)):
            s, a = self.new_state(), self.new_state()
            mask = _node_atom_mask(node, ignore_case=self.ignore_case, dotall=self.dotall)
            self.add_char(s, a, mask)
            return s, a

        if isinstance(node, AnchorNode):
            s, a = self.new_state(), self.new_state()
            self.add_anchor(s, a, node.kind)
            return s, a

        if isinstance(node, (FlagsNode, LookaroundNode)):
            s, a = self.new_state(), self.new_state()
            self.add_epsilon(s, a)
            return s, a

        if isinstance(node, BackrefNode):
            s, a = self.new_state(), self.new_state()
            self.add_char(s, a, _ALL_CHARS_MASK)
            return s, a

        if isinstance(node, GroupNode):
            inner_s, inner_a = self.build_fragment(node.child)
            if node.kind == "atomic":
                s, a = self.new_state(), self.new_state()
                self.add_atomic(s, a, inner_s, inner_a)
                return s, a
            return inner_s, inner_a

        if isinstance(node, SequenceNode):
            if not node.items:
                s, a = self.new_state(), self.new_state()
                self.add_epsilon(s, a)
                return s, a
            first_s, prev_a = self.build_fragment(node.items[0])
            for item in node.items[1:]:
                nxt_s, nxt_a = self.build_fragment(item)
                self.add_epsilon(prev_a, nxt_s)
                prev_a = nxt_a
            return first_s, prev_a

        if isinstance(node, AlternationNode):
            s, a = self.new_state(), self.new_state()
            for branch in node.branches:
                bs, ba = self.build_fragment(branch)
                self.add_epsilon(s, bs)
                self.add_epsilon(ba, a)
            return s, a

        # QuantifierNode
        if node.mode == "possessive":
            # Wrap greedy repetition inside an atomic lock so it never backtracks
            greedy_clone = QuantifierNode(
                child=node.child,
                min_count=node.min_count,
                max_count=node.max_count,
                mode="greedy",
                raw_quant=node.raw_quant,
                span=node.span,
            )
            inner_s, inner_a = self.build_fragment(greedy_clone)
            s, a = self.new_state(), self.new_state()
            self.add_atomic(s, a, inner_s, inner_a)
            return s, a

        return self._build_quantifier(node)

    def _build_quantifier(self, node: QuantifierNode) -> tuple[int, int]:
        lo = min(node.min_count, 12)
        hi = None if node.max_count is None else min(node.max_count, 16)
        lazy = node.mode == "lazy"

        if hi == 0:
            s, a = self.new_state(), self.new_state()
            self.add_epsilon(s, a)
            return s, a

        # Build `lo` mandatory copies first
        head_s: int | None = None
        tail_a: int | None = None
        for _ in range(lo):
            cs, ca = self.build_fragment(node.child)
            if head_s is None:
                head_s, tail_a = cs, ca
            else:
                assert tail_a is not None
                self.add_epsilon(tail_a, cs)
                tail_a = ca

        if hi is None:
            # Unbounded tail `*`
            star_s, star_a = self.new_state(), self.new_state()
            body_s, body_a = self.build_fragment(node.child)
            if lazy:
                self.add_epsilon(star_s, star_a)
                self.add_epsilon(star_s, body_s)
                self.add_epsilon(body_a, star_a)
                self.add_epsilon(body_a, body_s)
            else:
                self.add_epsilon(star_s, body_s)
                self.add_epsilon(star_s, star_a)
                self.add_epsilon(body_a, body_s)
                self.add_epsilon(body_a, star_a)

            if head_s is None:
                return star_s, star_a
            assert tail_a is not None
            self.add_epsilon(tail_a, star_s)
            return head_s, star_a

        # Bounded optional copies `hi - lo`
        rem = max(0, hi - lo)
        for _ in range(rem):
            opt_s, opt_a = self.new_state(), self.new_state()
            cs, ca = self.build_fragment(node.child)
            if lazy:
                self.add_epsilon(opt_s, opt_a)
                self.add_epsilon(opt_s, cs)
            else:
                self.add_epsilon(opt_s, cs)
                self.add_epsilon(opt_s, opt_a)
            self.add_epsilon(ca, opt_a)
            if head_s is None:
                head_s, tail_a = opt_s, opt_a
            else:
                assert tail_a is not None
                self.add_epsilon(tail_a, opt_s)
                tail_a = opt_a

        if head_s is None or tail_a is None:
            s, a = self.new_state(), self.new_state()
            self.add_epsilon(s, a)
            return s, a
        return head_s, tail_a


def _has_leading_start_anchor(node: RegexNode) -> bool:
    if isinstance(node, AnchorNode):
        return node.kind in ("^", r"\A")
    if isinstance(node, GroupNode):
        return _has_leading_start_anchor(node.child)
    if isinstance(node, SequenceNode):
        for item in node.items:
            if isinstance(item, FlagsNode):
                continue
            return _has_leading_start_anchor(item)
        return False
    if isinstance(node, AlternationNode):
        return bool(node.branches) and all(_has_leading_start_anchor(b) for b in node.branches)
    return False


def build_thompson_nfa(parsed: ParsedRegex) -> ThompsonNFA:
    """Compile a `ParsedRegex` AST into an explicit `ThompsonNFA` graph."""
    ignore_case = "i" in parsed.inline_flags
    dotall = "s" in parsed.inline_flags
    builder = _ThompsonBuilder(ignore_case=ignore_case, dotall=dotall)
    s, a = builder.build_fragment(parsed.root)
    return ThompsonNFA(
        start=s,
        accept=a,
        edges=builder.edges,
        anchored_start=_has_leading_start_anchor(parsed.root),
    )


def _check_anchor(kind: str, text: str, idx: int) -> bool:
    n = len(text)
    if kind in ("^", r"\A"):
        return idx == 0 or (kind == "^" and idx > 0 and text[idx - 1] == "\n")
    if kind == "$":
        return idx == n or (idx == n - 1 and text[idx] == "\n")
    if kind == r"\Z":
        return idx == n or (idx == n - 1 and text[idx] == "\n")
    if kind == r"\z":
        return idx == n
    if kind in (r"\b", r"\B"):
        left_word = idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_")
        right_word = idx < n and (text[idx].isalnum() or text[idx] == "_")
        is_boundary = left_word != right_word
        return is_boundary if kind == r"\b" else not is_boundary
    return True


def simulate_backtracking_steps(
    nfa: ThompsonNFA,
    text: str,
    *,
    max_steps: int = 25_000,
) -> tuple[bool, int]:
    """Run a deterministic DFS backtracking simulation on `nfa` with a strict step budget.

    Returns `(matched, steps_executed)` — never hangs regardless of regex pathology.
    """
    steps = 0
    text_len = len(text)
    edges = nfa.edges

    def run_sub_nfa(start_state: int, accept_state: int, start_idx: int) -> int | None:
        nonlocal steps
        # Explicit backtracking stack of (state, str_idx, active_epsilon_states_at_idx).
        # Tracking `eps_path` per branch prevents infinite zero-width epsilon loops while
        # faithfully modeling real PCRE/Python backtracking across distinct partitions.
        stack: list[tuple[int, int, frozenset[int]]] = [
            (start_state, start_idx, frozenset({start_state}))
        ]

        while stack:
            if steps >= max_steps:
                return None
            state, idx, eps_path = stack.pop()
            steps += 1
            if state == accept_state:
                return idx

            out_edges = edges[state]
            # Push in reverse order so index 0 (highest priority) is popped first
            for edge in reversed(out_edges):
                if edge.kind == "epsilon":
                    if edge.target not in eps_path:
                        stack.append((edge.target, idx, eps_path | {edge.target}))
                elif edge.kind == "anchor":
                    if _check_anchor(edge.anchor, text, idx) and edge.target not in eps_path:
                        stack.append((edge.target, idx, eps_path | {edge.target}))
                elif edge.kind == "char":
                    if idx < text_len:
                        code = ord(text[idx])
                        bit = 1 << (code if code < 128 else _UNICODE_SLOT)
                        if edge.mask & bit:
                            stack.append((edge.target, idx + 1, frozenset({edge.target})))
                elif edge.kind == "atomic":
                    committed_idx = run_sub_nfa(edge.atomic_start, edge.atomic_accept, idx)
                    if committed_idx is not None:
                        next_eps = (
                            eps_path | {edge.target}
                            if committed_idx == idx
                            else frozenset({edge.target})
                        )
                        if committed_idx > idx or edge.target not in eps_path:
                            stack.append((edge.target, committed_idx, next_eps))
        return None

    start_positions = range(1) if nfa.anchored_start else range(text_len + 1)
    for pos in start_positions:
        end_idx = run_sub_nfa(nfa.start, nfa.accept, pos)
        if end_idx is not None:
            return True, steps
        if steps >= max_steps:
            break
    return False, steps


# ---------------------------------------------------------------------------
# Static ReDoS Vulnerability Detection, Witness Synthesis & Safe Rewrites
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WitnessScalingPoint:
    """Single bounded pump measurement at pump count `n`."""

    pump_count: int
    steps: int
    capped: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "pump_count": self.pump_count,
            "steps": self.steps,
            "capped": self.capped,
        }


@dataclass(frozen=True)
class WitnessReport:
    """Safe bounded witness `(prefix, pump_unit, fail_suffix)` and empirical NFA step curve."""

    prefix: str
    pump_unit: str
    fail_suffix: str
    preview_input: str
    curve: tuple[WitnessScalingPoint, ...]
    growth_ratio: float
    sim_elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "prefix": self.prefix,
            "pump_unit": self.pump_unit,
            "fail_suffix": self.fail_suffix,
            "preview_input": self.preview_input,
            "curve": [pt.to_dict() for pt in self.curve],
            "growth_ratio": round(self.growth_ratio, 2),
            "sim_elapsed_ms": round(self.sim_elapsed_ms, 3),
        }


@dataclass(frozen=True)
class RedosFinding:
    """A detected catastrophic or polynomial backtracking vulnerability."""

    rule_id: str
    severity: RiskLevel
    complexity: ComplexityClass
    title: str
    vulnerable_token: str
    span: tuple[int, int]
    explanation: str
    safe_rewrite: str
    pump_mask: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "complexity": self.complexity,
            "title": self.title,
            "vulnerable_token": self.vulnerable_token,
            "span": [self.span[0], self.span[1]],
            "explanation": self.explanation,
            "safe_rewrite": self.safe_rewrite,
        }


@dataclass(frozen=True)
class RedosAnalysisReport:
    """Complete ReDoS static + bounded-NFA complexity report for a regex pattern."""

    pattern: str
    risk_level: RiskLevel
    complexity: ComplexityClass
    score: int
    grade: str
    nfa_states: int
    nfa_transitions: int
    findings: tuple[RedosFinding, ...]
    witness: WitnessReport | None
    recommended_pattern: str

    @property
    def is_safe(self) -> bool:
        return self.risk_level in ("safe", "low")

    def to_dict(self) -> dict[str, Any]:
        return {
            "pattern": self.pattern,
            "is_safe": self.is_safe,
            "risk_level": self.risk_level,
            "complexity": self.complexity,
            "score": self.score,
            "grade": self.grade,
            "nfa_states": self.nfa_states,
            "nfa_transitions": self.nfa_transitions,
            "recommended_pattern": self.recommended_pattern,
            "findings": [f.to_dict() for f in self.findings],
            "witness": self.witness.to_dict() if self.witness is not None else None,
        }


def _is_large_repeater(node: QuantifierNode) -> bool:
    if node.mode == "possessive":
        return False
    return node.max_count is None or node.max_count >= 8


def _is_multi_or_optional_quantifier(node: QuantifierNode) -> bool:
    if node.mode == "possessive":
        return False
    return node.max_count is None or node.max_count >= 2 or node.min_count == 0


def _unwrap_transparent_groups(node: RegexNode) -> RegexNode:
    cur = node
    while isinstance(cur, GroupNode) and cur.kind != "atomic":
        cur = cur.child
    return cur


def _flatten_non_atomic_sequence(node: RegexNode) -> list[RegexNode]:
    """Flatten top-level sequence items through non-atomic unquantified groups."""
    unwrapped = _unwrap_transparent_groups(node)
    if isinstance(unwrapped, SequenceNode):
        result: list[RegexNode] = []
        for item in unwrapped.items:
            if isinstance(item, GroupNode) and item.kind != "atomic":
                result.extend(_flatten_non_atomic_sequence(item.child))
            else:
                result.append(item)
        return result
    return [node]


def _find_inner_quantifiers_outside_atomic(node: RegexNode) -> list[QuantifierNode]:
    """Return all non-possessive `QuantifierNode`s inside `node` that are not shielded by `(?>...)`."""
    found: list[QuantifierNode] = []

    def walk(cur: RegexNode) -> None:
        if isinstance(cur, GroupNode):
            if cur.kind == "atomic":
                return
            walk(cur.child)
            return
        if isinstance(cur, QuantifierNode):
            if cur.mode == "possessive":
                return
            found.append(cur)
            walk(cur.child)
            return
        if isinstance(cur, SequenceNode):
            for it in cur.items:
                walk(it)
            return
        if isinstance(cur, AlternationNode):
            for br in cur.branches:
                walk(br)
            return

    walk(node)
    return found


def _suggest_nested_quantifier_rewrite(
    pattern: str,
    outer: QuantifierNode,
    *,
    ignore_case: bool,
    dotall: bool,
) -> str:
    """Synthesize a safe equivalent or atomic-locked rewrite for a nested quantifier."""
    body = _unwrap_transparent_groups(outer.child)
    # Direct `(X+)+`, `(X+)*`, `(X*)+`, `(X*)*` collapse!
    if (
        isinstance(body, QuantifierNode)
        and body.max_count is None
        and outer.max_count is None
    ):
        inner_tok = pattern[body.child.span[0] : body.child.span[1]]
        combined_min = body.min_count * outer.min_count
        collapsed_q = "+" if combined_min >= 1 else "*"
        replacement = f"{inner_tok}{collapsed_q}"
        return pattern[: outer.span[0]] + replacement + pattern[outer.span[1] :]

    # `(A B?)+` where B is optional separator (e.g. `(\w+\s?)+`) -> atomic group `(?>...)`
    inner_raw = pattern[outer.child.span[0] : outer.child.span[1]]
    if inner_raw.startswith("(") and inner_raw.endswith(")"):
        # Strip outer parens for clean `(?>...)` atomic group
        unwrapped_slice = pattern[body.span[0] : body.span[1]]
        atomic_rep = f"(?>{unwrapped_slice}){outer.raw_quant}"
    else:
        atomic_rep = f"(?>{inner_raw}){outer.raw_quant}"
    return pattern[: outer.span[0]] + atomic_rep + pattern[outer.span[1] :]


def _suggest_alternation_rewrite(
    pattern: str,
    outer: QuantifierNode,
    alt: AlternationNode,
    *,
    ignore_case: bool,
    dotall: bool,
) -> str:
    """Synthesize a safe rewrite for an overlapping alternation inside a repeater."""
    # Check if every branch is a single character-set atom or `atom+` where one dominates all others
    branch_masks: list[int] = []
    all_single_atoms = True
    all_plus_atoms = True
    for br in alt.branches:
        ub = _unwrap_transparent_groups(br)
        if isinstance(ub, (LiteralNode, DotNode, ShorthandNode, CharClassNode)):
            branch_masks.append(_node_atom_mask(ub, ignore_case=ignore_case, dotall=dotall))
            all_plus_atoms = False
        elif (
            isinstance(ub, QuantifierNode)
            and ub.min_count == 1
            and ub.max_count is None
            and isinstance(ub.child, (LiteralNode, DotNode, ShorthandNode, CharClassNode))
        ):
            branch_masks.append(_node_atom_mask(ub.child, ignore_case=ignore_case, dotall=dotall))
            all_single_atoms = False
        else:
            all_single_atoms = False
            all_plus_atoms = False
            break

    if (all_single_atoms or all_plus_atoms) and branch_masks:
        union_mask = 0
        for m in branch_masks:
            union_mask |= m
        for idx, m in enumerate(branch_masks):
            if m == union_mask:
                dom_br = _unwrap_transparent_groups(alt.branches[idx])
                atom_node = dom_br.child if isinstance(dom_br, QuantifierNode) else dom_br
                atom_tok = pattern[atom_node.span[0] : atom_node.span[1]]
                q_tok = "+" if (all_plus_atoms and outer.min_count >= 1) else outer.raw_quant
                return pattern[: outer.span[0]] + f"{atom_tok}{q_tok}" + pattern[outer.span[1] :]

    alt_tok = pattern[alt.span[0] : alt.span[1]]
    atomic_rep = f"(?>{alt_tok}){outer.raw_quant}"
    return pattern[: outer.span[0]] + atomic_rep + pattern[outer.span[1] :]


def _check_nested_quantifier_ambiguity(
    outer: QuantifierNode,
    *,
    ignore_case: bool,
    dotall: bool,
) -> tuple[bool, int]:
    """Check if `outer` quantifier exhibits star-height >= 2 exponential ambiguity.

    Returns `(is_vulnerable, pump_char_mask)`.
    """
    if isinstance(outer.child, GroupNode) and outer.child.kind == "atomic":
        return False, 0

    body = _unwrap_transparent_groups(outer.child)

    # Direct nested quantifier `(a+)+`, `([a-z]+)*`
    if isinstance(body, QuantifierNode) and _is_multi_or_optional_quantifier(body):
        if body.max_count is not None and body.max_count <= 1 and body.min_count == 1:
            return False, 0
        mask = first_chars_mask(body.child, ignore_case=ignore_case, dotall=dotall)
        if mask != 0:
            return True, mask

    # Sequence inside outer loop, e.g. `(\w+\s?)+` or `([a-z]+_?[a-z]*)+`
    seq_items = _flatten_non_atomic_sequence(body)
    if len(seq_items) >= 2:
        for idx, item in enumerate(seq_items):
            if not isinstance(item, QuantifierNode):
                continue
            if item.mode == "possessive" or (item.max_count is not None and item.max_count < 2):
                continue
            q_mask = all_chars_mask(item, ignore_case=ignore_case, dotall=dotall)
            if q_mask == 0:
                continue
            others = [seq_items[j] for j in range(len(seq_items)) if j != idx]
            # If all other siblings in the loop body are nullable (e.g. `\s?`), `item` directly
            # touches itself across outer loop boundaries -> O(2^n)!
            if all(is_nullable(sib) for sib in others):
                return True, q_mask

            # Or if every non-nullable sibling's character set overlaps with `q_mask`
            # (e.g. `(\w+\d)+` where `\d` overlaps `\w`, so `"111111"` splits exponentially!)
            common = q_mask
            all_overlap = True
            for sib in others:
                if is_nullable(sib):
                    continue
                sib_single = single_char_accept_mask(sib, ignore_case=ignore_case, dotall=dotall)
                common &= sib_single
                if common == 0:
                    all_overlap = False
                    break
            if all_overlap and common != 0:
                return True, common

    # Alternation inside outer loop where at least one branch itself has an unbounded quantifier
    if isinstance(body, AlternationNode):
        for branch in body.branches:
            ub = _unwrap_transparent_groups(branch)
            if (
                isinstance(ub, QuantifierNode)
                and (ub.max_count is None or ub.max_count >= 2)
                and ub.mode != "possessive"
            ):
                mask = first_chars_mask(ub, ignore_case=ignore_case, dotall=dotall)
                if mask != 0:
                    return True, mask
            inner_qs = _find_inner_quantifiers_outside_atomic(ub)
            for iq in inner_qs:
                if iq.max_count is None or iq.max_count >= 2:
                    sub_items = _flatten_non_atomic_sequence(ub)
                    non_iq = [x for x in sub_items if x is not iq]
                    if all(is_nullable(x) for x in non_iq):
                        mask = first_chars_mask(iq, ignore_case=ignore_case, dotall=dotall)
                        if mask != 0:
                            return True, mask

    return False, 0


def _check_overlapping_alternation_in_quantifier(
    outer: QuantifierNode,
    *,
    ignore_case: bool,
    dotall: bool,
) -> tuple[AlternationNode | None, int]:
    """Check if `outer` wraps an `AlternationNode` with ambiguous overlapping branches."""
    if isinstance(outer.child, GroupNode) and outer.child.kind == "atomic":
        return None, 0

    body = _unwrap_transparent_groups(outer.child)
    if not isinstance(body, AlternationNode) or len(body.branches) < 2:
        return None, 0

    n_br = len(body.branches)
    single_masks = [
        single_char_accept_mask(br, ignore_case=ignore_case, dotall=dotall)
        for br in body.branches
    ]
    samples = [
        synthesize_sample(br, ignore_case=ignore_case, dotall=dotall)
        for br in body.branches
    ]

    for i in range(n_br):
        for j in range(i + 1, n_br):
            # Case 1: Both branches accept a common single character (e.g. `(a|a)+`, `(\w|\d)+`, `(.+|\s+)+`)
            shared_single = single_masks[i] & single_masks[j]
            if shared_single != 0:
                return body, shared_single

            # Case 2: Both branches synthesize the same non-empty sample string or prefix-pump (e.g. `(ab|ab)+`, `(a|aa)+`)
            s_i, s_j = samples[i], samples[j]
            if s_i and s_j and (s_i == s_j or s_j == s_i * 2 or s_i == s_j * 2):
                ch0 = s_i[0]
                code = ord(ch0)
                return body, 1 << (code if code < 128 else _UNICODE_SLOT)

    return None, 0


def _scan_polynomial_sequence(
    seq_items: list[RegexNode],
    pattern: str,
    *,
    anchored_start: bool,
    ignore_case: bool,
    dotall: bool,
    out: list[RedosFinding],
    seen_spans: set[tuple[int, int]],
) -> None:
    """Detect O(n^2) / O(n^3) overlapping unbounded quantifiers within a sequence."""
    unbounded_indices: list[int] = []
    for idx, item in enumerate(seq_items):
        unwrapped = _unwrap_transparent_groups(item)
        if (
            isinstance(unwrapped, QuantifierNode)
            and unwrapped.max_count is None
            and unwrapped.mode != "possessive"
            and not (isinstance(unwrapped.child, GroupNode) and unwrapped.child.kind == "atomic")
        ):
            unbounded_indices.append(idx)

    if len(unbounded_indices) < 2:
        return

    # Check chains of overlapping unbounded quantifiers
    overlapping_pairs: list[tuple[int, int, int]] = []
    for pos_a in range(len(unbounded_indices)):
        i = unbounded_indices[pos_a]
        q_i = _unwrap_transparent_groups(seq_items[i])
        assert isinstance(q_i, QuantifierNode)
        mask_i = all_chars_mask(q_i, ignore_case=ignore_case, dotall=dotall)
        if mask_i == 0:
            continue

        for pos_b in range(pos_a + 1, len(unbounded_indices)):
            j = unbounded_indices[pos_b]
            q_j = _unwrap_transparent_groups(seq_items[j])
            assert isinstance(q_j, QuantifierNode)
            mask_j = all_chars_mask(q_j, ignore_case=ignore_case, dotall=dotall)
            if mask_j == 0:
                continue

            mid_items = seq_items[i + 1 : j]
            all_mid_nullable = all(is_nullable(m) for m in mid_items)

            if all_mid_nullable:
                overlap = mask_i & mask_j
                if overlap != 0:
                    overlapping_pairs.append((i, j, overlap))
            else:
                # Bridge overlap: `q_i` can swallow every non-nullable item in `mid_items` AND
                # either overlaps `q_j` or `mid_items` can re-match repeatedly inside `q_i`'s span
                # (e.g., `.*a.*b`, `\d+.*\d+X`, `[a-z]+_[a-z]+`? Note `[a-z]+_[a-z]+` has `_` NOT in `[a-z]`, safe!)
                can_swallow_mid = True
                mid_overlap = mask_i
                for m in mid_items:
                    if is_nullable(m):
                        continue
                    m_mask = first_chars_mask(m, ignore_case=ignore_case, dotall=dotall)
                    if (mask_i & m_mask) == 0:
                        can_swallow_mid = False
                        break
                    mid_overlap &= mask_i & m_mask

                if can_swallow_mid:
                    # Either `q_i` & `q_j` share characters with `mid` (like `.*a.*b` on `'a'`),
                    # OR `mid` itself is an unbounded repeater swallowing `q_j` (covered by adjacent pairs)
                    shared_all = mid_overlap & mask_j
                    if shared_all != 0:
                        overlapping_pairs.append((i, j, shared_all))

    if not overlapping_pairs:
        return

    first_i = min(p[0] for p in overlapping_pairs)
    last_j = max(p[1] for p in overlapping_pairs)
    involved = {idx for pair in overlapping_pairs for idx in (pair[0], pair[1])}
    pump_mask = overlapping_pairs[0][2]
    for _, _, pm in overlapping_pairs[1:]:
        if pump_mask & pm:
            pump_mask &= pm

    span = (seq_items[first_i].span[0], seq_items[last_j].span[1])
    if span in seen_spans:
        return
    seen_spans.add(span)

    degree = len(involved) + (0 if anchored_start or first_i > 0 else 1)
    complexity: ComplexityClass = "O(n^3)" if degree >= 3 else "O(n^2)"
    vuln_tok = pattern[span[0] : span[1]]

    # Build possessive/atomic safe rewrite for the overlapping quantifiers
    rewritten_parts: list[str] = []
    cursor = 0
    for idx in sorted(involved):
        if idx == last_j and len(involved) >= 2:
            # Locking earlier unbounded quantifiers or anchoring eliminates quadratic re-scanning
            pass
        item = seq_items[idx]
        u_q = _unwrap_transparent_groups(item)
        if isinstance(u_q, QuantifierNode) and idx < last_j:
            rewritten_parts.append(pattern[cursor : u_q.span[0]])
            atom_s = pattern[u_q.child.span[0] : u_q.child.span[1]]
            rewritten_parts.append(f"(?>{atom_s}{u_q.raw_quant})")
            cursor = u_q.span[1]
    rewritten_parts.append(pattern[cursor:])
    safe_rewrite = "".join(rewritten_parts)
    if not anchored_start and not safe_rewrite.startswith("^"):
        safe_rewrite = "^" + safe_rewrite

    out.append(
        RedosFinding(
            rule_id="REDOS003",
            severity="high",
            complexity=complexity,
            title=f"Polynomial {complexity} Overlapping Unbounded Quantifiers",
            vulnerable_token=vuln_tok,
            span=span,
            explanation=(
                f"Multiple unbounded quantifiers in `{vuln_tok}` compete for overlapping characters. "
                f"When a trailing token fails to match, the backtracking engine explores {complexity} "
                "partition boundaries across the input."
            ),
            safe_rewrite=safe_rewrite,
            pump_mask=pump_mask,
        )
    )


def _collect_redos_findings(
    parsed: ParsedRegex,
    *,
    anchored_start: bool,
) -> list[RedosFinding]:
    ignore_case = "i" in parsed.inline_flags
    dotall = "s" in parsed.inline_flags
    pattern = parsed.pattern

    findings: list[RedosFinding] = []
    seen_spans: set[tuple[int, int]] = set()
    exponential_spans: list[tuple[int, int]] = []

    def overlaps_exponential(span: tuple[int, int]) -> bool:
        return any(es[0] <= span[0] and span[1] <= es[1] for es in exponential_spans)

    def walk(node: RegexNode, *, in_repeater: bool, is_root: bool) -> None:
        if isinstance(node, GroupNode):
            if node.kind == "atomic":
                # Atomic group locks inner match; inner sub-tree can still have internal poly/exp if it fails internally,
                # so inspect its child independently as an isolated scope.
                walk(node.child, in_repeater=False, is_root=False)
                return
            walk(node.child, in_repeater=in_repeater, is_root=is_root)
            return

        if isinstance(node, QuantifierNode):
            if _is_large_repeater(node):
                # 1. Check REDOS001: Star-height >= 2 nested quantifier
                is_nested, nested_mask = _check_nested_quantifier_ambiguity(
                    node, ignore_case=ignore_case, dotall=dotall
                )
                if is_nested and node.span not in seen_spans:
                    seen_spans.add(node.span)
                    exponential_spans.append(node.span)
                    vuln_tok = pattern[node.span[0] : node.span[1]]
                    safe_rw = _suggest_nested_quantifier_rewrite(
                        pattern, node, ignore_case=ignore_case, dotall=dotall
                    )
                    findings.append(
                        RedosFinding(
                            rule_id="REDOS001",
                            severity="critical",
                            complexity="O(2^n)",
                            title="Exponential O(2^n) Nested Quantifier (Star-Height >= 2)",
                            vulnerable_token=vuln_tok,
                            span=node.span,
                            explanation=(
                                f"Outer quantifier `{node.raw_quant}` repeats an inner sub-expression "
                                f"(`{vuln_tok}`) that itself varies in length without a disjoint separator, "
                                "causing 2^n backtracking partitions on non-matching suffixes."
                            ),
                            safe_rewrite=safe_rw,
                            pump_mask=nested_mask,
                        )
                    )

                # 2. Check REDOS002: Overlapping alternation inside quantifier
                alt_node, alt_mask = _check_overlapping_alternation_in_quantifier(
                    node, ignore_case=ignore_case, dotall=dotall
                )
                if alt_node is not None and node.span not in seen_spans:
                    seen_spans.add(node.span)
                    exponential_spans.append(node.span)
                    vuln_tok = pattern[node.span[0] : node.span[1]]
                    safe_rw = _suggest_alternation_rewrite(
                        pattern, node, alt_node, ignore_case=ignore_case, dotall=dotall
                    )
                    findings.append(
                        RedosFinding(
                            rule_id="REDOS002",
                            severity="critical",
                            complexity="O(2^n)",
                            title="Exponential O(2^n) Overlapping Alternation Inside Quantifier",
                            vulnerable_token=vuln_tok,
                            span=node.span,
                            explanation=(
                                f"Multiple alternation branches inside `{vuln_tok}` accept common characters, "
                                "creating an exponential branching tree on every repeated character."
                            ),
                            safe_rewrite=safe_rw,
                            pump_mask=alt_mask,
                        )
                    )

            walk(
                node.child,
                in_repeater=in_repeater or _is_large_repeater(node),
                is_root=False,
            )
            return

        if isinstance(node, BackrefNode):
            if in_repeater and node.span not in seen_spans:
                seen_spans.add(node.span)
                vuln_tok = pattern[node.span[0] : node.span[1]]
                findings.append(
                    RedosFinding(
                        rule_id="REDOS004",
                        severity="critical",
                        complexity="O(2^n)",
                        title="Exponential Backreference Inside Quantifier",
                        vulnerable_token=vuln_tok,
                        span=node.span,
                        explanation=(
                            f"Backreference `{vuln_tok}` is evaluated inside a repeating quantifier, "
                            "which leaves regular Thompson-NFA linear bounds and enables exponential backtracking."
                        ),
                        safe_rewrite=pattern,
                        pump_mask=_chars_mask("a"),
                    )
                )
            return

        if isinstance(node, SequenceNode):
            for it in node.items:
                walk(it, in_repeater=in_repeater, is_root=False)

            flat_items = _flatten_non_atomic_sequence(node)
            # Check backreference after unbounded quantifier in same sequence (REDOS004 medium/high)
            has_prior_unbounded = False
            for it in flat_items:
                u_it = _unwrap_transparent_groups(it)
                if isinstance(u_it, QuantifierNode) and u_it.max_count is None and u_it.mode != "possessive":
                    has_prior_unbounded = True
                elif isinstance(u_it, BackrefNode) and has_prior_unbounded and u_it.span not in seen_spans:
                    seen_spans.add(u_it.span)
                    tok = pattern[u_it.span[0] : u_it.span[1]]
                    findings.append(
                        RedosFinding(
                            rule_id="REDOS004",
                            severity="medium",
                            complexity="O(n^2)",
                            title="Backreference Following Unbounded Quantifier",
                            vulnerable_token=tok,
                            span=u_it.span,
                            explanation=(
                                f"Backreference `{tok}` follows an unbounded quantifier, forcing repeated "
                                "substring comparisons across candidate capture lengths."
                            ),
                            safe_rewrite=pattern,
                            pump_mask=_chars_mask("a"),
                        )
                    )

            if not overlaps_exponential(node.span):
                _scan_polynomial_sequence(
                    flat_items,
                    pattern,
                    anchored_start=anchored_start if is_root else True,
                    ignore_case=ignore_case,
                    dotall=dotall,
                    out=findings,
                    seen_spans=seen_spans,
                )
            return

        if isinstance(node, AlternationNode):
            for br in node.branches:
                walk(br, in_repeater=in_repeater, is_root=is_root)
            return

        if isinstance(node, LookaroundNode):
            walk(node.child, in_repeater=False, is_root=False)

    walk(parsed.root, in_repeater=False, is_root=True)
    return findings


def _synthesize_witness_for_finding(
    parsed: ParsedRegex,
    nfa: ThompsonNFA,
    finding: RedosFinding,
) -> WitnessReport:
    """Construct a safe bounded `(prefix, pump_unit, fail_suffix)` witness and run `n = 4, 8, 12, 16`."""
    ignore_case = "i" in parsed.inline_flags
    dotall = "s" in parsed.inline_flags

    # Extract concrete prefix before the vulnerable span when root is a sequence
    prefix = ""
    trailing_first_mask = 0

    root_items = _flatten_non_atomic_sequence(parsed.root)
    before_Done = False
    after_started = False
    for item in root_items:
        if item.span[1] <= finding.span[0] and not before_Done:
            prefix += synthesize_sample(item, ignore_case=ignore_case, dotall=dotall)
        elif item.span[0] >= finding.span[1]:
            after_started = True
            trailing_first_mask |= first_chars_mask(item, ignore_case=ignore_case, dotall=dotall)
            if not is_nullable(item):
                break
        else:
            before_Done = True

    pump_char = _pick_char_from_mask(finding.pump_mask) or "a"
    pump_unit = pump_char

    # Choose a fail_suffix guaranteed NOT to allow the tail / whole pattern to succeed
    forbidden_mask = finding.pump_mask | (trailing_first_mask if after_started else 0)
    candidate_fail_mask = _ALL_CHARS_MASK & ~forbidden_mask
    fail_char = _pick_char_from_mask(candidate_fail_mask, prefer_fail=True)
    base_fail = fail_char if fail_char is not None else "!"
    candidate_suffixes = (base_fail, f"{base_fail}\n{base_fail}", "\n!")
    fail_suffix = base_fail
    best_probe_steps = -1
    for cand in candidate_suffixes:
        probe = prefix + (pump_unit * 4) + cand
        matched_probe, probe_steps = simulate_backtracking_steps(nfa, probe, max_steps=2_000)
        # Prefer suffixes that fail cleanly; break ties by higher backtracking amplification
        score_key = (0 if matched_probe else 10_000) + probe_steps
        if score_key > best_probe_steps:
            best_probe_steps = score_key
            fail_suffix = cand
            if not matched_probe and cand == base_fail:
                break

    pump_lengths = (4, 8, 12, 16)
    max_sim_steps = 25_000
    curve_pts: list[WitnessScalingPoint] = []

    t0 = time.perf_counter()
    for n in pump_lengths:
        test_input = prefix + (pump_unit * n) + fail_suffix
        _, steps = simulate_backtracking_steps(nfa, test_input, max_steps=max_sim_steps)
        curve_pts.append(
            WitnessScalingPoint(
                pump_count=n,
                steps=steps,
                capped=(steps >= max_sim_steps),
            )
        )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    base_steps = max(1, curve_pts[0].steps)
    peak_steps = curve_pts[-1].steps
    growth_ratio = peak_steps / base_steps
    preview_input = prefix + (pump_unit * 16) + fail_suffix

    return WitnessReport(
        prefix=prefix,
        pump_unit=pump_unit,
        fail_suffix=fail_suffix,
        preview_input=preview_input,
        curve=tuple(curve_pts),
        growth_ratio=growth_ratio,
        sim_elapsed_ms=elapsed_ms,
    )


_SEVERITY_RANK: dict[RiskLevel, int] = {
    "safe": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def analyze_redos(pattern_or_parsed: str | ParsedRegex) -> RedosAnalysisReport:
    """Statically analyze a regular expression for ReDoS complexity and synthesize a bounded witness."""
    parsed = (
        parse_regex(pattern_or_parsed)
        if isinstance(pattern_or_parsed, str)
        else pattern_or_parsed
    )
    nfa = build_thompson_nfa(parsed)
    raw_findings = _collect_redos_findings(parsed, anchored_start=nfa.anchored_start)

    # Sort findings by severity descending, then span offset
    raw_findings.sort(key=lambda f: (-_SEVERITY_RANK[f.severity], f.span[0]))

    if not raw_findings:
        return RedosAnalysisReport(
            pattern=parsed.pattern,
            risk_level="safe",
            complexity="O(n)",
            score=100,
            grade="A+",
            nfa_states=nfa.state_count,
            nfa_transitions=nfa.transition_count,
            findings=(),
            witness=None,
            recommended_pattern=parsed.pattern,
        )

    worst = raw_findings[0]
    witness = _synthesize_witness_for_finding(parsed, nfa, worst)

    if worst.severity == "critical":
        score, grade = 10, "F"
    elif worst.complexity == "O(n^3)":
        score, grade = 35, "D"
    elif worst.severity == "high":
        score, grade = 45, "D"
    else:
        score, grade = 72, "B"

    return RedosAnalysisReport(
        pattern=parsed.pattern,
        risk_level=worst.severity,
        complexity=worst.complexity,
        score=score,
        grade=grade,
        nfa_states=nfa.state_count,
        nfa_transitions=nfa.transition_count,
        findings=tuple(raw_findings),
        witness=witness,
        recommended_pattern=worst.safe_rewrite,
    )


# ---------------------------------------------------------------------------
# Codebase Scanner (`scan_directory_for_redos`) for Python & JS/TS
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExtractedRegexLiteral:
    """A regex literal discovered in a source code file."""

    file_path: str
    line: int
    column: int
    pattern: str
    language: Literal["python", "javascript"]


@dataclass(frozen=True)
class CodebaseRegexFinding:
    """A vulnerable regular expression found during codebase scanning."""

    file_path: str
    line: int
    column: int
    language: str
    pattern: str
    rule_id: str
    severity: RiskLevel
    complexity: ComplexityClass
    title: str
    vulnerable_token: str
    safe_rewrite: str
    witness_preview: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "line": self.line,
            "column": self.column,
            "language": self.language,
            "pattern": self.pattern,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "complexity": self.complexity,
            "title": self.title,
            "vulnerable_token": self.vulnerable_token,
            "safe_rewrite": self.safe_rewrite,
            "witness_preview": self.witness_preview,
        }


@dataclass(frozen=True)
class CodebaseScanReport:
    """Summary of scanning a file or repository for ReDoS vulnerabilities."""

    target: str
    files_scanned: int
    regexes_inspected: int
    findings: tuple[CodebaseRegexFinding, ...]
    score: int
    grade: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "regexes_inspected": self.regexes_inspected,
            "score": self.score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
        }


_DEFAULT_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "dist",
        "build",
        ".tox",
        ".eggs",
    }
)

_RE_CALL_NAMES = frozenset(
    {
        "compile",
        "search",
        "match",
        "fullmatch",
        "findall",
        "finditer",
        "sub",
        "subn",
        "split",
    }
)

_JS_EXTENSIONS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})


@dataclass(frozen=True)
class ScanConfig:
    """Optional repository-level scan configuration loaded from `.regexrail.toml` or `pyproject.toml`."""

    ignore_paths: tuple[str, ...] = ()
    ignore_rules: frozenset[str] = frozenset()


def load_scan_config(root: Path) -> ScanConfig:
    """Load `[tool.regexrail]` from `pyproject.toml` or `.regexrail.toml` if present."""
    base_dir = root if root.is_dir() else root.parent
    dot_cfg = base_dir / ".regexrail.toml"
    pyproject = base_dir / "pyproject.toml"

    raw_section: dict[str, Any] = {}
    if dot_cfg.is_file():
        try:
            raw_section = tomllib.loads(dot_cfg.read_text(encoding="utf-8"))
        except Exception:
            raw_section = {}
    elif pyproject.is_file():
        try:
            parsed_toml = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            tool_tbl = parsed_toml.get("tool", {})
            if isinstance(tool_tbl, dict):
                sec = tool_tbl.get("regexrail", {})
                if isinstance(sec, dict):
                    raw_section = sec
        except Exception:
            raw_section = {}

    raw_paths = raw_section.get("ignore_paths", [])
    raw_rules = raw_section.get("ignore_rules", [])
    ignore_paths = tuple(str(p) for p in raw_paths) if isinstance(raw_paths, list) else ()
    ignore_rules = (
        frozenset(str(r).upper() for r in raw_rules)
        if isinstance(raw_rules, list)
        else frozenset()
    )
    return ScanConfig(ignore_paths=ignore_paths, ignore_rules=ignore_rules)


def extract_python_regex_literals(source: str, file_label: str) -> list[ExtractedRegexLiteral]:
    """Extract regex pattern string literals from Python `re.*` calls via stdlib `ast`."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    re_module_aliases: set[str] = {"re", "regex"}
    direct_re_funcs: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in ("re", "regex"):
                    re_module_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module in ("re", "regex"):
            for alias in node.names:
                if alias.name in _RE_CALL_NAMES:
                    direct_re_funcs.add(alias.asname or alias.name)

    extracted: list[ExtractedRegexLiteral] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        is_re_call = False
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id in re_module_aliases
            and func.attr in _RE_CALL_NAMES
        ) or (isinstance(func, ast.Name) and func.id in direct_re_funcs):
            is_re_call = True

        if not is_re_call:
            continue

        pattern_arg: ast.expr | None = None
        if node.args:
            pattern_arg = node.args[0]
        else:
            for kw in node.keywords:
                if kw.arg == "pattern":
                    pattern_arg = kw.value
                    break

        if isinstance(pattern_arg, ast.Constant) and isinstance(pattern_arg.value, str):
            extracted.append(
                ExtractedRegexLiteral(
                    file_path=file_label,
                    line=pattern_arg.lineno,
                    column=pattern_arg.col_offset + 1,
                    pattern=pattern_arg.value,
                    language="python",
                )
            )

    extracted.sort(key=lambda item: (item.line, item.column))
    return extracted


_REGEX_ALLOWED_PREV_TOKENS = frozenset(
    {"(", "=", ":", "[", ",", "!", "&", "|", "?", "{", ";", "~", "+", "-", "*", "%", "^", "<", ">"}
)
_REGEX_ALLOWED_KEYWORDS = frozenset({"return", "case", "throw", "typeof", "void", "delete", "in", "of"})


def extract_js_ts_regex_literals(source: str, file_label: str) -> list[ExtractedRegexLiteral]:
    """Extract `/pattern/flags` and `new RegExp('...')` literals from JS/TS source safely."""
    results: list[ExtractedRegexLiteral] = []
    n = len(source)
    i = 0
    line = 1
    line_start = 0
    prev_non_space = ""
    prev_word = ""

    while i < n:
        ch = source[i]

        if ch == "\n":
            line += 1
            line_start = i + 1
            i += 1
            continue

        if ch in " \t\r\f\v":
            i += 1
            continue

        # Single-line comment //
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Multi-line comment /* ... */
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    line += 1
                    line_start = i + 1
                i += 1
            i += 2
            continue

        # Quoted string literal '...', "...", `...`
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            while i < n:
                c = source[i]
                if c == "\\":
                    if i + 1 < n and source[i + 1] == "\n":
                        line += 1
                        line_start = i + 2
                    i += 2
                    continue
                if c == "\n":
                    line += 1
                    line_start = i + 1
                if c == quote:
                    i += 1
                    break
                i += 1
            prev_non_space = quote
            prev_word = ""
            continue

        # Word / identifier (also check `RegExp("...")`)
        if ch.isalpha() or ch in ("_", "$"):
            w_start = i
            while i < n and (source[i].isalnum() or source[i] in ("_", "$")):
                i += 1
            word = source[w_start:i]
            if word == "RegExp":
                # Peek ahead for `(` + string literal
                j = i
                while j < n and source[j] in " \t":
                    j += 1
                if j < n and source[j] == "(":
                    j += 1
                    while j < n and source[j] in " \t":
                        j += 1
                    if j < n and source[j] in ("'", '"'):
                        q = source[j]
                        lit_col = (j - line_start) + 1
                        j += 1
                        buf: list[str] = []
                        valid_str = False
                        while j < n:
                            sc = source[j]
                            if sc == "\\" and j + 1 < n:
                                nxt_c = source[j + 1]
                                if nxt_c in ("'", '"', "\\"):
                                    buf.append(nxt_c)
                                elif nxt_c == "n":
                                    buf.append("\n")
                                elif nxt_c == "t":
                                    buf.append("\t")
                                else:
                                    buf.append("\\" + nxt_c)
                                j += 2
                                continue
                            if sc == "\n":
                                break
                            if sc == q:
                                valid_str = True
                                break
                            buf.append(sc)
                            j += 1
                        if valid_str and buf:
                            results.append(
                                ExtractedRegexLiteral(
                                    file_path=file_label,
                                    line=line,
                                    column=lit_col,
                                    pattern="".join(buf),
                                    language="javascript",
                                )
                            )
            prev_word = word
            prev_non_space = word[-1]
            continue

        # Potential regex literal `/pattern/flags`
        if ch == "/":
            can_be_regex = (
                prev_non_space == ""
                or prev_non_space in _REGEX_ALLOWED_PREV_TOKENS
                or prev_word in _REGEX_ALLOWED_KEYWORDS
            )
            if can_be_regex and i + 1 < n and source[i + 1] not in ("/", "*", "=", " "):
                lit_line = line
                lit_col = (i - line_start) + 1
                j = i + 1
                in_brackets = False
                closed = False
                while j < n:
                    rc = source[j]
                    if rc == "\n":
                        break
                    if rc == "\\":
                        j += 2
                        continue
                    if rc == "[":
                        in_brackets = True
                    elif rc == "]" and in_brackets:
                        in_brackets = False
                    elif rc == "/" and not in_brackets:
                        closed = True
                        break
                    j += 1
                if closed and j > i + 1:
                    pat_body = source[i + 1 : j]
                    j += 1  # consume closing '/'
                    while j < n and source[j] in "dgimsuvy":
                        j += 1
                    results.append(
                        ExtractedRegexLiteral(
                            file_path=file_label,
                            line=lit_line,
                            column=lit_col,
                            pattern=pat_body,
                            language="javascript",
                        )
                    )
                    i = j
                    prev_non_space = "/"
                    prev_word = ""
                    continue

        prev_non_space = ch
        prev_word = ""
        i += 1

    return results


def scan_directory_for_redos(
    target_path: str | Path,
    *,
    ignore_rules: set[str] | frozenset[str] | None = None,
) -> CodebaseScanReport:
    """Walk a file or directory for Python and JS/TS regex literals and detect ReDoS vulnerabilities."""
    root = Path(target_path)
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target_path}")

    cfg = load_scan_config(root)
    active_ignored_rules = set(cfg.ignore_rules)
    if ignore_rules:
        active_ignored_rules.update(r.upper() for r in ignore_rules)

    candidate_files: list[Path] = []
    base_dir = root if root.is_dir() else root.parent

    if root.is_file():
        candidate_files.append(root)
    else:
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(root).parts
            if any(part in _DEFAULT_SKIP_DIRS for part in rel_parts[:-1]):
                continue
            rel_posix = path.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel_posix, pat) for pat in cfg.ignore_paths):
                continue
            if path.suffix == ".py" or path.suffix in _JS_EXTENSIONS:
                candidate_files.append(path)

    findings: list[CodebaseRegexFinding] = []
    files_scanned = 0
    regexes_inspected = 0

    for file_path in candidate_files:
        try:
            source = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        files_scanned += 1
        rel_label = (
            file_path.name
            if root.is_file()
            else file_path.relative_to(base_dir).as_posix()
        )

        literals: list[ExtractedRegexLiteral] = []
        if file_path.suffix == ".py":
            literals = extract_python_regex_literals(source, rel_label)
        elif file_path.suffix in _JS_EXTENSIONS:
            literals = extract_js_ts_regex_literals(source, rel_label)

        for lit in literals:
            regexes_inspected += 1
            try:
                report = analyze_redos(lit.pattern)
            except RegexSyntaxError:
                continue

            for f in report.findings:
                if f.rule_id.upper() in active_ignored_rules:
                    continue
                witness_prev = report.witness.preview_input if report.witness else ""
                findings.append(
                    CodebaseRegexFinding(
                        file_path=lit.file_path,
                        line=lit.line,
                        column=lit.column,
                        language=lit.language,
                        pattern=lit.pattern,
                        rule_id=f.rule_id,
                        severity=f.severity,
                        complexity=f.complexity,
                        title=f.title,
                        vulnerable_token=f.vulnerable_token,
                        safe_rewrite=f.safe_rewrite,
                        witness_preview=witness_prev,
                    )
                )

    # Compute overall codebase regex safety score (0..100)
    penalty = 0
    for item in findings:
        if item.severity == "critical":
            penalty += 30
        elif item.severity == "high":
            penalty += 18
        elif item.severity == "medium":
            penalty += 10
        else:
            penalty += 4

    score = max(0, 100 - penalty)
    if score >= 97 and not findings:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    target_label = root.name or "."
    return CodebaseScanReport(
        target=target_label,
        files_scanned=files_scanned,
        regexes_inspected=regexes_inspected,
        findings=tuple(findings),
        score=score,
        grade=grade,
    )
