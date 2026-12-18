"""Tests for the pure-Python recursive-descent regex AST parser & explainer."""

from __future__ import annotations

import pytest

import regexrail.regex_ast as regex_ast_mod
from regexrail.regex_ast import (
    AlternationNode,
    AnchorNode,
    BackrefNode,
    CharClassNode,
    GroupNode,
    LookaroundNode,
    QuantifierNode,
    RegexSyntaxError,
    SequenceNode,
    ast_to_dict,
    explain_regex,
    format_explanation_text,
    parse_regex,
)


def test_zero_private_stdlib_parser_imports() -> None:
    """Ensure regex_ast never imports deprecated private CPython sre_parse / re._parser modules."""
    imported_names = set(dir(regex_ast_mod))
    assert "sre_parse" not in imported_names
    assert "_parser" not in imported_names


def test_parse_alternation_and_sequence() -> None:
    parsed = parse_regex(r"alpha|beta|gamma")
    assert isinstance(parsed.root, AlternationNode)
    assert len(parsed.root.branches) == 3
    first = parsed.root.branches[0]
    assert isinstance(first, SequenceNode)
    assert len(first.items) == 5


def test_parse_quantifiers_greedy_lazy_possessive_and_literal_braces() -> None:
    parsed = parse_regex(r"a*b+?c*+d{3}e{2,}f{4,8}g{not_quant}")
    assert isinstance(parsed.root, SequenceNode)
    q_star = parsed.root.items[0]
    q_lazy = parsed.root.items[1]
    q_poss = parsed.root.items[2]
    q_exact = parsed.root.items[3]
    q_min = parsed.root.items[4]
    q_range = parsed.root.items[5]

    assert isinstance(q_star, QuantifierNode) and (q_star.min_count, q_star.max_count, q_star.mode) == (0, None, "greedy")
    assert isinstance(q_lazy, QuantifierNode) and (q_lazy.min_count, q_lazy.max_count, q_lazy.mode) == (1, None, "lazy")
    assert isinstance(q_poss, QuantifierNode) and (q_poss.min_count, q_poss.max_count, q_poss.mode) == (0, None, "possessive")
    assert isinstance(q_exact, QuantifierNode) and (q_exact.min_count, q_exact.max_count) == (3, 3)
    assert isinstance(q_min, QuantifierNode) and (q_min.min_count, q_min.max_count) == (2, None)
    assert isinstance(q_range, QuantifierNode) and (q_range.min_count, q_range.max_count) == (4, 8)


def test_parse_groups_named_pcre_atomic_and_flags() -> None:
    parsed = parse_regex(r"(?i)(?P<scheme>https?)://(?<host>(?>[a-z0-9.-]+))(?::(\d+))?(?m:^ok$)")
    assert parsed.group_count == 3
    assert parsed.named_groups == {"scheme": 1, "host": 2}
    assert "i" in parsed.inline_flags

    serialized = ast_to_dict(parsed.root)
    assert serialized["type"] == "sequence"


def test_parse_lookarounds_anchors_and_backreferences() -> None:
    parsed = parse_regex(r"\A(?=\w)(?<!_)(?P<tag>[a-z]+)=(?P=tag)\1(?!\d)\b\Z")
    assert isinstance(parsed.root, SequenceNode)
    items = parsed.root.items
    assert isinstance(items[0], AnchorNode) and items[0].kind == r"\A"
    assert isinstance(items[1], LookaroundNode) and items[1].direction == "ahead" and items[1].positive
    assert isinstance(items[2], LookaroundNode) and items[2].direction == "behind" and not items[2].positive
    assert isinstance(items[3], GroupNode) and items[3].name == "tag"
    assert isinstance(items[5], BackrefNode) and items[5].target == "tag"
    assert isinstance(items[6], BackrefNode) and items[6].target == 1


def test_parse_char_classes_escapes_and_posix() -> None:
    parsed = parse_regex(r"[]a-z0-9_^-][^/\x20\u0041][:alnum:]]")
    assert isinstance(parsed.root, SequenceNode)
    c1 = parsed.root.items[0]
    c2 = parsed.root.items[1]
    assert isinstance(c1, CharClassNode) and not c1.negated
    assert isinstance(c2, CharClassNode) and c2.negated


def test_parse_verbose_flag_and_inline_comments() -> None:
    pattern = """(?x)
    ^ (?# anchor at start)
    (?P<id> [a-f0-9]{8} )  # 8-hex identifier
    $
    """
    parsed = parse_regex(pattern)
    assert parsed.named_groups == {"id": 1}
    assert isinstance(parsed.root, SequenceNode)


@pytest.mark.parametrize(
    "bad_pattern",
    [
        r"(unclosed",
        r"extra)",
        r"[unclosed",
        r"trailing\\",
        r"*leading_quant",
        r"a**",
        r"a{5,2}",
        r"^+",
        r"[z-a]",
        r"(?P<dup>a)(?P<dup>b)",
        r"\x1",
    ],
)
def test_syntax_errors_raise_cleanly(bad_pattern: str) -> None:
    # Handle single trailing backslash explicitly in test parameterization
    pat = "\\" if bad_pattern == r"trailing\\" else bad_pattern
    with pytest.raises(RegexSyntaxError):
        parse_regex(pat)


def test_explain_regex_plain_english_steps() -> None:
    steps = explain_regex(r"^https?://(?P<domain>[a-z0-9.-]+)$")
    assert len(steps) >= 5
    rendered = format_explanation_text(steps)
    assert "Capturing Group #1 <domain>" in rendered
    assert "start of string" in rendered.lower()
