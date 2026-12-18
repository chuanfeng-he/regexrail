"""Tests for Thompson-NFA ReDoS Complexity Analyzer, Safe Witness Synthesizer & Codebase Scanner."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from regexrail.redos_nfa import (
    analyze_redos,
    build_thompson_nfa,
    scan_directory_for_redos,
    simulate_backtracking_steps,
)
from regexrail.regex_ast import parse_regex


@pytest.mark.parametrize(
    "safe_pattern",
    [
        r"^[a-z0-9_-]{3,24}$",
        r"^https?://(?P<host>[a-z0-9.-]+)/(?P<id>tok_[a-f0-9]{8,32})$",
        r"^([a-z]+,)+$",
        r"^(cat|dog|bird)+$",
        r"^(?>a+)+$",
        r"^(a++)+$",
    ],
)
def test_linear_time_safe_patterns_score_a_plus(safe_pattern: str) -> None:
    report = analyze_redos(safe_pattern)
    assert report.is_safe
    assert report.risk_level == "safe"
    assert report.complexity == "O(n)"
    assert report.score == 100
    assert report.grade == "A+"
    assert report.findings == ()


@pytest.mark.parametrize(
    "vuln_nested",
    [
        r"(a+)+$",
        r"^([a-zA-Z0-9]+)*$",
        r"^(\w+\s?)+$",
    ],
)
def test_exponential_nested_quantifiers_detected_fast_with_safe_rewrite(vuln_nested: str) -> None:
    t0 = time.perf_counter()
    report = analyze_redos(vuln_nested)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert elapsed_ms < 60.0
    assert report.risk_level == "critical"
    assert report.complexity == "O(2^n)"
    assert report.grade == "F"
    assert any(f.rule_id == "REDOS001" for f in report.findings)
    assert report.witness is not None
    assert report.witness.growth_ratio > 10.0

    # Applying the recommended safe rewrite must produce a SAFE O(n) pattern!
    fixed_report = analyze_redos(report.recommended_pattern)
    assert fixed_report.is_safe, (
        f"Expected rewrite {report.recommended_pattern!r} for {vuln_nested!r} to be safe"
    )


@pytest.mark.parametrize(
    "vuln_alt",
    [
        r"^(a|a)+$",
        r"^(\w|\d)+$",
        r"(.+|\s+)+x",
    ],
)
def test_exponential_overlapping_alternation_detected(vuln_alt: str) -> None:
    report = analyze_redos(vuln_alt)
    assert report.risk_level == "critical"
    assert report.complexity == "O(2^n)"
    assert any(f.rule_id in ("REDOS001", "REDOS002") for f in report.findings)
    assert report.witness is not None
    assert report.witness.growth_ratio > 10.0

    fixed = analyze_redos(report.recommended_pattern)
    assert fixed.is_safe


@pytest.mark.parametrize(
    "poly_pattern",
    [
        r"\s*.*\s*$",
        r"\d+.*\d+X",
        r".*a.*b",
    ],
)
def test_polynomial_overlapping_quantifiers_detected(poly_pattern: str) -> None:
    report = analyze_redos(poly_pattern)
    assert report.risk_level == "high"
    assert report.complexity in ("O(n^2)", "O(n^3)")
    assert any(f.rule_id == "REDOS003" for f in report.findings)
    assert report.witness is not None
    assert report.witness.growth_ratio > 2.5


def test_backreference_complexity_detected() -> None:
    exp_backref = analyze_redos(r"^((a+)\2)+$")
    assert exp_backref.risk_level == "critical"
    assert any(f.rule_id in ("REDOS001", "REDOS004") for f in exp_backref.findings)

    poly_backref = analyze_redos(r"^(.+)_+\1X$")
    assert any(f.rule_id == "REDOS004" for f in poly_backref.findings)


def test_atomic_lock_eliminates_nfa_backtracking_steps() -> None:
    vuln_nfa = build_thompson_nfa(parse_regex(r"^(a+)+$"))
    atomic_nfa = build_thompson_nfa(parse_regex(r"^(?>a+)+$"))

    matched_v, steps_v = simulate_backtracking_steps(vuln_nfa, "a" * 12 + "!")
    matched_a, steps_a = simulate_backtracking_steps(atomic_nfa, "a" * 12 + "!")

    assert not matched_v and not matched_a
    assert steps_v > 2000
    assert steps_a < 120


def test_codebase_scanner_python_and_typescript(tmp_path: Path) -> None:
    py_file = tmp_path / "validators.py"
    py_file.write_text(
        "import re\n"
        "from re import search\n\n"
        "SAFE_SLUG = re.compile(r'^[a-z0-9-]+$')\n"
        "BAD_TOKEN = re.compile(r'^([a-zA-Z0-9]+)*$')\n"
        "def check(text: str) -> bool:\n"
        "    return bool(search(r'^(\\w|\\d)+$', text))\n",
        encoding="utf-8",
    )

    ts_file = tmp_path / "router.ts"
    ts_file.write_text(
        "// Division expression must not be confused with regex literal:\n"
        "const ratio = 100 / 5 / 2;\n"
        "export const safeRoute = /^\\/v1\\/items\\/[0-9]+$/;\n"
        "export const badPoly = /\\d+.*\\d+X/;\n"
        "export const badCtor = new RegExp('^(a+)+$');\n",
        encoding="utf-8",
    )

    scan = scan_directory_for_redos(tmp_path)
    assert scan.files_scanned == 2
    assert scan.regexes_inspected == 6
    assert len(scan.findings) == 4
    assert scan.score < 50

    # Test .regexrail.toml ignore_paths support
    (tmp_path / ".regexrail.toml").write_text(
        'ignore_paths = ["router.ts"]\nignore_rules = ["REDOS002"]\n',
        encoding="utf-8",
    )
    filtered = scan_directory_for_redos(tmp_path)
    assert filtered.files_scanned == 1
    assert len(filtered.findings) == 1
    assert filtered.findings[0].rule_id == "REDOS001"
