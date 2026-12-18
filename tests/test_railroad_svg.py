"""Tests for the Recursive Box-Layout Dark-Glass Vector SVG Railroad Renderer."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from regexrail.railroad_svg import render_railroad_svg


@pytest.mark.parametrize("theme", ["cyber", "amber", "blueprint"])
def test_render_railroad_svg_xml_valid_across_themes(theme: str) -> None:
    pattern = r"^https?://(?P<domain>[a-z0-9.-]+)(?::(?P<port>\d{2,5}))?/(?>v[1-9]\d*)/(?:items|users)$"
    svg = render_railroad_svg(pattern, theme=theme, show_header=True)
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert "Group #1: &lt;domain&gt;" in svg
    assert "Atomic (?&gt;...)" in svg
    assert "2..5" in svg


def test_render_railroad_svg_escapes_xml_special_characters() -> None:
    pattern = r'^(?P<tag><[a-z]+&"attr">)|[^\x00<>"]+?$'
    svg = render_railroad_svg(pattern, theme="cyber", show_header=True)
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert "0+ · lazy" in svg or "1+ · lazy" in svg


def test_render_railroad_svg_quantifier_modes_and_headerless() -> None:
    svg = render_railroad_svg(r"a*?b++c{3}d{1}e?", theme="blueprint", show_header=False)
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert "0+ · lazy" in svg
    assert "1+ · possessive" in svg
    assert "×3" in svg


def test_repository_svg_assets_are_xml_valid() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    for rel in ("assets/demo.svg", "assets/railroad-example.svg", "assets/badge.svg"):
        asset_path = repo_root / rel
        assert asset_path.is_file(), f"Missing asset {rel}"
        svg_content = asset_path.read_text(encoding="utf-8")
        parsed_xml = ET.fromstring(svg_content)
        assert parsed_xml.tag.endswith("svg")
