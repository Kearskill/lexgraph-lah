"""Chromium-free unit tests for Stage 3 Anti-Vibe & Visual Regression Gate helpers."""

from __future__ import annotations

from pathlib import Path

import pytest

from lexgraph_lah.ui.visual_gate import (
    compare_images_pillow,
    contains_emoji,
    find_overlapping_boxes,
    has_purple_gradient,
    is_purple_rgb,
    validate_border_radius_values,
)


def test_anti_vibe_color_emoji_and_radius_validators() -> None:
    """Rejects purple RGB/gradients, UI emojis, and non-institutional border radii."""
    # Deep Judicial Navy (#0F4C81) and neutral slate / emerald / crimson pass cleanly
    assert is_purple_rgb(15, 76, 129) is False
    assert is_purple_rgb(22, 101, 52) is False
    assert is_purple_rgb(153, 27, 27) is False
    assert is_purple_rgb(248, 249, 250) is False

    # Classic AI-slop violet/purple (#7C3AED, rgb(124, 58, 237)) is blocked
    assert is_purple_rgb(124, 58, 237) is True
    assert is_purple_rgb(147, 51, 234) is True

    assert has_purple_gradient("none") is False
    assert has_purple_gradient("linear-gradient(135deg, #6d28d9, #4f46e5)") is True
    assert (
        has_purple_gradient("linear-gradient(180deg, rgb(124, 58, 237), #ffffff)")
        is True
    )

    assert contains_emoji("Audit Selected Clause · Act 709") == []
    assert contains_emoji("Legal Check 🚀✅") != []

    assert validate_border_radius_values([0, 2, 4, 6]) == []
    assert validate_border_radius_values([4.0, 24.0, 999.0]) == [24.0, 999.0]


def test_geometry_bounding_box_overlap_detection() -> None:
    """Detects overlapping boxes beyond subpixel rounding tolerance."""
    non_overlapping = [
        {"id": "navRail", "left": 0, "top": 48, "right": 220, "bottom": 1000},
        {"id": "worksurface", "left": 220, "top": 48, "right": 1220, "bottom": 1000},
        {"id": "inspector", "left": 1220, "top": 48, "right": 1600, "bottom": 1000},
    ]
    assert find_overlapping_boxes(non_overlapping) == []

    overlapping = [
        {"id": "btnA", "left": 100, "top": 10, "right": 220, "bottom": 42},
        {"id": "btnB", "left": 205, "top": 10, "right": 310, "bottom": 42},
    ]
    assert find_overlapping_boxes(overlapping) == [("btnA", "btnB")]


def test_pillow_image_diff_and_heatmap(tmp_path: Path) -> None:
    """Verifies identical images pass and drifted pixels breach threshold & emit heatmap."""
    pil_image = pytest.importorskip("PIL.Image")
    pil_draw = pytest.importorskip("PIL.ImageDraw")

    base = pil_image.new("RGB", (100, 100), (248, 249, 250))
    cand_same = base.copy()
    cand_shifted = base.copy()
    draw = pil_draw.Draw(cand_shifted)
    draw.rectangle([20, 20, 60, 60], fill=(15, 76, 129))

    base_p = tmp_path / "base.png"
    same_p = tmp_path / "same.png"
    drift_p = tmp_path / "drift.png"
    diff_p = tmp_path / "diff-heatmap.png"

    base.save(base_p)
    cand_same.save(same_p)
    cand_shifted.save(drift_p)

    ok_res = compare_images_pillow(base_p, same_p, max_diff_ratio=0.005)
    assert ok_res["passed"] is True
    assert ok_res["diff_ratio"] == 0.0

    bad_res = compare_images_pillow(
        base_p, drift_p, diff_output_path=diff_p, max_diff_ratio=0.005
    )
    assert bad_res["passed"] is False
    assert bad_res["diff_ratio"] > 0.05
    assert diff_p.is_file()
