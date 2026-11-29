"""
Flake-Free Visual Regression & Anti-Vibe Geometry Validation Helpers.

Separates pure-Python DOM/geometry invariant evaluators (importable in fast offline
unit tests with zero browser dependencies) from lazy Pillow image comparison and
3x2 Retina composite sheet generation.
"""

from __future__ import annotations

import importlib
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_EMOJI_RE = re.compile(
    "[\U0001f300-\U0001faff\u2600-\u27bf\U0001f1e6-\U0001f1ff]+",
    flags=re.UNICODE,
)

_RGB_FUNC_RE = re.compile(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)")
_PURPLE_GRADIENT_HINT_RE = re.compile(
    r"(?:#(?:[789a-f][0-9a-f][0-5][0-9a-f][89a-f][0-9a-f]|6d28d9|7c3aed|8b5cf6|9333ea|a855f7|6366f1)|purple|violet|indigo|fuchsia|magenta)",
    re.IGNORECASE,
)


def is_purple_rgb(r: int, g: int, b: int) -> bool:
    """
    Flags purple/violet/indigo RGB dominance while allowing Deep Judicial Navy (#0F4C81:
    r=15, g=76, b=129), slate blues, crimson alerts, emerald passes, and amber warnings.
    """
    return b >= 110 and r >= 80 and (b - g) >= 22 and (r - g) >= 18


def has_purple_gradient(css_bg_image: str) -> bool:
    """Checks computed CSS `backgroundImage` values for purple gradient colors."""
    val = (css_bg_image or "").strip()
    if not val or val == "none":
        return False
    if _PURPLE_GRADIENT_HINT_RE.search(val):
        return True
    for match in _RGB_FUNC_RE.finditer(val):
        r, g, b = int(match.group(1)), int(match.group(2)), int(match.group(3))
        if is_purple_rgb(r, g, b):
            return True
    return False


def contains_emoji(text: str) -> list[str]:
    """Returns any emoji characters/sequences detected inside rendered UI chrome text."""
    return _EMOJI_RE.findall(text or "")


def validate_border_radius_values(
    radii_px: Sequence[float],
    *,
    allowed: tuple[float, ...] = (0.0, 2.0, 4.0, 6.0),
) -> list[float]:
    """Returns any border-radius pixel values outside the standardized institutional set."""
    out: list[float] = []
    for val in radii_px:
        rounded = round(float(val), 2)
        if not any(abs(rounded - target) <= 0.1 for target in allowed):
            out.append(rounded)
    return out


def find_overlapping_boxes(
    boxes: Sequence[dict[str, Any]],
    *,
    tolerance_px: float = 1.0,
) -> list[tuple[str, str]]:
    """
    Detects pairwise overlapping bounding boxes `{id, left, top, right, bottom}` beyond
    `tolerance_px` rounding jitter.
    """
    overlaps: list[tuple[str, str]] = []
    n = len(boxes)
    for i in range(n):
        a = boxes[i]
        ax1, ay1 = float(a["left"]), float(a["top"])
        ax2, ay2 = float(a["right"]), float(a["bottom"])
        if ax2 - ax1 <= 0.0 or ay2 - ay1 <= 0.0:
            continue
        for j in range(i + 1, n):
            b = boxes[j]
            bx1, by1 = float(b["left"]), float(b["top"])
            bx2, by2 = float(b["right"]), float(b["bottom"])
            if bx2 - bx1 <= 0.0 or by2 - by1 <= 0.0:
                continue
            inter_w = min(ax2, bx2) - max(ax1, bx1)
            inter_h = min(ay2, by2) - max(ay1, by1)
            if inter_w > tolerance_px and inter_h > tolerance_px:
                overlaps.append((str(a.get("id", i)), str(b.get("id", j))))
    return overlaps


def _load_pillow() -> tuple[Any, Any, Any, Any]:
    image_mod = importlib.import_module("PIL.Image")
    chops_mod = importlib.import_module("PIL.ImageChops")
    draw_mod = importlib.import_module("PIL.ImageDraw")
    filter_mod = importlib.import_module("PIL.ImageFilter")
    return image_mod, chops_mod, draw_mod, filter_mod


def compare_images_pillow(
    baseline_path: Path,
    candidate_path: Path,
    diff_output_path: Path | None = None,
    *,
    max_diff_ratio: float = 0.005,
    channel_tolerance: int = 12,
    aa_neighborhood: bool = True,
) -> dict[str, Any]:
    """
    Compares baseline vs candidate PNG with subpixel font anti-aliasing resilience and
    thresholded pixel diff ratio (`<= max_diff_ratio`). Generates a red-highlighted
    heatmap PNG at `diff_output_path` whenever differences exceed the threshold.
    """
    image_mod, chops_mod, _, filter_mod = _load_pillow()
    base = image_mod.open(baseline_path).convert("RGB")
    cand = image_mod.open(candidate_path).convert("RGB")

    size_mismatch = base.size != cand.size
    if size_mismatch:
        cand_cmp = cand.resize(base.size, image_mod.Resampling.BICUBIC)
    else:
        cand_cmp = cand

    width, height = base.size
    total_pixels = max(1, width * height)

    raw_diff = chops_mod.difference(base, cand_cmp)
    if aa_neighborhood:
        # Compare candidate against local 3x3 min/max envelope of baseline so 1px
        # cross-OS font anti-aliasing shifts produce zero false positives while
        # shifted boxes, color changes, or missing text still breach cleanly.
        base_min = base.filter(filter_mod.MinFilter(3))
        base_max = base.filter(filter_mod.MaxFilter(3))
        underflow = chops_mod.subtract(base_min, cand_cmp)
        overflow = chops_mod.subtract(cand_cmp, base_max)
        envelope_diff = chops_mod.lighter(underflow, overflow)
    else:
        envelope_diff = raw_diff

    # Collapse per-pixel max channel delta cleanly using Pillow grayscale + point threshold
    gray_max = envelope_diff.convert("L")
    mask = gray_max.point(lambda px: 255 if px > channel_tolerance else 0)
    hist = mask.histogram()
    diff_pixels = int(hist[255]) if len(hist) > 255 else 0
    diff_ratio = diff_pixels / float(total_pixels)
    passed = (not size_mismatch) and (diff_ratio <= max_diff_ratio)

    if diff_output_path is not None and (not passed or diff_pixels > 0):
        diff_output_path.parent.mkdir(parents=True, exist_ok=True)
        heatmap = base.convert("RGBA")
        dimmed = image_mod.blend(
            base, image_mod.new("RGB", base.size, (248, 249, 250)), alpha=0.55
        )
        red_layer = image_mod.new("RGB", base.size, (220, 38, 38))
        heatmap_rgb = image_mod.composite(red_layer, dimmed, mask)
        heatmap = heatmap_rgb
        heatmap.save(diff_output_path, format="PNG", optimize=True)

    return {
        "baseline": str(baseline_path),
        "candidate": str(candidate_path),
        "size_baseline": base.size,
        "size_candidate": cand.size,
        "size_mismatch": size_mismatch,
        "diff_pixels": diff_pixels,
        "total_pixels": total_pixels,
        "diff_ratio": round(diff_ratio, 6),
        "max_diff_ratio": max_diff_ratio,
        "passed": passed,
        "diff_heatmap": str(diff_output_path)
        if diff_output_path and not passed
        else None,
    }


def create_overview_composite(preview_dir: Path) -> Path:
    """Stitches 6 desktop views into a crisp 3x2 institutional master overview PNG."""
    image_mod, _, draw_mod, _ = _load_pillow()
    tiles_spec = [
        (
            "01-contract-redline-workbench.png",
            "01 / Contract & Redline Audit + Evidence Inspector",
        ),
        (
            "02-statutory-graph-lineage.png",
            "02 / Statutory Graph & Bi-Temporal Lineage",
        ),
        (
            "03-deontic-incident-playbook.png",
            "03 / Deontic Envelope & Incident Playbooks",
        ),
        (
            "04-portfolio-attestation-finops.png",
            "04 / Portfolio, DLQ Monitor, Playbook & Ed25519",
        ),
        (
            "06-word-addin-simulator.png",
            "06 / Zero-Bloat Word Add-in (Office.js) & Tracked Redline Simulator",
        ),
        (
            "07-counter-redline-retrieval-explain.png",
            "07 / Counter-Redline .docx Compiler & Retrieval Explainability",
        ),
    ]
    tiles: list[tuple[Any, str]] = []
    tile_w, tile_h = 1280, 800
    for filename, title in tiles_spec:
        img = image_mod.open(preview_dir / filename).convert("RGB")
        resized = img.resize((tile_w, tile_h), image_mod.Resampling.LANCZOS)
        tiles.append((resized, title))

    pad = 24
    header_h = 40
    cols = 2
    rows = 3
    canvas_w = pad * (cols + 1) + tile_w * cols
    canvas_h = pad * (rows + 1) + (tile_h + header_h) * rows

    canvas = image_mod.new("RGB", (canvas_w, canvas_h), (248, 249, 250))
    draw = draw_mod.Draw(canvas)

    for idx, (tile, title) in enumerate(tiles):
        c = idx % cols
        r = idx // cols
        x = pad + c * (tile_w + pad)
        y = pad + r * (tile_h + header_h + pad)
        draw.rectangle(
            [x - 1, y - 1, x + tile_w, y + header_h + tile_h],
            outline=(203, 213, 225),
            width=2,
        )
        draw.rectangle([x, y, x + tile_w - 1, y + header_h - 1], fill=(255, 255, 255))
        draw.text((x + 16, y + 13), title, fill=(15, 76, 129))
        canvas.paste(tile, (x, y + header_h))

    out_path = preview_dir / "00-full-overview-composite.png"
    canvas.save(out_path, format="PNG", optimize=True)
    return out_path
