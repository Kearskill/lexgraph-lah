"""CLI generator for templated Microsoft Word Add-in `manifest.xml` packages."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from lexgraph_lah.ui.word_addin.render import (
    normalize_public_base_url,
    render_manifest_xml,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate a Microsoft Word sideload manifest.xml bound to your LexGraph host."
    )
    parser.add_argument(
        "--base-url",
        default="https://localhost:8000",
        help="Public HTTPS origin where lexgraph-lah serves /word-addin/* endpoints.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("lexgraph-word-manifest.xml"),
        help="Destination path for the rendered manifest.xml.",
    )
    parser.add_argument(
        "--allow-http",
        action="store_true",
        help="Allow non-HTTPS base URLs (for synthetic offline testing only).",
    )
    args = parser.parse_args(argv)

    normalized = normalize_public_base_url(args.base_url)
    if not args.allow_http and not normalized.lower().startswith("https://"):
        print(
            f"ERROR: Microsoft Office requires an https:// URL for sideloading (got '{normalized}'). "
            "Pass --allow-http only for synthetic testing.",
            file=sys.stderr,
        )
        return 2

    xml_text = render_manifest_xml(normalized)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(xml_text, encoding="utf-8")
    print(f"Generated Word Add-in manifest -> {args.output} ({normalized})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
