"""Markdown hover cards and Quick-Fix WorkspaceEdit code actions for LSP."""

from __future__ import annotations

from typing import Any

from lexgraph_lah.exposure.models import QuantitativeExposureReport
from lexgraph_lah.middleware.pii_scrubber import scrub_malaysian_pii


def _pos_in_range(pos: dict[str, int], rng: dict[str, dict[str, int]]) -> bool:
    ln = int(pos.get("line", 0))
    ch = int(pos.get("character", 0))
    st, en = rng["start"], rng["end"]
    if ln < st["line"] or ln > en["line"]:
        return False
    if ln == st["line"] and ch < st["character"]:
        return False
    return not (ln == en["line"] and ch > en["character"])


def _ranges_overlap(a: dict[str, Any], b: dict[str, Any]) -> bool:
    a_st, a_en = a["start"], a["end"]
    b_st, b_en = b["start"], b["end"]
    a_before_b = (a_en["line"], a_en["character"]) < (b_st["line"], b_st["character"])
    b_before_a = (b_en["line"], b_en["character"]) < (a_st["line"], a_st["character"])
    return not (a_before_b or b_before_a)


def build_hover_response(
    text: str,
    position: dict[str, int],
    diagnostics: list[dict[str, Any]],
    exposure: QuantitativeExposureReport,
) -> dict[str, Any] | None:
    """Builds Markdown hover card with EN/BM statutory span, Act 388 s. 63 & MYR exposure."""
    hits = [d for d in diagnostics if _pos_in_range(position, d["range"])]
    if not hits and not text.strip():
        return None
    target = hits[0] if hits else (diagnostics[0] if diagnostics else None)
    stamp = exposure.stamp_duty_assessment
    lines = [
        f"### `lexgraph-lah` Symbolic Audit (`{exposure.as_of_date.isoformat()}` | `$0.00 USD`)",
        f"- **Statutory Fine Ceiling:** `RM {exposure.statutory_fine_ceiling_myr}` | **Unhedged Gap:** `RM {exposure.unhedged_exposure_gap_myr}`",
        f"- **Act 378 Stamp Duty:** `RM {stamp.total_payable_myr}` (`s. 52 inadmissible={stamp.inadmissible_s52}`)",
    ]
    if target is not None:
        data = target.get("data", {})
        lines.extend(
            [
                f"- **Diagnostic (`{target['code']}`):** {target['message']}",
                f"- **Statutes / Spans:** `{', '.join(data.get('statute_ids') or ['Statutory Lattice'])}` (`{', '.join(data.get('span_ids') or ['SPAN-ACT-388-SEC-63-V1'])}`)",
                f"- **Prevalence:** {data.get('prevalence_note', 'Act 388 s. 63: Authoritative BM text prevails.')}",
                f"- **EN / BM Safe Harbor:** {data.get('replacement_en_bm', '')}",
            ]
        )
    else:
        lines.append(
            "- **Prevalence:** Act 388 s. 63 — Authoritative BM text prevails on ambiguity."
        )
    safe_md = scrub_malaysian_pii("\n".join(lines)).masked_text
    return {"contents": {"kind": "markdown", "value": safe_md}}


def build_code_actions(
    uri: str,
    range_obj: dict[str, Any],
    diagnostics: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Generates Quick-Fix `WorkspaceEdit` code actions replacing breaching spans cleanly."""
    actions: list[dict[str, Any]] = []
    for diag in diagnostics:
        if not _ranges_overlap(range_obj, diag["range"]):
            continue
        rep_txt = str(diag.get("data", {}).get("replacement_en_bm") or "").strip()
        if not rep_txt:
            continue
        actions.append(
            {
                "title": f"LexGraph Quick-Fix ({diag['code']}): Replace with Bilingual Safe Harbor",
                "kind": "quickfix",
                "diagnostics": [diag],
                "isPreferred": True,
                "edit": {
                    "changes": {
                        uri: [
                            {
                                "range": diag["range"],
                                "newText": rep_txt,
                            }
                        ]
                    }
                },
            }
        )
    return actions
