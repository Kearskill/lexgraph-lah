"""Bilingual EN/BM statutory specs for SSM BO Guidelines (2025) & PD 7/2021 (rev. 2026)."""

from __future__ import annotations

from datetime import date
from typing import Any

from lexgraph_lah.graph.bo_statutes_data import _parse_dc
from lexgraph_lah.schemas.domain import AuthorityTier

_T5 = AuthorityTier.TIER_5_AGENCY_CIRCULAR
_RAW = """
SSM-BO-GUIDELINES-2025-V1|BO-GUIDELINES|SSM Guidelines for Reporting Framework for Beneficial Ownership (rev. 2025-01-10)|2025-01-10|SSM BO Guidelines (rev. 2025-01-10)|SSM BO Guidelines: Companies shall verify natural-person effective control, record senior management fallback only after documented exhaustion, and avoid RM20,000 default penalties.|Garis Panduan BO SSM: Syarikat hendaklah menentusahkan kawalan berkesan orang sebenar, merekodkan pengurusan kanan hanya selepas usaha didokumenkan, dan mengelakkan penalti RM20,000.|DC-SSM-BO-2025-NAT~OBLIGATION~bo_natural_person_disclosure_required~==~B1~boolean~SSM BO Guidelines (rev. 2025-01-10) natural-person verification requirement.
SSM-PD-7-2021-REV2026-V1|PD-7-2021|SSM Practice Directive 7/2021 (rev. 2026-08-05)|2026-08-05|SSM Practice Directive 7/2021 (rev. 2026-08-05)|SSM Practice Directive 7/2021: Beneficial ownership changes shall be lodged electronically via SSM e-BOS within 14 days and remain current prior to MBRS annual return submission.|Arahan Amalan SSM 7/2021: Perubahan pemunyaan benefisial hendaklah diserahkan secara elektronik melalui SSM e-BOS dalam tempoh 14 hari sebelum penghantaran penyata tahunan MBRS.|DC-SSM-PD7-2026-EBOS~OBLIGATION~ebos_lodgement_max_days~<=~14.0~days~PD 7/2021 (rev. 2026-08-05) 14-day e-BOS & MBRS lodgement interlock.
"""

SSM_BO_GUIDELINE_SPECS: tuple[tuple[Any, ...], ...] = tuple(
    (p[0], p[1], p[2], date.fromisoformat(p[3]), _T5, p[4], p[5], p[6], _parse_dc(p[7]))
    for ln in _RAW.strip().splitlines()
    for p in (ln.split("|"),)
)
