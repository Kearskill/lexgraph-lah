"""Highest fines of each law on a given date, each with the provision that sets it."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from typing import Literal, NamedTuple

from lexgraph_lah.config import settings
from lexgraph_lah.core.rules import parse_dsl_rows, span_ids_for
from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.exposure.models import RegimePenaltyEntry
from lexgraph_lah.exposure.rule78 import compute_rule_of_78_overcharge
from lexgraph_lah.graph.deontic_solver import normalize_regimes
from lexgraph_lah.graph.temporal_store import get_default_temporal_store

ZERO = Decimal("0.00")


class _Fine(NamedTuple):
    since: date
    amount: Decimal
    citation: str
    node_id: str
    binds: str


# Law | in force from | highest fine | set by | corpus provision | who can be fined
_FINES_DSL = """
ACT_709|2013-11-15|300000.00|Personal Data Protection Act 2010 [Act 709] s. 5(2)|PDPA-2010-SEC-9-V1|data users
ACT_709|2025-04-01|1000000.00|Personal Data Protection Act 2010 [Act 709] s. 5(2)|PDPA-2010-SEC-9-P2-PROC|data controllers and data processors
ACT_854|2024-08-26|500000.00|Cyber Security Act 2024 [Act 854] s. 23(2)|CSA-2024-SEC-23-V1|designated NCII entities
ACT_866|2026-01-01|10000000.00|Online Safety Act 2025 [Act 866] s. 39(2)|ACT-866-SEC-15-V1|licensed online platforms
ACT_758|2013-06-30|10000000.00|Financial Services Act 2013 [Act 758] s. 133(4)|ACT-758-SEC-133-4-V1|anyone with access to a financial institution's customer information
"""
_FINES: dict[str, list[_Fine]] = {}
for _law, _since, _amount, *_rest in parse_dsl_rows(_FINES_DSL, 6):
    _FINES.setdefault(_law, []).append(
        _Fine(date.fromisoformat(_since), Decimal(_amount), *_rest)
    )


def _cyber_cutover() -> date:
    try:
        return date.fromisoformat(
            settings.cybercrimes_bill_2026_commencement_date.strip()
        )
    except ValueError:
        return date(2027, 3, 1)


def _eval_one(
    reg: str,
    *,
    as_of: date,
    inv_cnt: int,
    inv_mode: Literal["min", "max"],
    turnover: Decimal | None,
    ov_873: Decimal | None,
) -> tuple[RegimePenaltyEntry, list[str]] | None:
    """The fine and the provisions behind it."""
    if fines := _FINES.get(reg):
        begun = [f for f in fines if f.since <= as_of]
        fine = begun[-1] if begun else fines[0]
        return RegimePenaltyEntry(
            regime_code=reg,
            statute_citation=fine.citation,
            modality="ACTIVE_STATUTE",
            active_fine_ceiling_myr=fine.amount if begun else ZERO,
            computation_note=f"Up to RM {fine.amount:,.0f} for {fine.binds}"
            if begun
            else f"Not in force before {fine.since}",
        ), [fine.node_id]
    if reg == "ACT_712":
        turn = quantize_myr(max(ZERO, turnover or ZERO))
        return RegimePenaltyEntry(
            regime_code="ACT_712",
            statute_citation="Competition Act 2010 [Act 712] s. 40(4)",
            modality="ACTIVE_STATUTE",
            active_fine_ceiling_myr=quantize_myr(turn * Decimal("0.10"))
            if as_of >= date(2012, 1, 1) and turn > ZERO
            else ZERO,
            computation_note=f"10% of worldwide turnover RM {turn}"
            if turn > ZERO
            else "10% worldwide turnover (unquantified)",
        ), ["ACT-712-SEC-40-V1"]
    if reg == "ACT_53":
        unit, cnt = (
            Decimal("20000.00") if inv_mode == "max" else Decimal("200.00"),
            max(0, inv_cnt),
        )
        return RegimePenaltyEntry(
            regime_code="ACT_53",
            statute_citation="Income Tax Act 1967 [Act 53] s. 82C & s. 120(1)(d)",
            modality="ACTIVE_STATUTE",
            active_fine_ceiling_myr=quantize_myr(unit * Decimal(cnt))
            if as_of >= date(2026, 1, 1)
            else ZERO,
            multiplier_applied=cnt,
            computation_note=f"{cnt} >RM10k consolidated invoice(s) x RM {unit}",
        ), ["ACT-53-SEC-120-1D-V1"]
    if reg == "ACT_873":
        return RegimePenaltyEntry(
            regime_code="ACT_873",
            statute_citation="Consumer Credit Act 2025 [Act 873] s. 35",
            modality="ACTIVE_STATUTE",
            active_fine_ceiling_myr=quantize_myr(max(ZERO, ov_873 or ZERO))
            if as_of >= date(2026, 3, 1)
            else ZERO,
            computation_note="Rule-of-78 vs actuarial APR overcharge delta",
        ), ["ACT-873-SEC-35-V1"]
    if reg in {"ACT_882", "CYBERCRIMES_BILL_2026"}:
        cut = date(2027, 1, 1) if reg == "ACT_882" else _cyber_cutover()
        pend = as_of < cut
        cite = (
            "Government Procurement Act 2026 [Act 882] s. 28 & s. 45"
            if reg == "ACT_882"
            else "Cybercrimes Bill 2026 Clause 61"
        )
        return RegimePenaltyEntry(
            regime_code=reg,
            statute_citation=cite,
            modality="PRE_COMMENCEMENT_ADVISORY" if pend else "ACTIVE_STATUTE",
            active_fine_ceiling_myr=ZERO if pend else Decimal("1000000.00"),
            advisory_fine_ceiling_myr=Decimal("1000000.00") if pend else ZERO,
            computation_note=f"Pending Ministerial commencement ({cut}); RM 0 active fine"
            if pend
            else f"Active {reg} exposure",
        ), ["ACT-882-SEC-45-V1"] if reg == "ACT_882" else ["CYBER-2026-CL-61-V1"]
    if reg == "MOSTI_AIGE":
        return RegimePenaltyEntry(
            regime_code="MOSTI_AIGE",
            statute_citation="MOSTI National Guidelines on AI Governance & Ethics (2024)",
            modality="VOLUNTARY_GUIDELINE",
            active_fine_ceiling_myr=ZERO,
            computation_note="Voluntary guideline; RM 0 statutory fine",
        ), ["MOSTI-AIGE-2024-PRINCIPLES-V1"]
    return None


def evaluate_penalty_lattice(
    *,
    regimes: list[str],
    as_of_date: date,
    non_compliant_invoice_count: int = 0,
    invoice_penalty_mode: Literal["min", "max"] = "max",
    worldwide_turnover_myr: Decimal | None = None,
    act_873_overcharge_myr: Decimal | None = None,
) -> list[RegimePenaltyEntry]:
    """The highest fine of each law on `as_of_date`, with the quotations behind it."""
    store = get_default_temporal_store()
    out: list[RegimePenaltyEntry] = []
    for regime in normalize_regimes(regimes):
        found = _eval_one(
            regime,
            as_of=as_of_date,
            inv_cnt=non_compliant_invoice_count,
            inv_mode=invoice_penalty_mode,
            turnover=worldwide_turnover_myr,
            ov_873=act_873_overcharge_myr,
        )
        if found:
            entry, node_ids = found
            entry.span_ids = span_ids_for(store, node_ids)
            out.append(entry)
    return out


__all__ = ["compute_rule_of_78_overcharge", "evaluate_penalty_lattice"]
