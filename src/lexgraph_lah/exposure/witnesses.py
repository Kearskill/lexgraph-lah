"""CapIllusionWitness proofs & Contracts Act 1950 [Act 136] s. 75 LAD risk evaluator."""

from __future__ import annotations

import re
from decimal import Decimal

from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.exposure.models import (
    CapIllusionWitness,
    LADRiskAssessment,
    ParsedLiabilityCap,
    RegimePenaltyEntry,
)

ZERO = Decimal("0.00")
_AS_A_PENALTY_RE = re.compile(
    r"(?<!\bnot )(?<!\brather than )\bas a penalty\b|(?<!\bbukan )\bsebagai penalti\b",
    re.IGNORECASE,
)

_CAP_REGIME_SPECS: tuple[tuple[str, str, str, str], ...] = (
    (
        "ACT_709",
        "DATA_BREACH_UNDER_CAPPED",
        "data_breach",
        "Personal Data Protection Act 2010 [Act 709] s. 5(2)",
    ),
    (
        "ACT_758",
        "BANKING_SECRECY_UNDER_CAPPED",
        "banking_secrecy",
        "Financial Services Act 2013 [Act 758] s. 133(4)",
    ),
    (
        "ACT_854",
        "CYBERSECURITY_UNDER_CAPPED",
        "regulatory_fines",
        "Cyber Security Act 2024 [Act 854] s. 23(2)",
    ),
)


def _rm(amount: Decimal) -> str:
    return f"RM{amount:,.0f}" if amount == amount.to_integral() else f"RM{amount:,.2f}"


def assess_lad_risk(
    parsed: ParsedLiabilityCap,
    *,
    tcv_myr: Decimal,
    raw_text: str,
) -> LADRiskAssessment:
    """Flags punitive or unsubstantiated LAD multipliers under Contracts Act 1950 s. 75."""
    daily_eq: Decimal | None = None
    if parsed.lad_rate_myr is not None:
        daily_eq = (
            quantize_myr(parsed.lad_rate_myr / Decimal(7))
            if parsed.lad_period == "weekly"
            else parsed.lad_rate_myr
        )
    cap_pct = parsed.lad_cap_pct
    if cap_pct is None and parsed.lad_cap_myr is not None and tcv_myr > ZERO:
        cap_pct = quantize_myr((parsed.lad_cap_myr / tcv_myr) * Decimal(100))

    reasons: list[str] = []
    if (
        daily_eq is not None
        and tcv_myr > ZERO
        and daily_eq > (tcv_myr * Decimal("0.005"))
    ):
        reasons.append(
            f"The agreed damages of {_rm(daily_eq)} a day are more than 0.5% of the contract"
            f" value of {_rm(tcv_myr)}."
        )
    if cap_pct is not None and cap_pct > Decimal(15):
        reasons.append(
            f"The agreed damages can reach {cap_pct:g}% of the contract value. A court may find"
            " more than about 15% unreasonable; the Act names no figure."
        )
    # "Without proof of actual loss" is what the Act itself says.
    if _AS_A_PENALTY_RE.search(raw_text):
        reasons.append(
            "The wording treats the sum as a penalty. A court awards reasonable compensation up to"
            " that sum (Contracts Act 1950 s. 75)."
        )

    return LADRiskAssessment(
        flagged=bool(reasons),
        lad_daily_equivalent_myr=daily_eq,
        lad_cap_pct_of_tcv=cap_pct,
        rationale=" ".join(reasons) or "Nothing found that points to a penalty.",
    )


def build_cap_illusion_witnesses(
    parsed: ParsedLiabilityCap,
    penalties: list[RegimePenaltyEntry],
    *,
    effective_cap_myr: Decimal | None,
    tcv_myr: Decimal = ZERO,
) -> list[CapIllusionWitness]:
    """Constructs minimal proofs for illusory statutory fine caps or under-capped indemnities."""
    witnesses: list[CapIllusionWitness] = []
    active_entries = [
        p
        for p in penalties
        if p.modality == "ACTIVE_STATUTE" and p.active_fine_ceiling_myr > ZERO
    ]
    total_active = sum((p.active_fine_ceiling_myr for p in active_entries), ZERO)

    if parsed.purports_to_cap_statutory_fines and total_active > ZERO:
        cap_val = effective_cap_myr if effective_cap_myr is not None else ZERO
        shortfall = quantize_myr(max(ZERO, total_active - cap_val))
        witnesses.append(
            CapIllusionWitness(
                witness_id="WIT-UNWAIVABLE-STATUTORY-FINE",
                illusion_type="UNWAIVABLE_STATUTORY_FINE_CAP",
                regime_code=",".join(p.regime_code for p in active_entries),
                clause_ref=parsed.clause_ref,
                contractual_cap_myr=cap_val,
                statutory_ceiling_myr=total_active,
                shortfall_myr=shortfall,
                proof_summary_en=(
                    f"The clause counts fines towards its cap of {_rm(cap_val)}. A contract cannot limit a"
                    f" fine: the highest fines under these laws come to {_rm(total_active)}."
                ),
                proof_summary_bm=(
                    f"Fasal ini memasukkan denda dalam hadnya sebanyak {_rm(cap_val)}. Kontrak tidak boleh"
                    f" mengehadkan denda: denda tertinggi di bawah undang-undang ini berjumlah {_rm(total_active)}."
                ),
                statutory_citation="Contracts Act 1950 [Act 136] s. 24 & Penal Statutes",
            )
        )

    if (
        effective_cap_myr is None
        and not parsed.needs_contract_value
        and (total_active > ZERO or tcv_myr > ZERO)
    ):
        witnesses.append(
            CapIllusionWitness(
                witness_id="WIT-UNCAPPED-LIABILITY",
                illusion_type="UNCAPPED_CONTRACTUAL_EXPOSURE",
                regime_code=",".join(p.regime_code for p in active_entries)
                or "GENERAL",
                clause_ref=parsed.clause_ref,
                contractual_cap_myr=ZERO,
                statutory_ceiling_myr=total_active,
                shortfall_myr=total_active,
                proof_summary_en=(
                    f"The contract does not limit liability. The highest fines under these laws come to"
                    f" {_rm(total_active)}."
                ),
                proof_summary_bm=(
                    f"Kontrak ini tidak mengehadkan liabiliti. Denda tertinggi di bawah undang-undang ini"
                    f" berjumlah {_rm(total_active)}."
                ),
                statutory_citation="Contracts Act 1950 [Act 136] & Active Penal Statutes",
            )
        )

    if effective_cap_myr is not None:
        by_reg = {p.regime_code: p for p in active_entries}
        for reg, ill_type, carve_key, cite in _CAP_REGIME_SPECS:
            entry = by_reg.get(reg)
            if entry is None:
                continue
            if carve_key in parsed.carveouts and parsed.carveout_supercap_myr is None:
                continue
            if effective_cap_myr < entry.active_fine_ceiling_myr:
                shortfall = quantize_myr(
                    entry.active_fine_ceiling_myr - effective_cap_myr
                )
                witnesses.append(
                    CapIllusionWitness(
                        witness_id=f"WIT-{reg}-CAP-ILLUSION",
                        illusion_type=ill_type,  # type: ignore[arg-type]
                        regime_code=reg,
                        clause_ref=parsed.clause_ref,
                        contractual_cap_myr=effective_cap_myr,
                        statutory_ceiling_myr=entry.active_fine_ceiling_myr,
                        shortfall_myr=shortfall,
                        proof_summary_en=(
                            f"The liability cap of {_rm(effective_cap_myr)} does not cover the highest fine"
                            f" of {_rm(entry.active_fine_ceiling_myr)} under {cite}."
                        ),
                        proof_summary_bm=(
                            f"Had liabiliti {_rm(effective_cap_myr)} tidak meliputi denda tertinggi"
                            f" {_rm(entry.active_fine_ceiling_myr)} di bawah {cite}."
                        ),
                        statutory_citation=cite,
                    )
                )
    return witnesses
