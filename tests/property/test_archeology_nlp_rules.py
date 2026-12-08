"""
Phase 1 Git Archeology Property Suite — Unicode Canonicalization, SLA Regexes,
Deal-Room Fiscal/DAG/Playbook Rules, and Act 388 s. 63 Bilingual Critic (`HIST-23`..`HIST-35`, `HIST-37`..`HIST-38`).
"""

from __future__ import annotations

import io
import zipfile
from datetime import date

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from lexgraph_lah.compliance.sla_cascade import verify_sla_cascade
from lexgraph_lah.deal_room.conflict_solver import verify_deal_room_coherence
from lexgraph_lah.deal_room.ingestor import (
    _extract_foreign_seats,
    classify_deal_room_role,
    extract_deal_room_docs_from_zip,
    extract_liability_cap_myr,
)
from lexgraph_lah.deal_room.precedence_dag import (
    AnalyzedDealDoc,
    is_statutory_remediation_addendum,
)
from lexgraph_lah.deal_room.store import DealRoomStore
from lexgraph_lah.drafting.omnibus_addendum import compile_omnibus_addendum
from lexgraph_lah.graph.bilingual_critic import (
    _extract_modalities,
    audit_bilingual_pair,
)
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.hitl.precedent_playbook import (
    infer_clause_archetype,
    validate_against_statutory_floor,
)
from lexgraph_lah.ingestion.contract_ast import (
    _extract_clause_metrics,
    build_contract_ast,
    extract_numeric_sla_from_text,
)
from lexgraph_lah.ingestion.text_canonicalizer import (
    SLA_WORD_NUMBERS,
    canonicalize_legal_text,
    is_consolidated_einvoice_prohibited,
)
from lexgraph_lah.schemas.domain import (
    DealRoomDocumentInput,
    DealRoomVerifyRequest,
    PIIScrubSummary,
    RiskSeverity,
    TerritorialScope,
)
from lexgraph_lah.security.attestation_ledger import AttestationLedger

# --- HIST-23: Typographic canonicalization idempotence & metric invariance ---


@given(
    sp=st.sampled_from(["\u00a0", "\u202f", "\u2009", "  "]),
    dash=st.sampled_from(["\u2010", "\u2011", "\u2013", "\u2014"]),
    zw=st.sampled_from(["", "\u00ad", "\u200b"]),
    q_l=st.sampled_from(["\u201c", '"']),
    q_r=st.sampled_from(["\u201d", '"']),
    hours=st.integers(min_value=24, max_value=168),
)
def test_hist23_typographic_canonicalization_idempotence_and_invariance(
    sp: str, dash: str, zw: str, q_l: str, q_r: str, hours: int
) -> None:
    ascii_text = f'Clause 1 "Breach Notice": Processor shall notify within {hours}-hour window and not consolidate e-invoices.'
    messy_text = (
        ascii_text.replace(" ", sp)
        .replace("-", dash)
        .replace('"', q_l, 1)
        .replace('"', q_r, 1)
        .replace("Processor", f"Pro{zw}cessor")
    )
    c1 = canonicalize_legal_text(messy_text)
    assert canonicalize_legal_text(c1) == c1
    assert extract_numeric_sla_from_text(messy_text) == extract_numeric_sla_from_text(
        ascii_text
    )
    assert is_consolidated_einvoice_prohibited(
        messy_text
    ) == is_consolidated_einvoice_prohibited(ascii_text)
    ast_g, _ = build_contract_ast("HIST23", raw_text=messy_text)
    assert ast_g.clauses and messy_text.strip() in ast_g.clauses[0].text


# --- HIST-24: SLA word-number, hyphenation, and parenthetical invariance ---


@given(
    pair=st.sampled_from(list(SLA_WORD_NUMBERS.items())),
    sep=st.sampled_from([" ", "-", " - ", "\u2011"]),
    paren=st.booleans(),
    unit=st.sampled_from(["hours", "hour", "jam"]),
)
def test_hist24_sla_word_numbers_and_parenthetical_invariance(
    pair: tuple[str, float], sep: str, paren: bool, unit: str
) -> None:
    word, expected = pair
    p_str = f" ({int(expected)})" if paren else ""
    clause = f"Clause 1 Breach Notice: Notify within {word}{p_str}{sep}{unit}."
    h_val, d_val = extract_numeric_sla_from_text(clause)
    assert h_val == expected
    assert d_val is None

    # Stamp duty payment days & MyInvois cancellation hours handle word numbers without ValueError
    sd_m = _extract_clause_metrics(
        f"Stamp duty must be paid within {word} days of execution."
    )
    assert sd_m["stamp_duty_payment_days"] == expected
    my_m = _extract_clause_metrics(
        f"MyInvois e-invoice cancellation allowed within {word} {unit}."
    )
    assert my_m["myinvois_cancellation_hours"] == expected


# --- HIST-25: SLA precedence lattice floor > operative > aspirational > stat_ref + noise immunity ---


@given(
    asp_h=st.integers(min_value=1, max_value=4),
    op_h=st.integers(min_value=12, max_value=48),
    floor_h=st.integers(min_value=72, max_value=168),
    noise_h=st.sampled_from([72, 168, 720]),
)
def test_hist25_sla_precedence_lattice_and_non_breach_immunity(
    asp_h: int, op_h: int, floor_h: int, noise_h: int
) -> None:
    # Double-negative deferral floor beats both aspirational decoy and stricter operative clause
    text_floor = (
        f"Clause 1 Breach: Although Client prefers {asp_h} hours, Vendor shall notify within {op_h} hours, "
        f"provided Vendor shall not be required to notify earlier than {floor_h} hours. "
        f"Log retention is {noise_h} hours and uptime maintenance window is {noise_h} hours."
    )
    h_f, _ = extract_numeric_sla_from_text(text_floor)
    assert h_f == float(floor_h)

    # Without deferral floor, operative > aspirational and statutory 72h ref does not mask stricter operative
    text_op = (
        f"Clause 1 Breach: Vendor shall endeavour to alert within {asp_h} hours and must notify "
        f"Data User within {op_h} hours so Data User can notify the Commissioner within 72 hours under Act 709."
    )
    h_o, _ = extract_numeric_sla_from_text(text_op)
    assert h_o == float(op_h)


# --- HIST-26: Incident vs commercial notice discrimination ---


@given(
    days=st.integers(min_value=14, max_value=90),
    comm_kind=st.sampled_from(
        ["termination", "renewal", "variation", "price", "fee", "cancellation", "stamp"]
    ),
    incident_hdr=st.sampled_from(
        ["Breach Notice", "Incident Reporting SLA", "Section 12B Notice"]
    ),
)
def test_hist26_incident_vs_commercial_notice_discrimination(
    days: int, comm_kind: str, incident_hdr: str
) -> None:
    comm_m = _extract_clause_metrics(
        f"Either party may give {days} days {comm_kind} notice."
    )
    assert "incident_notice_max_hours" not in comm_m

    inc_m = _extract_clause_metrics(f"{incident_hdr}: notify within {days} days.")
    assert inc_m.get("incident_notice_max_hours") == float(days * 24)


# --- HIST-27: SLA cascade weakest-link monotonicity & aspirational minute guard ---


@given(
    h_strict=st.sampled_from([1, 2, 4]),
    h_loose=st.sampled_from([24, 48, 96, 120]),
    asp_mins=st.integers(min_value=5, max_value=45),
)
def test_hist27_sla_cascade_weakest_link_monotonicity(
    default_store: TemporalGraphStore,
    h_strict: int,
    h_loose: int,
    asp_mins: int,
) -> None:
    text = (
        f"Clause 1 Cyber Incident: Vendor shall endeavour to target alert within {asp_mins} minutes, "
        f"and shall notify Customer of security breaches within {h_strict} hours.\n"
        f"Schedule 2 Incident Notice SLA: Notwithstanding Clause 1, Vendor breach notification period is {h_loose} hours."
    )
    rep = verify_sla_cascade(
        contract_text=text,
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709", "ACT_854", "BNM_RMIT"],
        store=default_store,
        record_telemetry=False,
    )
    assert rep.extracted_vendor_notice_hours == float(h_loose)


# --- HIST-28: Schedule stealth override detection & no duplicate SCHED-* nodes ---


@given(
    body_h=st.sampled_from([2, 4, 6]),
    sched_h=st.sampled_from([24, 72, 96, 120]),
    venue=st.sampled_from(["Singapore", "SIAC", "Delaware", "London"]),
    negated=st.booleans(),
)
def test_hist28_schedule_stealth_override_and_no_dup_sched(
    body_h: int, sched_h: int, venue: str, negated: bool
) -> None:
    venue_txt = (
        f"governed by Laws of Malaysia (not {venue})"
        if negated
        else f"disputes resolved at {venue}"
    )
    txt = (
        f"Clause 1 Breach Notice: Data Processor shall notify within {body_h} hours.\n"
        f"Clause 2 Governing Law: This Agreement is governed by the Laws of Malaysia.\n"
        f"Schedule 3 Technical Appendix: Breach Notice SLA is {sched_h} hours; {venue_txt}."
    )
    ast_g, _ = build_contract_ast("HIST28", raw_text=txt)
    sched_ids = [c.clause_id for c in ast_g.clauses if c.section_type == "SCHEDULE"]
    assert len(sched_ids) == len(set(sched_ids)) == 1
    sla_traps = [
        t
        for t in ast_g.shadow_override_traps
        if "relaxes incident notice" in t.trap_description
    ]
    assert bool(sla_traps) is (sched_h > body_h)
    venue_traps = [
        t
        for t in ast_g.shadow_override_traps
        if "relaxes incident notice" not in t.trap_description
        and t.severity == RiskSeverity.HIGH
    ]
    if negated:
        assert venue_traps == []
    else:
        assert len(venue_traps) >= 1


# --- HIST-29: Consolidated e-invoice prohibition negation soundness ---


@given(
    amt=st.integers(min_value=15_000, max_value=500_000),
    prohib=st.sampled_from(
        [
            "Consolidated monthly e-invoicing is strictly prohibited.",
            "Supplier shall not use consolidated e-invoices (no consolidated billing).",
            "E-invois disatukan adalah dilarang sama sekali.",
        ]
    ),
    allow=st.booleans(),
)
def test_hist29_consolidated_einvoice_prohibition_soundness(
    amt: int, prohib: str, allow: bool
) -> None:
    if not allow:
        txt = f"Clause 3 MyInvois Billing (RM {amt:,}): {prohib}"
        assert is_consolidated_einvoice_prohibited(txt) is True
        assert (
            is_consolidated_einvoice_prohibited(
                "Vendor shall not submit consolidated security summary."
            )
            is False
        )
        assert (
            is_consolidated_einvoice_prohibited(
                "Vendor shall not issue invoice in arrears."
            )
            is False
        )
        m = _extract_clause_metrics(txt)
        assert not m.get("myinvois_consolidated_billing")
    else:
        txt = f"Clause 3 MyInvois Billing (RM {amt:,}): {prohib}. Supplier shall issue consolidated monthly e-invoice."
        assert is_consolidated_einvoice_prohibited(txt) is False
        m = _extract_clause_metrics(txt)
        assert m.get("myinvois_consolidated_billing") is True


# --- HIST-30: Act A1800 MyCC whistleblower safe-harbor immunity ---


@given(
    safe_prefix=st.sampled_from(
        [
            None,
            "Nothing herein shall prohibit",
            "Nothing in this Agreement restricts",
            "Protected disclosures to",
            "Tiada apa-apa yang melarang laporan kepada",
        ]
    ),
    target=st.sampled_from(
        ["MyCC s. 64A whistleblower reporting", "MyCC s. 11A market review disclosure"]
    ),
)
def test_hist30_act_a1800_mycc_whistleblower_safe_harbor(
    safe_prefix: str | None, target: str
) -> None:
    if safe_prefix is None:
        clause = f"Vendor strictly prohibits and restricts {target}."
        m = _extract_clause_metrics(clause)
        assert m.get("competition_mycc_gag_or_whistleblower_ban") is True
    else:
        clause = f"{safe_prefix} {target}."
        m = _extract_clause_metrics(clause)
        assert not m.get("competition_mycc_gag_or_whistleblower_ban")


# --- HIST-31 / HIST-32: Split-invoice cross-doc conservation & local BYOK/audit negation ---


@settings(max_examples=20, suppress_health_check=[HealthCheck.too_slow])
@given(
    tranche=st.sampled_from([4_000, 6_000]),
    n_docs=st.sampled_from([2, 3]),
    cap_myr=st.integers(min_value=50_000, max_value=2_000_000).filter(
        lambda n: (
            not any(tok in f"{n:,}" for tok in ("864", "709", "854", "758", "777"))
        )
    ),
    benign_without=st.sampled_from(
        ["without delay", "without prejudice", "without limitation"]
    ),
)
def test_hist31_hist32_cross_doc_split_invoice_and_byok_local_negation(
    default_store: TemporalGraphStore,
    memory_ledger: AttestationLedger,
    tranche: int,
    n_docs: int,
    cap_myr: int,
    benign_without: str,
) -> None:
    roles = ["MSA", "SOW_PRICING", "AMENDMENT_SIDE_LETTER"][:n_docs]
    docs = [
        DealRoomDocumentInput(
            doc_id=f"D-{i}",
            doc_role=r,  # type: ignore[arg-type]
            raw_text=(
                f"Document {r}: Monthly consolidated e-invoice tranche RM {tranche:,}. "
                f"Maximum aggregate liability capped at RM {cap_myr:,}. "
                f"Stamp duty shall be remitted via LHDN SDSAS within 30 days. "
                f"Sub-processor grants Client BYOK and BNM audit access {benign_without}."
            ),
        )
        for i, r in enumerate(roles)
    ]
    docs.append(
        DealRoomDocumentInput(
            doc_id="SUB-1",
            doc_role="SUBPROCESSOR_FLOWDOWN",
            raw_text=(
                "Sub-processor shall notify critical incidents within 30 minutes, "
                f"supports Customer-held BYOK encryption keys, and grants full BNM regulator audit access {benign_without}."
            ),
        )
    )
    req = DealRoomVerifyRequest(
        packet_id="PKT-H31",
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_53", "BNM_RMIT"],
        documents=docs,
    )
    rep = verify_deal_room_coherence(
        req, store=default_store, ledger=memory_ledger, record_telemetry=False
    )
    split_c = [
        c for c in rep.conflicts if c.conflict_type == "SPLIT_CONSIDERATION_FISCAL_TRAP"
    ]
    assert bool(split_c) is (tranche * n_docs > 10_000)
    flow_c = [
        c for c in rep.conflicts if c.conflict_type == "CROSS_CONTRACT_FLOWDOWN_GAP"
    ]
    assert flow_c == []


# --- HIST-33: Negated caps, superseded seats, foreign-seat addendum rejection, omnibus cure ---


@given(
    neg=st.sampled_from(
        ["no ", "without ", "deleted ", "superseded ", "not ", "prohibit "]
    ),
    neg_cap=st.integers(min_value=1_000, max_value=50_000),
    active_cap=st.integers(min_value=100_000, max_value=900_000),
    seat=st.sampled_from(["Singapore", "SIAC", "Delaware", "London"]),
)
def test_hist33_negated_cap_superseded_seat_and_curative_addendum(
    neg: str, neg_cap: int, active_cap: int, seat: str
) -> None:
    txt_neg_only = f"Prior text ({neg}liability cap RM {neg_cap:,}) is omitted."
    assert extract_liability_cap_myr(txt_neg_only) is None
    txt_both = (
        f"{txt_neg_only} "
        "Section 12 Standard Commercial Liability Terms Apply Here. "
        f"Active aggregate liability cap is RM {active_cap:,}."
    )
    assert extract_liability_cap_myr(txt_both) == float(active_cap)

    sup_txt = f"Schedule 1 | Prior: {seat} (Superseded by Laws of Malaysia) | Governing law: Malaysia."
    assert _extract_foreign_seats(sup_txt) == []

    # Curative addendum MUST return False if it carries a foreign seat
    doc_bad = AnalyzedDealDoc(
        doc_id="AMD-CUR",
        title="Omnibus Variation",
        role="AMENDMENT_SIDE_LETTER",
        sanitized_text="Omnibus Statutory Variation amends and supersedes...",
        scrubbed_text="omnibus statutory variation amends and supersedes deleted in their entirety federal laws of malaysia",
        ast_graph=build_contract_ast(
            "AMD-CUR", raw_text="Omnibus Statutory Variation amends and supersedes all."
        )[0],
        notice_hours=None,
        territorial_hints=[],
        foreign_seats=[seat],
        liability_cap_myr=None,
        table_amounts_myr=[],
        all_rm_amounts=[],
        defined_terms=[],
        pii_scrub=PIIScrubSummary(
            original_length=10,
            masked_text="x",
            redaction_count=0,
            scrub_latency_ms=0.0,
        ),
        security_findings=[],
    )
    assert is_statutory_remediation_addendum(doc_bad) is False


@settings(max_examples=12, suppress_health_check=[HealthCheck.too_slow])
@given(
    breach_h=st.sampled_from([96, 120]),
)
def test_hist33_omnibus_addendum_heals_deal_room_packet(
    default_store: TemporalGraphStore,
    memory_ledger: AttestationLedger,
    breach_h: int,
) -> None:
    req = DealRoomVerifyRequest(
        packet_id="PKT-OMNI-PROP",
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709", "ACT_854", "BNM_RMIT", "ACT_53"],
        documents=[
            DealRoomDocumentInput(
                doc_id="MSA-1",
                doc_role="MSA",
                raw_text="MSA: Laws of Malaysia. Notify breaches within 48 hours. Liability cap RM 50,000.",
            ),
            DealRoomDocumentInput(
                doc_id="SOW-1",
                doc_role="SOW_PRICING",
                raw_text=f"SOW: Notify within {breach_h} hours. Consolidated monthly e-invoice RM 25,000.",
            ),
        ],
    )
    rep = verify_deal_room_coherence(
        req, store=default_store, ledger=memory_ledger, record_telemetry=False
    )
    assert rep.conflicts != []
    dr_store = DealRoomStore()
    rec = dr_store.save_packet(tenant_id="t-omni", request=req, report=rep)
    docx_bytes, meta = compile_omnibus_addendum(
        rec, tenant_id="t-omni", ledger=memory_ledger, store=default_store
    )
    assert docx_bytes.startswith(b"PK")
    assert meta["post_remediation_verified"] is True


# --- HIST-34: Role metadata precedence & ZIP fork/cardinality hygiene ---


@given(
    role_pair=st.sampled_from(
        [
            ("MSA-Master.docx", "MSA"),
            ("DPA-Data-Processing.docx", "DPA"),
            ("SOW-Pricing-Schedule.docx", "SOW_PRICING"),
            ("Side-Letter-Amendment.docx", "AMENDMENT_SIDE_LETTER"),
        ]
    ),
    n_files=st.integers(min_value=2, max_value=5),
)
def test_hist34_role_metadata_precedence_and_zip_hygiene(
    role_pair: tuple[str, str], n_files: int
) -> None:
    fname, expected_role = role_pair
    doc = DealRoomDocumentInput(
        doc_id="DOC-1", title=fname, filename=fname, table_rows=[["A", "1"]]
    )
    misleading_body = "This instrument is subject to Amendment Side Letter and Sub-processor SOW pricing."
    assert classify_deal_room_role(doc, misleading_body) == expected_role

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("__MACOSX/._MSA.txt", b"junk")
        zf.writestr("._hidden.txt", b"junk")
        for i in range(n_files):
            zf.writestr(f"doc-{i}.txt", f"Clause {i}: Laws of Malaysia.".encode())
    extracted = extract_deal_room_docs_from_zip(buf.getvalue())
    assert len(extracted) == n_files
    assert all(not d.doc_id.startswith("._") for d in extracted)

    too_few = io.BytesIO()
    with zipfile.ZipFile(too_few, "w") as zf:
        zf.writestr("only_one.txt", b"Single document.")
    with pytest.raises(ValueError):
        extract_deal_room_docs_from_zip(too_few.getvalue())


# --- HIST-35: Playbook canonical vs legacy metric alias parity ---


@given(use_legacy=st.booleans())
def test_hist35_playbook_canonical_and_legacy_metric_alias_parity(
    default_store: TemporalGraphStore, use_legacy: bool
) -> None:
    hints_myinvois = (
        {"myinvois_consolidated_claim": True}
        if use_legacy
        else {"myinvois_consolidated_billing": True}
    )
    assert (
        infer_clause_archetype("Invoice terms", metric_hints=hints_myinvois)
        == "fiscal_myinvois_and_stamp_duty"
    )

    hints_audit = (
        {"bnm_audit_right_excluded": True}
        if use_legacy
        else {"regulator_audit_access": False}
    )
    assert (
        infer_clause_archetype("Audit terms", metric_hints=hints_audit)
        == "bnm_rmit_incident_and_outsourcing"
    )
    assert (
        infer_clause_archetype(
            "Audit terms", metric_hints={"regulator_audit_access": True}
        )
        != "bnm_rmit_incident_and_outsourcing"
    )

    env = DeonticEnvelopeResolver(default_store).resolve(
        ["BNM_RMIT", "ACT_709"], date(2026, 9, 15), TerritorialScope.ALL_MALAYSIA
    )
    ok_bad, err = validate_against_statutory_floor(
        "Vendor excludes BNM regulator right-of-audit and shall notify within 96 hours.",
        clause_archetype="bnm_rmit_incident_and_outsourcing",
        envelope=env,
    )
    assert ok_bad is False and err is not None


# --- HIST-37 / HIST-38: Act 388 s. 63 exemption masking & RM multiplier / deadline parity ---


@given(
    soft_en=st.sampled_from(
        ["need not", "shall not be required to", "is exempt from", "may"]
    ),
    hard_bm=st.sampled_from(
        ["hendaklah memaklumkan", "wajib mematuhi", "tidak boleh mendedahkan"]
    ),
    swap=st.booleans(),
)
def test_hist37_bilingual_exemption_modality_cartesian_and_symmetry(
    soft_en: str, hard_bm: str, swap: bool
) -> None:
    if not swap:
        en = f"The Processor {soft_en} notify the Commissioner within 72 hours."
        bm = f"Pemproses Data {hard_bm} Pesuruhjaya dalam tempoh 72 jam."
    else:
        en = "The Processor shall notify the Commissioner within 72 hours."
        bm = "Pemproses Data tidak perlu atau tidak wajib memaklumkan Pesuruhjaya dalam tempoh 72 jam."

    assert "EXEMPTION" in _extract_modalities(
        "The party shall not be required to file.", "en"
    )
    assert "PROHIBITION" not in _extract_modalities(
        "The party shall not be required to file.", "en"
    )
    rep = audit_bilingual_pair(
        None, None, en_text=en, bm_text=bm, provision_id="HIST37"
    )
    assert any(i.divergence_type == "DEONTIC_MODALITY_MISMATCH" for i in rep.issues)

    # Matching exemption on both sides must align cleanly
    aligned = audit_bilingual_pair(
        None,
        None,
        en_text="The party need not submit quarterly returns within 30 days.",
        bm_text="Pihak tersebut tidak perlu menyerahkan penyata suku tahun dalam tempoh 30 hari.",
        provision_id="HIST37-ALIGN",
    )
    assert not any(
        i.divergence_type == "DEONTIC_MODALITY_MISMATCH" for i in aligned.issues
    )


@given(
    base_n=st.integers(min_value=1, max_value=25),
    mult=st.sampled_from([("thousand", "ribu", 1_000), ("million", "juta", 1_000_000)]),
    dl=st.sampled_from(
        [
            ("seventy-two hours", "tujuh puluh dua jam"),
            ("twenty-four hours", "dua puluh empat jam"),
            ("forty-eight (48) hours", "empat puluh lapan (48) jam"),
            ("thirty minutes", "tiga puluh minit"),
        ]
    ),
)
def test_hist38_bilingual_rm_multiplier_and_deadline_parity(
    base_n: int, mult: tuple[str, str, int], dl: tuple[str, str]
) -> None:
    en_m, bm_m, factor = mult
    en_dl, bm_dl = dl
    en = f"Processor shall notify within {en_dl}; penalty up to RM {base_n} {en_m}."
    bm = f"Pemproses hendaklah memaklumkan dalam {bm_dl}; penalti sehingga RM {base_n * factor:,}."
    rep = audit_bilingual_pair(
        None, None, en_text=en, bm_text=bm, provision_id="HIST38"
    )
    assert rep.has_divergence is False
    bm2 = f"Pemproses hendaklah memaklumkan dalam {bm_dl}; penalti sehingga RM {base_n} {bm_m}."
    rep2 = audit_bilingual_pair(
        None, None, en_text=en, bm_text=bm2, provision_id="HIST38-BM"
    )
    assert rep2.has_divergence is False
