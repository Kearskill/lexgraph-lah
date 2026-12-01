"""
Hypothesis Closed-Loop OOXML Round-Trip Property Tests ($0.00 USD / 0 tokens).

Verifies compiler discipline invariants across:
  1. Bilingual EN/BM contracts with styled `<w:rPr>` formatting and cross-references
  2. `<w:tbl>` `Jadual` / `Lampiran` / `Schedule` table cells & `<w:sdt>` controls
  3. Idempotence of `accept_ooxml_revisions`
  4. Multi-document Deal-Room Omnibus Addendum closed-loop re-ingestion (0 MUS conflicts)
"""

from __future__ import annotations

import io
import zipfile
from datetime import date
from xml.etree import ElementTree as ET

from hypothesis import given
from hypothesis import strategies as st

from lexgraph_lah.deal_room import (
    DealRoomDocumentInput,
    DealRoomVerifyRequest,
    default_deal_room_store,
    get_fintech_5doc_deal_room_packet,
    verify_deal_room_coherence,
)
from lexgraph_lah.drafting import (
    accept_ooxml_revisions,
    compile_omnibus_addendum,
)
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.ingestion.contract_ast import extract_docx_structured
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.negotiation.counter_docx_compiler import compile_counter_redline_docx
from lexgraph_lah.security.attestation_ledger import AttestationLedger

_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

_STYLED_RPR = (
    "<w:rPr>"
    '<w:rFonts w:ascii="Georgia" w:hAnsi="Georgia"/>'
    "<w:b/>"
    '<w:color w:val="1B365D"/>'
    '<w:sz w:val="22"/>'
    "</w:rPr>"
)


def _wrap_docx(body_xml: str) -> bytes:
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<w:document xmlns:w="{_W_NS}">'
        f"<w:body>{body_xml}<w:sectPr/></w:body></w:document>"
    )
    ct = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        "</Relationships>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", ct)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


@given(
    regimes=st.sampled_from(
        [
            ["ACT_709"],
            ["ACT_709", "ACT_854"],
            ["ACT_709", "ACT_854", "BNM_RMIT"],
        ]
    ),
    lang_mode=st.sampled_from(["en", "bm"]),
    bad_delay=st.sampled_from(["14 days", "96 hours", "10 days", "21 days"]),
    use_sdt=st.booleans(),
)
def test_counter_docx_bilingual_rpr_crossref_and_idempotence_property(
    default_store: TemporalGraphStore,
    memory_ledger: AttestationLedger,
    regimes: list[str],
    lang_mode: str,
    bad_delay: str,
    use_sdt: bool,
) -> None:
    """
    Re-ingesting `accept_ooxml_revisions(compiled_docx)` across EN/BM clauses,
    styled `<w:rPr>`, `<w:sdt>`, and cross-references ALWAYS yields 0 residual breaches,
    0 broken cross-refs, preserved `<w:rPr>`, and revision-accept idempotence.
    """
    if lang_mode == "en":
        base_txt = (
            "Vendor shall notify Customer and regulators of any personal data or "
            "cyber incident within 30 minutes and assume full statutory liability."
        )
        bad_txt = (
            f"Vendor may notify of any incident within {bad_delay} at its sole discretion "
            "and bears zero statutory liability with no audit."
        )
        c1 = f"<w:p><w:r>{_STYLED_RPR}<w:t>SEC-1.1 Security Principle: Data Processor shall maintain ISO 27001 safeguards.</w:t></w:r></w:p>"
        c3 = f"<w:p><w:r>{_STYLED_RPR}<w:t>SEC-1.3 Cross-Reference: Subject to Clause 1.1 and Clause 1.2 above.</w:t></w:r></w:p>"
    else:
        base_txt = (
            "Pemproses data hendaklah memaklumkan insiden keselamatan dalam tempoh "
            "30 minit serta menanggung liabiliti berkanun penuh."
        )
        bad_delay_bm = bad_delay.replace("days", "hari").replace("hours", "jam")
        bad_txt = (
            f"Vendor hanya perlu memaklumkan kebocoran data dalam tempoh {bad_delay_bm} "
            "dan mempunyai tiada liabiliti berkanun serta menolak hak audit."
        )
        c1 = f"<w:p><w:r>{_STYLED_RPR}<w:t>SEC-1.1 Prinsip Keselamatan: Pemproses data wajib menjaga data peribadi.</w:t></w:r></w:p>"
        c3 = f"<w:p><w:r>{_STYLED_RPR}<w:t>SEC-1.3 Rujukan Silang: Tertakluk kepada Klausa 1.1 dan Klausa 1.2.</w:t></w:r></w:p>"

    c2 = (
        "<w:p>"
        f'<w:r>{_STYLED_RPR}<w:t xml:space="preserve">SEC-1.2 Incident SLA: </w:t></w:r>'
        '<w:del w:id="1" w:author="CP" w:date="2026-03-10T08:00:00Z">'
        f'<w:r>{_STYLED_RPR}<w:delText xml:space="preserve">{base_txt}</w:delText></w:r>'
        "</w:del>"
        '<w:ins w:id="2" w:author="CP" w:date="2026-03-10T08:05:00Z">'
        f'<w:r>{_STYLED_RPR}<w:t xml:space="preserve">{bad_txt}</w:t></w:r>'
        "</w:ins>"
        "</w:p>"
    )
    if use_sdt:
        c2 = f"<w:sdt><w:sdtContent>{c2}</w:sdtContent></w:sdt>"

    src_docx = _wrap_docx(f"{c1}{c2}{c3}")
    pii_store = EncryptedPIISessionStore(backend="memory")

    out_bytes, res = compile_counter_redline_docx(
        document_id="PROP-RT-01",
        docx_bytes=src_docx,
        filename="prop_turn.docx",
        as_of_date=date(2026, 3, 15),
        regimes=regimes,
        tenant_id="prop-tenant",
        audit_session_id="sess-prop-rt",
        store=default_store,
        ledger=memory_ledger,
        pii_store=pii_store,
    )

    assert res.telemetry.total_tokens == 0
    assert res.telemetry.estimated_cost_usd == 0.0
    assert res.in_place_ooxml_mutation is True
    assert res.post_remediation_verified is True, res.roundtrip_diagnostics
    assert res.roundtrip_verification is not None
    assert res.roundtrip_verification.rpr_preserved is True
    assert res.roundtrip_verification.residual_breach_count == 0
    assert res.roundtrip_verification.broken_cross_references == []
    assert res.roundtrip_verification.firewall_passed is True

    # Verify font family styling (`Georgia`) actually survived inside emitted <w:ins>/<w:r>/<w:rPr>
    with zipfile.ZipFile(io.BytesIO(out_bytes), "r") as zf:
        doc_root = ET.fromstring(zf.read("word/document.xml"))
    ins_fonts = [
        rf.attrib.get(f"{{{_W_NS}}}ascii")
        for ins in doc_root.iter(f"{{{_W_NS}}}ins")
        for rf in ins.iter(f"{{{_W_NS}}}rFonts")
    ]
    assert "Georgia" in ins_fonts

    # Revision-acceptance idempotence & zero leftover revision wrappers
    acc1 = accept_ooxml_revisions(out_bytes)
    acc2 = accept_ooxml_revisions(acc1)
    assert extract_docx_structured(acc1) == extract_docx_structured(acc2)
    with zipfile.ZipFile(io.BytesIO(acc1), "r") as zf:
        acc_root = ET.fromstring(zf.read("word/document.xml"))
    assert list(acc_root.iter(f"{{{_W_NS}}}ins")) == []
    assert list(acc_root.iter(f"{{{_W_NS}}}del")) == []


@given(
    sched_label=st.sampled_from(["Schedule 3", "Jadual 2", "Lampiran A"]),
    regimes=st.sampled_from([["ACT_709"], ["ACT_709", "ACT_854", "BNM_RMIT"]]),
    bad_hours=st.sampled_from(["96 hours", "120 hours", "14 days"]),
)
def test_counter_docx_table_schedule_inplace_roundtrip_property(
    default_store: TemporalGraphStore,
    memory_ledger: AttestationLedger,
    sched_label: str,
    regimes: list[str],
    bad_hours: str,
) -> None:
    """
    Tracked-change regressions inside `<w:tbl>` `Jadual` / `Lampiran` / `Schedule`
    cells MUST be matched and remediated IN-PLACE while keeping `<w:tbl>` intact.
    """
    hdr_para = f"<w:p><w:r>{_STYLED_RPR}<w:t>{sched_label} Notice Obligations</w:t></w:r></w:p>"
    tbl_xml = (
        "<w:tbl>"
        "<w:tr>"
        f"<w:tc><w:p><w:r>{_STYLED_RPR}<w:t>Incident Notification SLA</w:t></w:r></w:p></w:tc>"
        "<w:tc><w:p>"
        f'<w:r>{_STYLED_RPR}<w:t xml:space="preserve">SLA Target: </w:t></w:r>'
        '<w:del w:id="1" w:author="CP" w:date="2026-03-10T08:00:00Z">'
        f'<w:r>{_STYLED_RPR}<w:delText xml:space="preserve">Notify within 30 minutes</w:delText></w:r>'
        "</w:del>"
        '<w:ins w:id="2" w:author="CP" w:date="2026-03-10T08:01:00Z">'
        f'<w:r>{_STYLED_RPR}<w:t xml:space="preserve">Notify within {bad_hours}</w:t></w:r>'
        "</w:ins>"
        "</w:p></w:tc>"
        "</w:tr>"
        "</w:tbl>"
    )
    src_docx = _wrap_docx(f"{hdr_para}{tbl_xml}")

    out_bytes, res = compile_counter_redline_docx(
        document_id="PROP-TBL-01",
        docx_bytes=src_docx,
        as_of_date=date(2026, 3, 15),
        regimes=regimes,
        tenant_id="prop-tbl",
        store=default_store,
        ledger=memory_ledger,
        pii_store=EncryptedPIISessionStore(backend="memory"),
    )

    assert res.post_remediation_verified is True, res.roundtrip_diagnostics
    assert res.counter_proposed_count >= 1
    assert res.roundtrip_verification is not None
    assert res.roundtrip_verification.accepted_table_count == 1
    assert res.roundtrip_verification.residual_breach_count == 0

    # Confirm the mutation happened inside <w:tbl>, not outside
    with zipfile.ZipFile(io.BytesIO(out_bytes), "r") as zf:
        root = ET.fromstring(zf.read("word/document.xml"))
    tbls = list(root.iter(f"{{{_W_NS}}}tbl"))
    assert len(tbls) == 1
    assert len(list(tbls[0].iter(f"{{{_W_NS}}}ins"))) >= 1


@given(
    msa_cap=st.sampled_from([100_000, 250_000, 500_000]),
    msa_days=st.sampled_from([10, 14, 21]),
    tranche_a=st.integers(min_value=5_500, max_value=8_500),
    tranche_b=st.integers(min_value=5_500, max_value=8_500),
    foreign_seat=st.sampled_from(["Delaware", "New York", "Singapore"]),
)
def test_deal_room_omnibus_addendum_closed_loop_property(
    default_store: TemporalGraphStore,
    memory_ledger: AttestationLedger,
    msa_cap: int,
    msa_days: int,
    tranche_a: int,
    tranche_b: int,
    foreign_seat: str,
) -> None:
    """
    Compiling an Omnibus Addendum across randomized multi-contract Deal-Room conflicts
    ALWAYS yields 0 residual MUS conflicts when raw `.docx` bytes are re-ingested.
    """
    default_deal_room_store.clear()
    pii_store = EncryptedPIISessionStore(backend="memory")
    seat_clause = (
        f"Courts of {foreign_seat}"
        if foreign_seat == "Singapore"
        else f"Laws of {foreign_seat}"
    )
    req = DealRoomVerifyRequest(
        packet_id="PROP-DR-01",
        as_of_date=date(2026, 3, 15),
        regimes=["ACT_709", "ACT_854", "BNM_RMIT", "ACT_378", "ACT_53"],
        documents=[
            DealRoomDocumentInput(
                doc_id="P-MSA",
                title="Master Services Agreement",
                doc_role="MSA",
                raw_text=(
                    "Clause 1.2 Order of Precedence: MSA prevails over DPA and SLA. "
                    'Clause 2.1 "Personal Data" excludes biometric facial templates. '
                    f"Clause 9 Notice within {msa_days} days. Liability Cap: RM {msa_cap:,}. "
                    f"Governing Law: {seat_clause}."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="P-DPA",
                title="Malaysian DPA",
                doc_role="DPA",
                raw_text=(
                    'Section 2 "Personal Data" means all personal data under Act 709 including biometric data. '
                    "Section 5 Notify within 30 minutes, Client BYOK, BNM audit access, s. 129 CBPDT 03/2025. "
                    "Jurisdiction: Peninsular Malaysia."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="P-SUB",
                title="Sub-Processor Flowdown",
                doc_role="SUBPROCESSOR_FLOWDOWN",
                raw_text="Clause 4 Notify within 72 hours without customer audit access and without BYOK. Seat: Sabah.",
            ),
            DealRoomDocumentInput(
                doc_id="P-SOW",
                title="Pricing Schedule",
                doc_role="SOW_PRICING",
                raw_text="Schedule 1 Fee Milestones: monthly consolidated e-invoice under LHDN MyInvois.",
                table_rows=[
                    ["Item", "Amount"],
                    ["Tranche 1", f"RM {tranche_a:,}"],
                    ["Tranche 2", f"RM {tranche_b:,}"],
                ],
            ),
        ],
    )
    rep = verify_deal_room_coherence(
        req,
        tenant_id="prop-dr-tenant",
        store=default_store,
        ledger=memory_ledger,
        pii_store=pii_store,
        record_telemetry=False,
    )
    assert rep.is_coherent is False
    rec = default_deal_room_store.save_packet(
        tenant_id="prop-dr-tenant", request=req, report=rep
    )

    docx_bytes, meta = compile_omnibus_addendum(
        rec,
        tenant_id="prop-dr-tenant",
        pii_store=pii_store,
        ledger=memory_ledger,
        store=default_store,
    )
    assert docx_bytes[:2] == b"PK"
    assert meta["total_tokens"] == 0
    assert meta["estimated_cost_usd"] == 0.0
    assert meta["post_remediation_verified"] is True, meta["roundtrip_diagnostics"]
    assert meta["roundtrip_diagnostics"]["residual_mus_conflicts"] == 0


def test_fintech_5doc_omnibus_roundtrip_and_escalate_honesty(
    default_store: TemporalGraphStore,
    memory_ledger: AttestationLedger,
) -> None:
    """
    Verifies both canonical 5-doc FinTech Omnibus closed-loop healing AND honest
    `post_remediation_verified=False` reporting when counsel chooses `ESCALATE_COMMENT_ONLY`.
    """
    default_deal_room_store.clear()
    req5 = get_fintech_5doc_deal_room_packet()
    rep5 = verify_deal_room_coherence(
        req5,
        tenant_id="t5",
        store=default_store,
        ledger=memory_ledger,
        record_telemetry=False,
    )
    assert len(rep5.conflicts) == 6
    rec5 = default_deal_room_store.save_packet(
        tenant_id="t5", request=req5, report=rep5
    )
    _, meta5 = compile_omnibus_addendum(
        rec5, tenant_id="t5", ledger=memory_ledger, store=default_store
    )
    assert meta5["post_remediation_verified"] is True
    assert meta5["roundtrip_diagnostics"]["residual_mus_conflicts"] == 0

    # Negative honesty check: ESCALATE_COMMENT_ONLY keeps the breaching text intact
    src = _wrap_docx(
        "<w:p>"
        f"<w:r>{_STYLED_RPR}<w:t>SEC-12B Notice: </w:t></w:r>"
        '<w:del w:id="1" w:author="CP"><w:r><w:delText>within 24 hours</w:delText></w:r></w:del>'
        '<w:ins w:id="2" w:author="CP"><w:r><w:t>within 14 days</w:t></w:r></w:ins>'
        "</w:p>"
    )
    _, esc_res = compile_counter_redline_docx(
        document_id="NEG-ESC-HONEST",
        docx_bytes=src,
        as_of_date=date(2026, 3, 15),
        regimes=["ACT_709"],
        dispositions={"SEC-12B": "ESCALATE_COMMENT_ONLY"},
        tenant_id="t5",
        store=default_store,
        ledger=memory_ledger,
        pii_store=EncryptedPIISessionStore(backend="memory"),
    )
    assert esc_res.post_remediation_verified is False
    assert esc_res.roundtrip_verification is not None
    assert esc_res.roundtrip_verification.residual_breach_count >= 1
