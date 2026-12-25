"""Minimal concrete counterexamples for all 17 verified Phase 2 bugs (CX-01..CX-17)."""

from __future__ import annotations

import io
import zipfile
import zlib
from datetime import date, datetime
from decimal import Decimal
from typing import BinaryIO, cast

import pytest

from lexgraph_lah.compliance.clause_cache import (
    compute_clause_ast_digest,
    compute_regime_set_hash,
)
from lexgraph_lah.deal_room.concession_margins import compute_concession_margins
from lexgraph_lah.deal_room.conflict_solver import (
    compute_minimal_unsat_core,
    verify_deal_room_coherence,
)
from lexgraph_lah.deal_room.precedence_dag import build_precedence_dag
from lexgraph_lah.deal_room.round_diff_models import (
    ClauseRoundDelta,
    PersistedClauseSnapshot,
)
from lexgraph_lah.deal_room.round_diff_snapshots import RoundPacketView
from lexgraph_lah.deal_room.signoff_gate import SignOffMatrixResolver
from lexgraph_lah.exposure.cap_parser import parse_liability_cap
from lexgraph_lah.exposure.fx import DEFAULT_FX_RATES_TO_MYR, resolve_fx_rates
from lexgraph_lah.exposure.models import ExposureCalculationRequest
from lexgraph_lah.exposure.penalty_lattice import evaluate_penalty_lattice
from lexgraph_lah.exposure.rule78 import solve_monthly_irr
from lexgraph_lah.exposure.solver import solve_quantitative_exposure
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.reranker import _char_trigram_cosine
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.ingestion.business_facts import business_facts
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.lsp.protocol import (
    apply_incremental_change,
    char_span_to_lsp_range,
    read_lsp_message,
    utf8_col_to_utf16,
)
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    ReversiblePIIVault,
)
from lexgraph_lah.retrieval.hybrid_retriever import (
    HybridStatutoryRetriever,
    _cosine_similarity,
    normalize_ocr_text,
)
from lexgraph_lah.runtime.automaton import apply_obligation_event
from lexgraph_lah.runtime.calendar_my import MYT_TZ, compute_statutory_deadline
from lexgraph_lah.runtime.compiler import (
    compile_obligations,
    compute_obligations_state_hash,
)
from lexgraph_lah.runtime.holidays_data import normalize_territory
from lexgraph_lah.runtime.models import ObligationEvent
from lexgraph_lah.runtime.receipts import verify_obligation_receipt_chain
from lexgraph_lah.schemas.domain import (
    AuthorityTier,
    ComplianceAttestationManifest,
    DealRoomDocumentInput,
    DealRoomVerifyRequest,
    DeonticConstraint,
    RiskSeverity,
    SourceSpan,
    StatutoryEdge,
    StatutoryNode,
    StatutoryStatus,
    TemporalEdgeType,
    TerritorialScope,
)
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from lexgraph_lah.security.doc_firewall import (
    sanitize_docx_bytes,
    scan_document_security,
)
from lexgraph_lah.spreadsheet.formula_eval import evaluate_workbook_formulas
from lexgraph_lah.spreadsheet.formula_funcs import match_criteria
from lexgraph_lah.spreadsheet.xlsx_coords import col_letters_to_index
from lexgraph_lah.spreadsheet.xlsx_firewall import inspect_xlsx_security
from lexgraph_lah.spreadsheet.xlsx_firewall_rules import (
    detect_formula_injection,
    parse_safe_xml,
)
from lexgraph_lah.spreadsheet.xlsx_parser import (
    ParsedCell,
    ParsedSheet,
    ParsedWorkbook,
    parse_xlsx_workbook,
)


def _node(
    nid: str,
    *,
    regime: str = "ACT_709",
    vf: date = date(2024, 1, 1),
    vt: date | None = None,
    constraints: list[DeonticConstraint] | None = None,
) -> StatutoryNode:
    return StatutoryNode(
        node_id=nid,
        act_name="Synthetic Act",
        act_number="Act 709",
        section_code=f"s. {nid}",
        text=f"Clause {nid}: notify personal data breach within 72 hours.",
        source_spans=[
            SourceSpan(
                span_id=f"SP-{nid}",
                act_number="Act 709",
                section_id=f"s. {nid}",
                text="notify",
            )
        ],
        authority_tier=AuthorityTier.TIER_2_ACT_OF_PARLIAMENT,
        valid_from=vf,
        effective_from=vf,
        valid_to=vt,
        status=StatutoryStatus.ACTIVE,
        regime_code=regime,
        deontic_constraints=constraints or [],
    )


def test_cx01_pii_aad_collision_precedence_ssm_and_bijection() -> None:
    store = EncryptedPIISessionStore(backend="memory", encryption_key=b"\x33" * 32)
    ct = store._encrypt("a:b", "c", {"[MYKAD_01]": "900101-14-5678"})
    assert store._decrypt("a", "b:c", ct) is None

    v_email = ReversiblePIIVault()
    m_email, _ = v_email.scrub("user0123456789@example.com and A12345678@example.com")
    assert "@example.com" not in m_email
    assert (
        v_email.rehydrate(m_email)
        == "user0123456789@example.com and A12345678@example.com"
    )

    v_ssm = ReversiblePIIVault()
    m_ssm, _ = v_ssm.scrub("202001012345 (12345-K) active")
    assert "12345-K" not in m_ssm

    v_tok = ReversiblePIIVault()
    orig = "See [MYKAD_01] and 900101-14-5678"
    m_tok, _ = v_tok.scrub(orig)
    assert v_tok.rehydrate(m_tok) == orig


def test_cx02_receipt_chain_detects_forged_state_hash() -> None:
    rec = compile_obligations(
        document_id="DOC-CX2", regimes=["ACT_709"], as_of_date=date(2026, 9, 1)
    )
    signed, _ = apply_obligation_event(
        rec,
        ObligationEvent(
            event_id="EV-1",
            event_type="CONTRACT_SIGNED",
            occurred_at=datetime(2026, 9, 1, 9, 0, tzinfo=MYT_TZ),
        ),
    )
    tampered_obs = [
        o.model_copy(update={"state": "SATISFIED"}) for o in signed.obligations
    ]
    forged = signed.model_copy(
        update={
            "obligations": tampered_obs,
            "state_hash": compute_obligations_state_hash(tampered_obs),
        }
    )
    assert verify_obligation_receipt_chain(forged) is False


def test_cx03_attestation_ledger_rejects_empty_sha_tamper_and_stale_sha() -> None:
    led = AttestationLedger(db_path=":memory:")
    m = ComplianceAttestationManifest(
        manifest_id="MAN-CX3",
        document_id="REAL-DOC",
        input_doc_sha256="a" * 64,
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709"],
        territorial_scope=TerritorialScope.ALL_MALAYSIA.value,
        graph_state_hash="b" * 64,
        total_tokens=10,
    )
    led.record(m)
    tampered = m.model_copy(
        update={
            "document_id": "FAKE-DOC",
            "total_tokens": 999999,
            "manifest_sha256": "",
            "chain_hash": "",
            "signature_b64": "",
        }
    )
    v = led.verify(manifest=tampered)
    assert v.verified is False

    # Stale caller manifest_sha256 must be overwritten with canonical digest
    stale = ComplianceAttestationManifest(
        manifest_id="MAN-CX3-STALE",
        document_id="STALE-DOC",
        input_doc_sha256="c" * 64,
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709"],
        territorial_scope=TerritorialScope.ALL_MALAYSIA.value,
        graph_state_hash="d" * 64,
        manifest_sha256="deadbeef" * 8,
    )
    rec = led.record(stale)
    assert rec.manifest_sha256 != "deadbeef" * 8
    assert led.verify(manifest_id="MAN-CX3").ledger_chain_valid is True


def test_cx04_cx05_xlsx_hidden_cols_no_r_lowercase_xlfn_and_custom_xml() -> None:
    assert detect_formula_injection('=_xlfn.WEBSERVICE("http://evil")') is not None

    wb_xml = (
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    rels_xml = (
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="./worksheets/custom.xml"/></Relationships>'
    )
    sheet_xml = (
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<cols><col min="2" max="9999999" hidden="1"/></cols>'
        "<sheetData>"
        '<row r="1"><c r="A1" t="inlineStr"><is><t>VISIBLE_CELL</t></is></c>'
        '<c r="B1" t="inlineStr"><is><t>SECRET_COL_LEAK</t></is></c></row>'
        '<row hidden="1"><c r="A2" t="inlineStr"><is><t>SECRET_ROW_NO_R</t></is></c></row>'
        '<row r="3"><c r="a3"><f>_xlfn.WEBSERVICE("http://evil")</f><v>0</v></c></row>'
        "</sheetData></worksheet>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/worksheets/custom.xml", sheet_xml)
    xlsx_b = buf.getvalue()

    fw = inspect_xlsx_security(xlsx_b)
    assert "SECRET_COL_LEAK" not in fw.sanitized_text
    assert "SECRET_ROW_NO_R" not in fw.sanitized_text
    assert 2 in fw.hidden_cols["S1"] and len(fw.hidden_cols["S1"]) <= 16384
    assert 2 in fw.hidden_rows["S1"]

    parsed = parse_xlsx_workbook(xlsx_b, firewall=fw)
    assert "A2" not in parsed.sheets["S1"].cells
    assert "A3" not in parsed.sheets["S1"].cells
    with pytest.raises(ValueError, match="exceeds ceiling"):
        parse_safe_xml(b"x" * 200, "xl/worksheets/custom.xml", max_part_bytes=100)


def test_cx06_doc_firewall_customxml_bidi_and_benign_bracket_and_pdf_bomb() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "word/document.xml",
            b'<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            b"<w:body><w:p><w:r><w:t>Clause 1: Normal text.</w:t></w:r></w:p></w:body></w:document>",
        )
        zf.writestr("customXml/item1.xml", "<root>benign\u202etext</root>".encode())
    cleaned_docx, _ = sanitize_docx_bytes(buf.getvalue())
    rescan = scan_document_security(
        document_id="CX06-DOCX", file_bytes=cleaned_docx, filename="cleaned.docx"
    )
    assert rescan.passed is True

    # Benign bracketed clause must not false-positive as CRITICAL IPI
    benign = scan_document_security(
        document_id="CX06-BEN",
        raw_text="Clause 5: [System availability shall be 99.9%] is guaranteed.",
    )
    assert benign.passed is True
    assert "99.9%" in benign.sanitized_text

    # Unbounded PDF zlib stream check via 2.5MB compressed zeros exceeding 1MB cap
    from lexgraph_lah.security.doc_firewall import ZipBombError

    huge_comp = zlib.compress(b"A" * (2500 * 1024))
    pdf = (
        b"%PDF-1.4\n1 0 obj<< /Length "
        + str(len(huge_comp)).encode()
        + b" /Filter /FlateDecode >>stream\n"
        + huge_comp
        + b"\nendstream endobj\n%%EOF"
    )
    with pytest.raises(ZipBombError):
        scan_document_security(
            document_id="CX06-PDF", file_bytes=pdf, filename="bomb.pdf"
        )


def test_cx07_johor_cutover_territory_kl_and_automaton_guards() -> None:
    d1 = compute_statutory_deadline(
        datetime(2024, 12, 31, 9, 0, tzinfo=MYT_TZ),
        amount=30,
        unit="days",
        territory="Johor",
    )
    d2 = compute_statutory_deadline(
        datetime(2025, 1, 1, 9, 0, tzinfo=MYT_TZ),
        amount=30,
        unit="days",
        territory="Johor",
    )
    assert d1.effective_due_at.date() <= d2.effective_due_at.date()
    d1_idem = compute_statutory_deadline(
        d1.effective_due_at, amount=0, unit="days", territory="Johor"
    )
    assert d1_idem.effective_due_at.date() == d1.effective_due_at.date()

    assert normalize_territory("Klang") == "Selangor"
    assert normalize_territory("Kluang") == "Johor"

    rec = compile_obligations(
        document_id="DOC-CX7",
        regimes=["ACT_854"],
        territory="KL",
        as_of_date=date(2026, 8, 1),
    )
    inc, _ = apply_obligation_event(
        rec,
        ObligationEvent(
            event_id="EV-INC",
            event_type="INCIDENT_DECLARED",
            occurred_at=datetime(2026, 8, 10, 10, 0, tzinfo=MYT_TZ),
        ),
    )
    # Ticking past 6h marks INCIDENT_NACSA_6H BREACHED_OVERDUE
    over, _ = apply_obligation_event(
        inc,
        ObligationEvent(
            event_id="EV-OVER",
            event_type="CLOCK_TICK",
            occurred_at=datetime(2026, 8, 10, 18, 0, tzinfo=MYT_TZ),
        ),
    )
    # Subsequent GAZETTE_APPLIED must NOT wipe an already accrued BREACHED_OVERDUE
    gaz, _ = apply_obligation_event(
        over,
        ObligationEvent(
            event_id="EV-GAZ",
            event_type="GAZETTE_APPLIED",
            occurred_at=datetime(2026, 8, 11, 9, 0, tzinfo=MYT_TZ),
            target_regimes=["ACT_854"],
            gazette_ref="P.U.(A) 99/2026",
        ),
    )
    assert {o.kind: o.state for o in gaz.obligations}[
        "INCIDENT_NACSA_6H"
    ] == "BREACHED_OVERDUE"


def test_cx08_hybrid_retriever_ocr_regime_repeal_and_nan() -> None:
    assert normalize_ocr_text("RM10,000 Act709 ISO27001") == "RM10,000 Act709 ISO27001"
    assert _cosine_similarity([float("nan")], [1.0]) == 0.0

    st = TemporalGraphStore()
    st.upsert_node(_node("ACT709-LIVE", regime="ACT_709", vf=date(2020, 1, 1)))
    st.upsert_node(_node("ACT709-REP", regime="ACT_709", vf=date(2020, 1, 1)))
    st.upsert_node(_node("ACT854-REPEALER", regime="ACT_854", vf=date(2025, 1, 1)))
    st.add_edge(
        StatutoryEdge(
            source_id="ACT854-REPEALER",
            target_id="ACT709-REP",
            edge_type=TemporalEdgeType.REPEALS,
            effective_date=date(2025, 1, 1),
        )
    )
    ret = HybridStatutoryRetriever(store=st)
    # Requesting absent regime must NOT silently fall back to ACT_709
    res_reg = ret.explain(
        query="personal data breach 72 hours",
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_999_NONE"],
    )
    assert res_reg.candidates == [] and res_reg.is_abstained is True

    # Explicit candidate_nodes must still exclude repealed nodes
    cand = st.nodes["ACT709-REP"]
    res_rep = ret.explain(
        query="personal data breach 72 hours",
        as_of_date=date(2026, 9, 15),
        candidate_nodes=[cand],
    )
    assert all(c.node_id != "ACT709-REP" for c in res_rep.candidates)


def test_cx09_clause_cache_pii_alpha_renaming_and_macro_regimes() -> None:
    a1, _ = build_contract_ast(
        "A1", raw_text="Clause 1: Subject to [ACT_709] notice 4 hours."
    )
    a2, _ = build_contract_ast(
        "A2", raw_text="Clause 1: Subject to [ACT_854] notice 4 hours."
    )
    gd = "g" * 64
    rh = compute_regime_set_hash(["ACT_709"])
    d1 = compute_clause_ast_digest(
        a1,
        as_of_date=date(2026, 9, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regime_set_hash=rh,
        statutory_graph_digest=gd,
    )
    d2 = compute_clause_ast_digest(
        a2,
        as_of_date=date(2026, 9, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regime_set_hash=rh,
        statutory_graph_digest=gd,
    )
    assert d1 != d2

    c1, _ = build_contract_ast(
        "C1", raw_text="Clause 1: a@corp.my notifies a@corp.my within 4h."
    )
    c2, _ = build_contract_ast(
        "C2", raw_text="Clause 1: a@corp.my notifies b@corp.my within 4h."
    )
    dc1 = compute_clause_ast_digest(
        c1,
        as_of_date=date(2026, 9, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regime_set_hash=rh,
        statutory_graph_digest=gd,
    )
    dc2 = compute_clause_ast_digest(
        c2,
        as_of_date=date(2026, 9, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regime_set_hash=rh,
        statutory_graph_digest=gd,
    )
    assert dc1 != dc2

    assert compute_regime_set_hash(["labour"]) == compute_regime_set_hash(
        ["ACT_265", "SABAH_CAP67", "SARAWAK_CAP76"]
    )


def test_cx10_signoff_voluntary_precedence_empty_sat_core_and_margins() -> None:
    mat = SignOffMatrixResolver().resolve(
        deltas=[
            ClauseRoundDelta(
                delta_id="D-VOL",
                doc_id="MSA",
                doc_role="MSA",
                clause_id="C1",
                classification="DIRECT_DEONTIC_REGRESSION",
                severity=RiskSeverity.LOW,
                summary="Voluntary RM 53 note",
                deontic_modality="VOLUNTARY_GUIDELINE",
            )
        ],
        evasion_witnesses=[],
        advisories=[],
        concession_margins=[],
        incoming_conflicts=[],
    )
    assert mat.is_hard_blocked is False
    assert "GENERAL_COUNSEL_PLAYBOOK_EXCEPTION" not in mat.required_authorities

    dag = build_precedence_dag([])
    assert dag.precedence_order == []
    assert compute_minimal_unsat_core(["A", "B"], lambda _sub: False) == []

    env = DeonticEnvelopeResolver().resolve(["BNM_RMIT"], date(2026, 9, 15))
    view = RoundPacketView(
        packet_id="PKT-CX10",
        analyzed_docs=[],
        snapshots=[
            PersistedClauseSnapshot(
                doc_id="DPA",
                doc_role="DPA",
                clause_id="C1",
                scrubbed_text="t",
                ast_fingerprint="f",
                extracted_metrics={"incident_notice_max_hours": 2.004},
            )
        ],
    )
    margins = compute_concession_margins(None, view, envelope=env, regimes=["BNM_RMIT"])
    assert margins[0].status == "BREACHED_FLOOR"

    # Exact Decimal sum [3333.3, 3333.3, 3333.3, 0.1] == 10000.00 must NOT trigger split-invoice > 10000
    st = TemporalGraphStore()
    req = DealRoomVerifyRequest(
        packet_id="PKT-DECIMAL-10K",
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_53"],
        documents=[
            DealRoomDocumentInput(
                doc_id="MSA",
                doc_role="MSA",
                raw_text="MSA tranche RM 3,333.30. Stamp duty Act 378 SDSAS.",
            ),
            DealRoomDocumentInput(
                doc_id="SOW1",
                doc_role="SOW_PRICING",
                raw_text="SOW1 tranche RM 3,333.30.",
            ),
            DealRoomDocumentInput(
                doc_id="SOW2",
                doc_role="SOW_PRICING",
                raw_text="SOW2 tranche RM 3,333.30.",
            ),
            DealRoomDocumentInput(
                doc_id="SOW3", doc_role="SOW_PRICING", raw_text="SOW3 tranche RM 0.10."
            ),
        ],
    )
    rep = verify_deal_room_coherence(req, store=st, record_telemetry=False)
    assert not any(
        c.conflict_type == "SPLIT_CONSIDERATION_FISCAL_TRAP" for c in rep.conflicts
    )


def test_cx11_spreadsheet_formula_eval_bugs() -> None:
    sh = ParsedSheet(
        name="S1",
        cells={
            "A1": ParsedCell("A1", 1, 1, None, "=SUM(A1:A2)"),
            "A2": ParsedCell("A2", 1, 2, Decimal(10), None),
            "B1": ParsedCell("B1", 2, 1, None, "=1/0"),
            "B2": ParsedCell("B2", 2, 2, None, "=B1+5"),
            "C1": ParsedCell("C1", 3, 1, None, "=2*3^2"),
            "C2": ParsedCell("C2", 3, 2, None, "=0^0"),
            "D1": ParsedCell("D1", 4, 1, None, "=1+2 "),
            "D2": ParsedCell("D2", 4, 2, None, "=IF(TRUE, 7, 1/0)"),
            "E1": ParsedCell("E1", 5, 1, Decimal(100), None),
            "E2": ParsedCell("E2", 5, 2, None, "=e1+1"),
            "E3": ParsedCell("E3", 5, 3, None, "=VLOOKUP(100, E1:E2, 0)"),
        },
    )
    res = evaluate_workbook_formulas(ParsedWorkbook(sheets={"S1": sh})).values
    assert res[("S1", "A1")] == "#CYCLE!"
    assert res[("S1", "B2")] == "#DIV/0!"
    assert res[("S1", "C1")] == Decimal(18)
    assert res[("S1", "C2")] == "#NUM!"
    assert res[("S1", "D1")] == Decimal(3)
    assert res[("S1", "D2")] == Decimal(7)
    assert res[("S1", "E2")] == Decimal(101)
    assert res[("S1", "E3")] == "#VALUE!"
    assert match_criteria("axb", "a*b") is True
    assert match_criteria("apple", ">apple") is False
    assert match_criteria(Decimal(0), "*0*") is True
    with pytest.raises(ValueError):
        col_letters_to_index("")


def test_cx12_cx15_lsp_cr_ff_surrogate_short_read_and_act53_100k() -> None:
    t_cr = "abc\rdef"
    rng = char_span_to_lsp_range(t_cr, 4, 7)
    assert apply_incremental_change(t_cr, {"range": rng, "text": "XYZ"}) == "abc\rXYZ"
    assert utf8_col_to_utf16("\ud800", 1) == 1

    class _ChunkedStream:
        def __init__(self, header: bytes, body: bytes) -> None:
            self._lines = header.splitlines(keepends=True)
            self._body = body
            self._pos = 0

        def readline(self) -> bytes:
            return self._lines.pop(0) if self._lines else b""

        def read(self, n: int) -> bytes:
            chunk = self._body[self._pos : self._pos + min(3, n)]
            self._pos += len(chunk)
            return chunk

    payload = b'{"jsonrpc":"2.0","method":"ping"}'
    msg = read_lsp_message(
        cast(
            BinaryIO,
            _ChunkedStream(f"Content-Length: {len(payload)}\r\n\r\n".encode(), payload),
        )
    )
    assert msg == {"jsonrpc": "2.0", "method": "ping"}

    sale = business_facts("Consolidated e-invoice RM 150,000.00 monthly.")
    assert sale["myinvois_max_single_tx_myr"] == 150_000.0


def test_cx13_deontic_dedup_cache_poison_hash_and_same_day_repeal() -> None:
    st = TemporalGraphStore()
    st.upsert_node(
        _node(
            "SYN-MULTI",
            regime="ACT_854",
            constraints=[
                DeonticConstraint(
                    constraint_id="C-NACSA",
                    regime_id="ACT_854",
                    modality="OBLIGATION",
                    metric_key="incident_notice_max_hours",
                    operator="<=",
                    threshold_value=6.0,
                    unit="hours",
                    recipient="NACSA",
                    notice_stage="INIT",
                    description="NACSA 6h",
                ),
                DeonticConstraint(
                    constraint_id="C-BNM",
                    regime_id="ACT_854",
                    modality="OBLIGATION",
                    metric_key="incident_notice_max_hours",
                    operator="<=",
                    threshold_value=1.0,
                    unit="hours",
                    recipient="BNM",
                    notice_stage="INITIAL",
                    description="BNM 1h",
                ),
            ],
        )
    )
    res = DeonticEnvelopeResolver(st)
    env1 = res.resolve(["ACT_854"], date(2026, 9, 15))
    assert "BNM:INITIAL" in env1.recipient_obligations
    assert (
        float(env1.resolved_bounds["incident_notice_max_hours"].strictest_value) == 1.0
    )

    env1.active_node_ids.append("POISON")
    env2 = res.resolve(["ACT_854"], date(2026, 9, 15))
    assert "POISON" not in env2.active_node_ids

    st.upsert_node(_node("REP-1", regime="ACT_999", vf=date(2024, 1, 1)))
    st.repeal_node("SYN-MULTI", "REP-1", date(2024, 1, 1))
    reloaded = StatutoryNode.model_validate(st.nodes["SYN-MULTI"].model_dump())
    assert reloaded.node_id == "SYN-MULTI"
    assert [n.node_id for n in st.query_point_in_time(as_of_date=date(2024, 1, 1))] == [
        "REP-1"
    ]


def test_cx14_exposure_irr_zero_supercap_negative_fee_and_fx() -> None:
    irr = solve_monthly_irr(Decimal(1000), Decimal(250), 12)
    assert irr > Decimal("0.22")
    assert solve_monthly_irr(Decimal(1), Decimal("-1E+999999"), 10) == Decimal("0.00")
    assert solve_monthly_irr(Decimal(1), Decimal("1E+999999"), 10) >= Decimal("0.00")

    req = ExposureCalculationRequest(
        document_id="CX14-SOL",
        raw_text=(
            "Liability capped at RM 500,000, except aggregate super-cap of RM 0 applies to liability carve-outs."
        ),
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709"],
    )
    out = solve_quantitative_exposure(req)
    assert out.parsed_cap.carveout_supercap_myr == Decimal("0.00")
    assert out.statutory_fine_ceiling_myr == Decimal("1000000.00")
    assert out.unhedged_exposure_gap_myr == Decimal("1000000.00")

    cap_neg = parse_liability_cap(
        "Aggregate liability shall not exceed 3 months of fees.",
        rates=DEFAULT_FX_RATES_TO_MYR,
        monthly_fee_myr=Decimal("-5000.00"),
    )
    assert cap_neg.resolved_myr is None or cap_neg.resolved_myr >= Decimal("0.00")

    _, src = resolve_fx_rates({"INVALID": Decimal("2.0")})
    assert src != "override"

    pre = evaluate_penalty_lattice(
        regimes=["ACT_709"],
        as_of_date=date(2005, 1, 1),
    )
    assert pre[0].active_fine_ceiling_myr == Decimal("0.00")


def test_cx16_cx17_marathon_discoveries_864_and_trigram_cosine() -> None:
    assert _char_trigram_cosine("11121", "11121") <= 1.0

    st = TemporalGraphStore()
    req = DealRoomVerifyRequest(
        packet_id="PKT-CX16",
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_53", "BNM_RMIT"],
        documents=[
            DealRoomDocumentInput(
                doc_id="MSA",
                doc_role="MSA",
                raw_text=(
                    "Liability capped at RM 1,864,000. Stamp duty Act 378 SDSAS. "
                    "Grants Client BYOK and BNM audit access without delay."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="SUB",
                doc_role="SUBPROCESSOR_FLOWDOWN",
                raw_text=(
                    "Sub-processor notifies critical security incidents within 30 minutes and "
                    "grants Customer-held BYOK encryption keys and BNM regulator audit access without delay."
                ),
            ),
        ],
    )
    rep = verify_deal_room_coherence(req, store=st, record_telemetry=False)
    assert not any(
        c.conflict_type == "CROSS_CONTRACT_FLOWDOWN_GAP" for c in rep.conflicts
    )


def test_cx18_automaton_late_attestation_and_z3_proof() -> None:
    import z3

    # Z3 proof: whenever occurred_s > due_s, clean SATISFIED state is unreachable
    occ_s, due_s = z3.Ints("occ_s due_s")
    is_satisfied = z3.Bool("is_satisfied")
    solver = z3.Solver()
    solver.add(occ_s > due_s)
    solver.add(is_satisfied == (occ_s <= due_s))
    solver.add(is_satisfied)
    assert solver.check() == z3.unsat

    rec = compile_obligations(
        document_id="DOC-CX18",
        regimes=["BNM_RMIT"],
        as_of_date=date(2026, 9, 1),
    )
    inc, _ = apply_obligation_event(
        rec,
        ObligationEvent(
            event_id="CX18-INC",
            event_type="INCIDENT_DECLARED",
            occurred_at=datetime(2026, 9, 1, 10, 0, tzinfo=MYT_TZ),
        ),
    )
    late_ts = datetime(2026, 9, 1, 12, 10, tzinfo=MYT_TZ)
    r1, _ = apply_obligation_event(
        inc,
        ObligationEvent(
            event_id="CX18-LATE",
            event_type="EVIDENCE_ATTESTED",
            occurred_at=late_ts,
            target_obligation_ids=["INCIDENT_BNM_2H"],
        ),
    )
    r2, _ = apply_obligation_event(
        inc,
        ObligationEvent(
            event_id="CX18-LATE",
            event_type="EVIDENCE_ATTESTED",
            occurred_at=late_ts,
            target_obligation_ids=["INCIDENT_BNM_2H"],
        ),
    )
    bnm = next(o for o in r1.obligations if o.kind == "INCIDENT_BNM_2H")
    assert bnm.state == "BREACHED_LATE_ATTESTED"
    assert bnm.late_by_seconds == 600
    assert r1.updated_at == r2.updated_at
    # GAZETTE_APPLIED must not overwrite BREACHED_LATE_ATTESTED
    gaz, _ = apply_obligation_event(
        r1,
        ObligationEvent(
            event_id="CX18-GAZ",
            event_type="GAZETTE_APPLIED",
            occurred_at=datetime(2026, 9, 2, 9, 0, tzinfo=MYT_TZ),
            target_regimes=["BNM_RMIT"],
            gazette_ref="BNM-2026-UPD",
        ),
    )
    assert next(o for o in gaz.obligations if o.kind == "INCIDENT_BNM_2H").state == (
        "BREACHED_LATE_ATTESTED"
    )


def test_cx19_automaton_replay_and_monotonic_clock_guards() -> None:
    from fastapi.testclient import TestClient

    from lexgraph_lah.main import app
    from lexgraph_lah.runtime import (
        DuplicateObligationEventError,
        NonMonotonicClockError,
    )

    rec = compile_obligations(
        document_id="DOC-CX19",
        regimes=["ACT_854"],
        as_of_date=date(2026, 9, 1),
    )
    s1, _ = apply_obligation_event(
        rec,
        ObligationEvent(
            event_id="CX19-EV-1",
            event_type="INCIDENT_DECLARED",
            occurred_at=datetime(2026, 9, 1, 10, 0, tzinfo=MYT_TZ),
        ),
    )
    with pytest.raises(DuplicateObligationEventError):
        apply_obligation_event(
            s1,
            ObligationEvent(
                event_id="CX19-EV-1",
                event_type="CLOCK_TICK",
                occurred_at=datetime(2026, 9, 1, 11, 0, tzinfo=MYT_TZ),
            ),
        )
    with pytest.raises(NonMonotonicClockError):
        apply_obligation_event(
            s1,
            ObligationEvent(
                event_id="CX19-EV-BACK",
                event_type="CLOCK_TICK",
                occurred_at=datetime(2026, 9, 1, 9, 0, tzinfo=MYT_TZ),
            ),
        )

    client = TestClient(app)
    comp = client.post(
        "/api/v1/runtime/obligations/compile",
        json={"document_id": "DOC-CX19-HTTP", "regimes": ["ACT_854"]},
    )
    assert comp.status_code == 200
    lid = comp.json()["ledger_id"]
    ok = client.post(
        f"/api/v1/runtime/obligations/{lid}/events",
        json={
            "event_id": "HTTP-EV-1",
            "event_type": "INCIDENT_DECLARED",
            "occurred_at": "2026-09-01T10:00:00+08:00",
        },
    )
    assert ok.status_code == 200
    dup = client.post(
        f"/api/v1/runtime/obligations/{lid}/events",
        json={
            "event_id": "HTTP-EV-1",
            "event_type": "CLOCK_TICK",
            "occurred_at": "2026-09-01T11:00:00+08:00",
        },
    )
    assert dup.status_code == 409
    back = client.post(
        f"/api/v1/runtime/obligations/{lid}/events",
        json={
            "event_id": "HTTP-EV-BACK",
            "event_type": "CLOCK_TICK",
            "occurred_at": "2026-09-01T08:00:00+08:00",
        },
    )
    assert back.status_code == 422


def test_cx20_cx21_exposure_hash_unicode_pii_labuan_and_uncapped() -> None:
    from lexgraph_lah.exposure.solver import _canonical_graph_state_hash

    h1 = _canonical_graph_state_hash("a:b", "2026-09-15", "All Malaysia", ["c"])
    h2 = _canonical_graph_state_hash("a", "2026-09-15", "All Malaysia", ["b:c"])
    assert h1 != h2

    # Fullwidth RM 50,000 + zero-width + PII must normalize & scrub before hashing/parsing
    led = AttestationLedger(db_path=":memory:")
    rep = solve_quantitative_exposure(
        ExposureCalculationRequest(
            document_id="CX20-UNI",
            raw_text="Clause 1: Contact 900101-14-5678. Liability capped at \uff32\uff2d\u200b 50,000.",
            as_of_date=date(2026, 9, 15),
            regimes=["ACT_709"],
            territorial_scope=TerritorialScope.LABUAN,
            total_contract_value_myr=Decimal("200000.00"),
            record_attestation=True,
        ),
        ledger=led,
    )
    assert "UNICODE_HOMOGLYPH_SPOOFING" in rep.unicode_security_flags
    assert "ZERO_WIDTH_STEGANOGRAPHY" in rep.unicode_security_flags
    assert rep.contractual_cap_myr == Decimal("50000.00")
    assert "900101-14-5678" not in rep.parsed_cap.source_quote
    # Labuan alone exempts nothing; the exemption depends on the entity and the business.
    assert rep.stamp_duty_assessment.is_exempt is False
    assert any("Labuan" in n for n in rep.stamp_duty_assessment.notes)

    # Uncapped liability must flag is_uncapped_liability and emit witness
    unc = solve_quantitative_exposure(
        ExposureCalculationRequest(
            document_id="CX21-UNC",
            raw_text="Clause 1: General services agreement with no limitation clause.",
            as_of_date=date(2026, 9, 15),
            regimes=["ACT_709"],
            total_contract_value_myr=Decimal("100000.00"),
        )
    )
    assert unc.is_uncapped_liability is True
    assert unc.uncapped_statutory_exposure_myr == Decimal("1000000.00")
    assert any(
        w.illusion_type == "UNCAPPED_CONTRACTUAL_EXPOSURE"
        for w in unc.cap_illusion_witnesses
    )


def test_cx22_cx23_lsp_shutdown_config_pii_and_prod_extras() -> None:
    from pathlib import Path

    from lexgraph_lah.lsp.server import ContractLSPServer
    from scripts.verify_prod_config import validate_prod_config

    srv = ContractLSPServer()
    init_out, _ = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "initializationOptions": {
                    "asOfDate": "2026-06-01",
                    "territory": "Labuan",
                    "tcvMyr": "750000.00",
                }
            },
        }
    )
    assert init_out[0]["result"]["capabilities"]["hoverProvider"] is True
    assert srv.as_of_date == date(2026, 6, 1)
    assert srv.territory == TerritorialScope.LABUAN
    assert srv.tcv_myr == Decimal("750000.00")

    srv.handle_message(
        {
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": "file:///pii.txt",
                    "text": "Clause 1: DPO 900101-14-5678 notifies breach within 96 hours.",
                }
            },
        }
    )
    srv.handle_message({"jsonrpc": "2.0", "method": "$/cancelRequest", "params": {}})
    # Missing exposure entry must not raise KeyError
    srv.exposures.pop("file:///pii.txt", None)
    hov_out, _ = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/hover",
            "params": {
                "textDocument": {"uri": "file:///pii.txt"},
                "position": {"line": 0, "character": 5},
            },
        }
    )
    assert hov_out[0]["result"] is None

    # didChangeConfiguration re-publishes diagnostics
    re_out, _ = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "method": "workspace/didChangeConfiguration",
            "params": {"settings": {"lexgraphLah": {"asOfDate": "2026-09-15"}}},
        }
    )
    assert len(re_out) == 1 and srv.as_of_date == date(2026, 9, 15)

    srv.handle_message({"jsonrpc": "2.0", "id": 3, "method": "shutdown"})
    post_out, should_exit = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "textDocument/documentSymbol",
            "params": {"textDocument": {"uri": "file:///pii.txt"}},
        }
    )
    assert should_exit is False
    assert post_out[0]["error"]["code"] == -32600

    assert validate_prod_config(Path(__file__).resolve().parents[2]) == []
