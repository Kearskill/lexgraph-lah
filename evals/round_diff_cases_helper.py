"""Sub-scenario evaluators for `BENCH-107`..`BENCH-110` (`< 160` LOC)."""

from __future__ import annotations

from typing import Any

from evals.models import BenchmarkCase
from lexgraph_lah.deal_room.conflict_solver import verify_deal_room_coherence
from lexgraph_lah.deal_room.models import DealRoomDocumentInput as _Doc
from lexgraph_lah.deal_room.models import DealRoomVerifyRequest
from lexgraph_lah.deal_room.round_diff import DealRoomRoundDiffSolver
from lexgraph_lah.deal_room.round_diff_snapshots import build_clause_snapshots
from lexgraph_lah.deal_room.store import DealRoomStore, InMemoryDealRoomBackend
from lexgraph_lah.drafting.ooxml_builder import validate_ooxml_package
from lexgraph_lah.drafting.signoff_memo import compile_signoff_memo
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.security.attestation_ledger import AttestationLedger


def run_reloc_and_conv(
    subkind: str, case: BenchmarkCase, solver: DealRoomRoundDiffSolver, ablate_dag: bool
) -> tuple[bool, str]:
    d = case.reference_date
    if subkind == "relocation_evasion":
        r1 = [
            _Doc(
                doc_id="D-MSA", doc_role="MSA", raw_text="Clause 1: MSA subject to DPA."
            ),
            _Doc(
                doc_id="D-DPA",
                doc_role="DPA",
                raw_text="Clause 1: Processor shall notify a personal data breach within 120 hours.",
            ),
        ]
        r2 = [
            r1[0],
            _Doc(
                doc_id="D-DPA",
                doc_role="DPA",
                raw_text="Clause 1: Processor shall notify a personal data breach within 24 hours.",
            ),
            _Doc(
                doc_id="D-SLA",
                doc_role="SLA_SCHEDULE",
                raw_text="Clause 1: Notwithstanding D-DPA, breach notice is given within 120 hours.",
            ),
        ]
        rep = solver.diff(
            r1,
            r2,
            as_of_date=d,
            regimes=["ACT_709"],
            record_telemetry=False,
            ablate_precedence_dag=ablate_dag,
        )
        ok = bool(rep.evasion_witnesses) and rep.telemetry.total_tokens == 0
        return ok, f"RELOC|{len(rep.evasion_witnesses)}|{ok}"

    r1 = [
        _Doc(doc_id="C-MSA", doc_role="MSA", raw_text="Clause 1: MSA."),
        _Doc(
            doc_id="C-DPA",
            doc_role="DPA",
            raw_text="Clause 1: Processor shall notify a data breach within 120 hours and bears zero liability for it.",
        ),
    ]
    r2 = [
        r1[0],
        _Doc(
            doc_id="C-DPA",
            doc_role="DPA",
            raw_text="Clause 1: Processor shall notify a data breach within 24 hours.",
        ),
    ]
    rep = solver.diff(r1, r2, as_of_date=d, regimes=["ACT_709"], record_telemetry=False)
    ok = (
        rep.convergence_score == 1.0
        and rep.signoff_matrix.auto_approved
        and rep.summary_counts.get("CONVERGED_COMPLIANT", 0) >= 1
    )
    return ok, f"CONV|{rep.convergence_score}|{rep.signoff_matrix.auto_approved}"


def run_playbook_and_memo(
    subkind: str,
    case: BenchmarkCase,
    *,
    solver: DealRoomRoundDiffSolver,
    store: TemporalGraphStore,
    ledger: AttestationLedger,
    pii_store: EncryptedPIISessionStore,
) -> tuple[bool, str]:
    d = case.reference_date
    if subkind == "playbook_concession":
        r1 = [
            _Doc(doc_id="P-MSA", doc_role="MSA", raw_text="Clause 1: MSA."),
            _Doc(
                doc_id="P-DPA",
                doc_role="DPA",
                raw_text="Clause 1: Data breach notice is given within 12 hours.",
            ),
        ]
        r2 = [
            r1[0],
            _Doc(
                doc_id="P-DPA",
                doc_role="DPA",
                raw_text="Clause 1: Data breach notice is given within 48 hours.",
            ),
        ]
        rep = solver.diff(
            r1, r2, as_of_date=d, regimes=["ACT_709"], record_telemetry=False
        )
        ok = (
            rep.summary_counts.get("PLAYBOOK_CONCESSION_WITHIN_FLOOR", 0) == 1
            and rep.signoff_matrix.can_execute
            and not rep.signoff_matrix.is_hard_blocked
            and "GENERAL_COUNSEL_PLAYBOOK_EXCEPTION"
            in rep.signoff_matrix.required_authorities
        )
        return ok, f"PLAYCON|{ok}"

    d1 = [
        _Doc(
            doc_id="M-MSA",
            doc_role="MSA",
            raw_text="Clause 1 BO: 202201054321 NRIC 910202-14-5588 e-BOS 14 days retain 7 years.",
        ),
        _Doc(
            doc_id="M-DPA",
            doc_role="DPA",
            raw_text="Clause 1 PDPA: Officer NRIC 910202-14-5588 notifies a data breach within 120 hours.",
        ),
    ]
    d2 = [
        d1[0],
        _Doc(
            doc_id="M-DPA",
            doc_role="DPA",
            raw_text="Clause 1 PDPA: Officer NRIC 910202-14-5588 notifies a data breach within 24 hours.",
        ),
    ]
    regs = ["ACT_709", "ACT_777_BO"]
    rep = solver.diff(
        d1,
        d2,
        as_of_date=d,
        regimes=regs,
        tenant_id="t-a",
        audit_session_id="s-110",
        record_telemetry=False,
    )
    vreq = DealRoomVerifyRequest(
        packet_id="PKT-110",
        documents=d2,
        as_of_date=d,
        regimes=regs,
        audit_session_id="s-110",
    )
    analyzed: list[Any] = []
    coherence = verify_deal_room_coherence(
        vreq,
        tenant_id="t-a",
        store=store,
        ledger=ledger,
        pii_store=pii_store,
        record_telemetry=False,
        out_analyzed=analyzed,
    )
    rec = DealRoomStore(InMemoryDealRoomBackend()).save_packet(
        tenant_id="t-a",
        request=vreq,
        report=coherence,
        clause_snapshots=build_clause_snapshots(analyzed),
    )
    _, docx_b = compile_signoff_memo(
        rec,
        tenant_id="t-a",
        output_format="docx",
        pii_store=pii_store,
        ledger=ledger,
        store=store,
    )
    val = validate_ooxml_package(docx_b, filename="bench_memo.docx")
    denied = False
    try:
        compile_signoff_memo(
            rec,
            tenant_id="t-b",
            output_format="json",
            pii_store=pii_store,
            ledger=ledger,
            store=store,
        )
    except PermissionError:
        denied = True
    ok = bool(rep.pii_token_consistency_verified and val.get("valid_ooxml") and denied)
    return ok, f"PII_MEMO|{ok}|{denied}"
