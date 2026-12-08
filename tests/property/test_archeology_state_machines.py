"""
Phase 1 Git Archeology Stateful Property Machines (`RuleBasedStateMachine`) & Concurrency Torture
(`HIST-36`, `HIST-45`..`HIST-49`, plus `ObligationAutomaton`).

Covers:
1. `TemporalStoreIndexStateMachine` (`HIST-45`): indexed/cached queries vs brute-force naive oracle.
2. `PortfolioLeaseStateMachine` (`HIST-47`): SQLite WAL compare-and-swap lease state machine + barrier race.
3. `PIISessionStoreStateMachine` (`HIST-48`, `HIST-49`): multi-doc `>= 12` entity session restore, longest-first rehydration & `merge_session`.
4. `ObligationAutomatonStateMachine`: immutable Mealy state transitions, CAS version monotonicity & Ed25519 receipt verification.
5. `DealRoomHistoryAndRoundDiffStateMachine` (`HIST-36`, `HIST-48`): SQLite WAL schema migration, cycle-safe lineage & tenant isolation.
6. `AttestationLinearizability` (`HIST-46`, `HIST-48`): multi-connection SQLite WAL hash-chain linearizability & synced cache clearing.
"""

from __future__ import annotations

import sqlite3
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    Bundle,
    RuleBasedStateMachine,
    initialize,
    invariant,
    rule,
)

from lexgraph_lah.api.routes import _SyncedComplianceCache
from lexgraph_lah.compliance.clause_cache import default_clause_cache
from lexgraph_lah.deal_room.store import DealRoomStore, SQLiteDealRoomBackend
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.portfolio_scanner import SQLitePortfolioJobStore
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    ReversiblePIIVault,
)
from lexgraph_lah.runtime.calendar_my import MYT_TZ
from lexgraph_lah.runtime.compiler import compile_obligations
from lexgraph_lah.runtime.models import ObligationEvent
from lexgraph_lah.runtime.receipts import (
    compute_receipt_chain_hash,
    verify_obligation_receipt_chain,
)
from lexgraph_lah.runtime.store import ConcurrencyConflictError, ObligationStore
from lexgraph_lah.schemas.domain import (
    AuthorityTier,
    ComplianceAttestationManifest,
    DealRoomCoherenceReport,
    DealRoomDocumentInput,
    DealRoomVerifyRequest,
    DeonticConstraint,
    PIIScrubSummary,
    PortfolioJobStatusResponse,
    RiskSeverity,
    SourceSpan,
    StatutoryEdge,
    StatutoryNode,
    StatutoryStatus,
    TelemetrySummary,
    TemporalEdgeType,
    TerritorialScope,
)
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    Ed25519AttestationSigner,
)
from lexgraph_lah.sqlite_utils import get_sqlite_path_lock
from lexgraph_lah.telemetry.tracer import ComplianceSpanRecord, TelemetryRegistry

_FAST_SM_SETTINGS = settings(
    max_examples=20,
    stateful_step_count=12,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)

_SHARED_SIGNER = Ed25519AttestationSigner(
    seed="archeology-sm-seed", key_id="archeology-sm-key"
)


def _syn_node(
    nid: str,
    *,
    regime: str = "ACT_709",
    valid_from: date = date(2024, 1, 1),
    valid_to: date | None = None,
    status: StatutoryStatus = StatutoryStatus.ACTIVE,
    scope: TerritorialScope = TerritorialScope.ALL_MALAYSIA,
    hours: float = 72.0,
) -> StatutoryNode:
    txt = f"Provision {nid}: notify within {int(hours)} hours."
    return StatutoryNode(
        node_id=nid,
        act_name="Synthetic Act",
        act_number="Act 709",
        section_code=f"s. {nid}",
        text=txt,
        source_spans=[
            SourceSpan(
                span_id=f"SP-{nid}",
                act_number="Act 709",
                section_id=f"s. {nid}",
                language="en",
                start_char=0,
                end_char=len(txt),
                text=txt,
            )
        ],
        authority_tier=AuthorityTier.TIER_2_ACT_OF_PARLIAMENT,
        territorial_scope=[scope],
        valid_from=valid_from,
        effective_from=valid_from,
        valid_to=valid_to,
        status=status,
        regime_code=regime,
        deontic_constraints=[
            DeonticConstraint(
                constraint_id=f"C-{nid}",
                regime_id=regime,
                modality="OBLIGATION",
                metric_key="incident_notice_max_hours",
                operator="<=",
                threshold_value=hours,
                unit="hours",
                description="Notice SLA",
            )
        ],
    )


# --- 1. HIST-45: TemporalStore incremental index & envelope cache equivalence machine ---


class TemporalStoreIndexStateMachine(RuleBasedStateMachine):
    """Differential machine: fast indexed store + cached resolver vs naive uncached scan."""

    node_ids = Bundle("node_ids")

    @initialize()
    def init_store(self) -> None:
        self.store = TemporalGraphStore()
        self.resolver = DeonticEnvelopeResolver(self.store)
        self.seq = 0
        self.raw_nodes: dict[str, StatutoryNode] = {}
        self.raw_edges: list[StatutoryEdge] = []
        self.seen_edges: set[tuple[str, str, str, str | None]] = set()

    @rule(
        target=node_ids,
        days_off=st.integers(min_value=0, max_value=700),
        hours=st.sampled_from([6.0, 24.0, 48.0, 72.0]),
        pending=st.booleans(),
        scope=st.sampled_from(
            [
                TerritorialScope.ALL_MALAYSIA,
                TerritorialScope.SABAH,
                TerritorialScope.SARAWAK,
            ]
        ),
    )
    def upsert(
        self, days_off: int, hours: float, pending: bool, scope: TerritorialScope
    ) -> str:
        self.seq += 1
        nid = f"N-{self.seq}"
        vf = date(2024, 1, 1) + timedelta(days=days_off)
        st_status = (
            StatutoryStatus.PASSED_PENDING_COMMENCEMENT
            if pending
            else StatutoryStatus.ACTIVE
        )
        node = _syn_node(nid, valid_from=vf, status=st_status, scope=scope, hours=hours)
        self.store.upsert_node(node)
        self.raw_nodes[nid] = node
        return nid

    @rule(nid=node_ids, rep_off=st.integers(min_value=1, max_value=400))
    def repeal(self, nid: str, rep_off: int) -> None:
        cur = self.raw_nodes[nid]
        eff = cur.valid_from + timedelta(days=rep_off)
        rep_nid = f"REP-{self.seq}-{nid}"
        if rep_nid not in self.raw_nodes:
            rep_node = _syn_node(rep_nid, valid_from=eff, hours=6.0)
            self.store.upsert_node(rep_node)
            self.raw_nodes[rep_nid] = rep_node
        self.store.repeal_node(nid, rep_nid, eff)
        self.raw_nodes[nid] = self.store.nodes[nid].model_copy(deep=True)
        edge = StatutoryEdge(
            source_id=nid,
            target_id=rep_nid,
            edge_type=TemporalEdgeType.REPEALED_BY,
            effective_date=eff,
        )
        key = (edge.source_id, edge.target_id, edge.edge_type.value, eff.isoformat())
        if key not in self.seen_edges:
            self.seen_edges.add(key)
            self.raw_edges.append(edge)

    @rule(src=node_ids, dst=node_ids, days_off=st.integers(min_value=0, max_value=900))
    def add_repeal_edge(self, src: str, dst: str, days_off: int) -> None:
        if src == dst:
            return
        eff = date(2024, 1, 1) + timedelta(days=days_off)
        edge = StatutoryEdge(
            source_id=src,
            target_id=dst,
            edge_type=TemporalEdgeType.REPEALS_UPON_COMMENCEMENT,
            effective_date=eff,
        )
        self.store.add_edge(edge)
        key = (src, dst, edge.edge_type.value, eff.isoformat())
        if key not in self.seen_edges:
            self.seen_edges.add(key)
            self.raw_edges.append(edge)

    @rule()
    def clone_via_object_new(self) -> None:
        clone = object.__new__(TemporalGraphStore)
        clone.__dict__.update(self.store.__dict__)
        # Query via object.__new__ clone must still work cleanly
        clone.query_point_in_time(date(2026, 1, 1))

    @invariant()
    def check_differential_equivalence(self) -> None:
        oracle = TemporalGraphStore()
        for n in self.raw_nodes.values():
            oracle.upsert_node(n.model_copy(deep=True))
        for e in self.raw_edges:
            oracle.add_edge(e.model_copy(deep=True))
        oracle_resolver = DeonticEnvelopeResolver(oracle)

        for probe in (date(2024, 6, 1), date(2026, 1, 1), date(2027, 6, 1)):
            for sc in (TerritorialScope.ALL_MALAYSIA, TerritorialScope.SABAH):
                got = sorted(
                    n.node_id
                    for n in self.store.query_point_in_time(probe, territorial_scope=sc)
                )
                exp = sorted(
                    n.node_id
                    for n in oracle.query_point_in_time(probe, territorial_scope=sc)
                )
                assert got == exp
                got_p = sorted(
                    n.node_id
                    for n in self.store.query_pending_commencement(
                        probe, territorial_scope=sc
                    )
                )
                exp_p = sorted(
                    n.node_id
                    for n in oracle.query_pending_commencement(
                        probe, territorial_scope=sc
                    )
                )
                assert got_p == exp_p

        e_got = self.resolver.resolve(
            ["ACT_709"], date(2026, 6, 1), TerritorialScope.ALL_MALAYSIA
        )
        e_exp = oracle_resolver.resolve(
            ["ACT_709"], date(2026, 6, 1), TerritorialScope.ALL_MALAYSIA
        )
        assert e_got.envelope_hash == e_exp.envelope_hash
        assert e_got.active_node_ids == e_exp.active_node_ids


TemporalStoreIndexStateMachine.TestCase.settings = _FAST_SM_SETTINGS
TestTemporalStoreIndexMachine = TemporalStoreIndexStateMachine.TestCase


# --- 2. HIST-47: Portfolio lease CAS state machine on multi-connection SQLite WAL ---


class PortfolioLeaseStateMachine(RuleBasedStateMachine):
    """Exact-once lease claim, renew, complete, and stale reap over SQLite WAL."""

    jobs = Bundle("jobs")

    @initialize()
    def init_db(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._db = Path(self._tmpdir.name) / "portfolio_sm.db"
        self.s1 = SQLitePortfolioJobStore(self._db)
        self.s2 = SQLitePortfolioJobStore(self._db)
        self.now = datetime(2026, 9, 1, 10, 0, tzinfo=UTC)
        self.seq = 0
        self.model: dict[str, tuple[str, str | None, int, int, datetime | None]] = {}

    def teardown(self) -> None:
        self.s1.close()
        self.s2.close()
        self._tmpdir.cleanup()

    @rule(target=jobs, max_attempts=st.integers(min_value=1, max_value=3))
    def enqueue(self, max_attempts: int) -> str:
        self.seq += 1
        jid = f"JOB-{self.seq}"
        job = PortfolioJobStatusResponse(
            job_id=jid,
            tenant_id="t-sm",
            status="QUEUED",
            total_contracts=2,
            processed_contracts=0,
            max_workers=1,
            created_at=self.now.isoformat(),
            max_attempts=max_attempts,
        )
        self.s1.save(job)
        self.model[jid] = ("QUEUED", None, 0, max_attempts, None)
        return jid

    @rule(
        worker=st.sampled_from(["w1", "w2"]),
        lease_s=st.floats(min_value=5.0, max_value=30.0),
        use_s2=st.booleans(),
    )
    def claim_next(self, worker: str, lease_s: float, use_s2: bool) -> None:
        store = self.s2 if use_s2 else self.s1
        claimed = store.claim_next_queued_job(worker, lease_s, now=self.now)
        queued = [k for k, v in self.model.items() if v[0] == "QUEUED"]
        if not queued:
            assert claimed is None
            return
        assert claimed is not None
        st_cur, _, att, max_att, _ = self.model[claimed.job_id]
        assert st_cur == "QUEUED"
        assert claimed.attempt_count == att + 1
        self.model[claimed.job_id] = (
            "RUNNING",
            worker,
            att + 1,
            max_att,
            self.now + timedelta(seconds=lease_s),
        )

    @rule(jid=jobs, worker=st.sampled_from(["w1", "w2"]))
    def renew(self, jid: str, worker: str) -> None:
        ok = self.s2.renew_lease(jid, worker, 20.0, now=self.now)
        status, cur_w, att, max_att, _exp = self.model[jid]
        expected_ok = status == "RUNNING" and cur_w == worker
        assert ok is expected_ok
        if ok:
            self.model[jid] = (
                status,
                cur_w,
                att,
                max_att,
                self.now + timedelta(seconds=20.0),
            )

    @rule(secs=st.integers(min_value=10, max_value=60))
    def advance_and_reap(self, secs: int) -> None:
        self.now += timedelta(seconds=secs)
        reaped = self.s1.reap_stale_leases(now=self.now)
        reaped_ids = {j.job_id for j in reaped}
        for jid, (status, w, att, max_att, exp) in list(self.model.items()):
            if status == "RUNNING" and exp is not None and exp <= self.now:
                assert jid in reaped_ids
                new_status = "DEAD_LETTER" if att >= max_att else "QUEUED"
                self.model[jid] = (new_status, None, att, max_att, None)
            else:
                assert jid not in reaped_ids

    @invariant()
    def check_model_parity(self) -> None:
        for jid, (status, w, att, _, _) in self.model.items():
            got = self.s2.get(jid)
            assert got is not None
            assert got.status == status
            assert got.worker_id == w
            assert got.attempt_count == att


PortfolioLeaseStateMachine.TestCase.settings = _FAST_SM_SETTINGS
TestPortfolioLeaseMachine = PortfolioLeaseStateMachine.TestCase


@settings(max_examples=12, suppress_health_check=[HealthCheck.too_slow])
@given(n_threads=st.integers(min_value=2, max_value=8))
def test_hist47_concurrent_claim_single_winner(n_threads: int) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "race.db"
        stores = [SQLitePortfolioJobStore(db) for _ in range(n_threads)]
        try:
            stores[0].save(
                PortfolioJobStatusResponse(
                    job_id="JOB-RACE",
                    tenant_id="t-race",
                    status="QUEUED",
                    total_contracts=1,
                    processed_contracts=0,
                    max_workers=1,
                    created_at=datetime.now(UTC).isoformat(),
                    max_attempts=3,
                )
            )
            barrier = threading.Barrier(n_threads)

            def _claim(idx: int) -> str | None:
                barrier.wait(timeout=5.0)
                c = stores[idx].claim_job_by_id("JOB-RACE", f"w-{idx}", 30.0)
                return c.worker_id if c is not None else None

            with ThreadPoolExecutor(max_workers=n_threads) as pool:
                winners = [
                    w for w in pool.map(_claim, range(n_threads)) if w is not None
                ]
            assert len(winners) == 1
        finally:
            for s in stores:
                s.close()


# --- 3. HIST-48 / HIST-49: PII session store >=12 entity restore & merge_session ---


class PIISessionStoreStateMachine(RuleBasedStateMachine):
    """Multi-doc PII session reload stability (incl. double-digit <EMAIL_10> tokens)."""

    @initialize()
    def init_vault_store(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "pii_sm.db"
        self.store = EncryptedPIISessionStore(backend="sqlite", db_path=self.db_path)
        self.raw_to_expected_token: dict[str, str] = {}
        self.seq = 0

    def teardown(self) -> None:
        self.store.close()
        self._tmpdir.cleanup()

    @rule(
        count=st.integers(min_value=1, max_value=6),
        style=st.sampled_from(["vault", "legacy"]),
    )
    def scrub_and_persist(self, count: int, style: str) -> None:
        sid = f"sess-{style}"
        existing = self.store.load_session("t-pii", sid) or {}
        vault = ReversiblePIIVault(initial_mapping=existing, token_style=style)  # type: ignore[arg-type]
        emails = []
        for _ in range(count):
            self.seq += 1
            emails.append(f"counsel{self.seq}@malaysia-firm.example")
        if existing:
            # Also re-include one existing PII value to verify token reuse
            emails.append(next(iter(existing.values())))
        text = "Notice to " + ", ".join(emails)
        masked, summary = vault.scrub(text)
        assert summary.redaction_count == len(set(emails))
        assert vault.rehydrate(masked) == text

        # Empty call must report 0 redactions (not cumulative total)
        _, empty_sum = vault.scrub("")
        assert empty_sum.redaction_count == 0
        self.store.merge_session("t-pii", sid, vault.token_map)
        loaded = self.store.load_session("t-pii", sid)
        assert loaded is not None
        assert set(vault.token_map.items()).issubset(loaded.items())

    @rule()
    def force_double_digit_legacy_tokens(self) -> None:
        vault = ReversiblePIIVault(token_style="legacy")
        emails = [f"user{i}@double-digit.example" for i in range(1, 14)]
        text = "Contacts: " + " | ".join(emails)
        masked, summary = vault.scrub(text)
        assert summary.redaction_count == 13
        assert "<EMAIL_1>" in masked and "<EMAIL_12>" in masked
        assert vault.rehydrate(masked) == text


PIISessionStoreStateMachine.TestCase.settings = _FAST_SM_SETTINGS
TestPIISessionStoreMachine = PIISessionStoreStateMachine.TestCase


# --- 4. ObligationAutomaton stateful workflow machine ---


class ObligationAutomatonStateMachine(RuleBasedStateMachine):
    """Stateful Mealy transition, CAS version monotonicity, and receipt-chain verification."""

    @initialize()
    def init_obligations(self) -> None:
        self.store = ObligationStore()
        rec = compile_obligations(
            document_id="SM-OBL",
            territory="W.P. Kuala Lumpur",
            ledger_id="L-SM",
            tenant_id="t-obl",
            include_all_12=True,
        )
        self.store.save_ledger(rec)
        self.version = 1
        self.seq = 0
        self.now = datetime(2026, 9, 1, 9, 0, tzinfo=MYT_TZ)

    def _step(self, ev_type: str, **kw: Any) -> None:
        self.seq += 1
        self.now += timedelta(hours=2)
        ev = ObligationEvent(
            event_id=f"EV-{self.seq}",
            event_type=ev_type,  # type: ignore[arg-type]
            occurred_at=self.now,
            **kw,
        )
        updated, _ = self.store.apply_and_persist_event(
            "L-SM",
            ev,
            tenant_id="t-obl",
            expected_version=self.version,
            signer=_SHARED_SIGNER,
        )
        stale_raised = False
        try:
            self.store.apply_and_persist_event(
                "L-SM",
                ev,
                tenant_id="t-obl",
                expected_version=self.version,
                signer=_SHARED_SIGNER,
            )
        except ConcurrencyConflictError:
            stale_raised = True
        assert stale_raised is True
        self.version = updated.version
        assert updated.version == self.seq + 1
        assert verify_obligation_receipt_chain(updated, signer=_SHARED_SIGNER) is True
        # Independently forge signed receipt with wrong seq=99 (valid hash & sig, fails seq != idx check)
        import base64 as _b64

        r0 = updated.receipts[0]
        forged_hash = compute_receipt_chain_hash(
            seq=99,
            event_id=r0.event_id,
            event_type=r0.event_type,
            occurred_at=r0.occurred_at,
            prev_state_hash=r0.prev_state_hash,
            new_state_hash=r0.new_state_hash,
            prev_chain_hash=r0.prev_chain_hash,
            deltas=r0.deltas,
        )
        forged_sig = _b64.b64encode(
            _SHARED_SIGNER.sign(forged_hash.encode("ascii"))
        ).decode("ascii")
        bad_seq = updated.model_copy(
            update={
                "receipts": [
                    r0.model_copy(
                        update={
                            "seq": 99,
                            "chain_hash": forged_hash,
                            "signature_b64": forged_sig,
                        }
                    ),
                    *updated.receipts[1:],
                ],
                "chain_tip_hash": (
                    forged_hash
                    if len(updated.receipts) == 1
                    else updated.chain_tip_hash
                ),
            }
        )
        assert verify_obligation_receipt_chain(bad_seq, signer=_SHARED_SIGNER) is False
        bad_prev = updated.model_copy(
            update={
                "receipts": [
                    r0.model_copy(update={"prev_chain_hash": "f" * 64}),
                    *updated.receipts[1:],
                ]
            }
        )
        assert verify_obligation_receipt_chain(bad_prev, signer=_SHARED_SIGNER) is False

    @rule()
    def sign(self) -> None:
        self._step("CONTRACT_SIGNED")

    @rule()
    def incident(self) -> None:
        self._step("INCIDENT_DECLARED")

    @rule(hours=st.integers(min_value=1, max_value=48))
    def tick(self, hours: int) -> None:
        self.now += timedelta(hours=hours)
        self._step("CLOCK_TICK")

    @rule()
    def attest(self) -> None:
        self._step("EVIDENCE_ATTESTED", target_obligation_ids=["INCIDENT_BNM_1H"])

    @rule()
    def gazette(self) -> None:
        self._step(
            "GAZETTE_APPLIED",
            target_regimes=["ACT_709"],
            gazette_ref="P.U.(A) 999/2026",
        )


ObligationAutomatonStateMachine.TestCase.settings = _FAST_SM_SETTINGS
TestObligationAutomatonMachine = ObligationAutomatonStateMachine.TestCase


# --- 5. HIST-36 / HIST-48: Deal-Room multi-round history, cycles & legacy SQLite migration ---


class DealRoomHistoryAndRoundDiffStateMachine(RuleBasedStateMachine):
    """Tests SQLite WAL migration idempotence, cyclic history bounds & tenant isolation."""

    @initialize()
    def init_store(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "dr_sm.db"
        # Seed legacy schema without round_number / previous_packet_id first
        conn = sqlite3.connect(str(self.db_path))
        conn.execute(
            """
            CREATE TABLE deal_room_packets (
                tenant_id TEXT NOT NULL,
                packet_id TEXT NOT NULL,
                audit_session_id TEXT NOT NULL,
                as_of_date TEXT NOT NULL,
                overall_risk TEXT NOT NULL,
                is_coherent INTEGER NOT NULL,
                document_count INTEGER NOT NULL,
                conflict_count INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, packet_id)
            )
            """
        )
        conn.commit()
        conn.close()
        self.backend = SQLiteDealRoomBackend(self.db_path)
        self.store = DealRoomStore(backend=self.backend)
        self._mem_ledger = AttestationLedger(db_path=":memory:", signer=_SHARED_SIGNER)
        self._base_manifest = ComplianceAttestationManifest(
            manifest_id="MAN-DR-SM",
            document_id="PKT-SM",
            input_doc_sha256="0" * 64,
            as_of_date=date(2026, 9, 15),
            regimes=["ACT_709"],
            territorial_scope="All Malaysia",
            graph_state_hash="1" * 64,
            manifest_sha256="",
        )
        self._base_rec = self._mem_ledger.record(self._base_manifest)
        self.saved_ids: list[str] = []
        self.seq = 0

    def teardown(self) -> None:
        self._mem_ledger.close()
        self.backend.close()
        self._tmpdir.cleanup()

    @rule(tenant=st.sampled_from(["t-alpha", "t-beta"]), cyclic=st.booleans())
    def save_round(self, tenant: str, cyclic: bool) -> None:
        self.seq += 1
        pid = f"PKT-{self.seq}"
        prev_id = (
            pid
            if cyclic
            else (
                self.saved_ids[-1] if (self.saved_ids and tenant == "t-alpha") else None
            )
        )
        req = DealRoomVerifyRequest(
            packet_id=pid,
            as_of_date=date(2026, 9, 15),
            round_number=self.seq,
            previous_packet_id=prev_id,
            documents=[
                DealRoomDocumentInput(
                    doc_id="D1", doc_role="MSA", raw_text="Laws of Malaysia."
                ),
                DealRoomDocumentInput(
                    doc_id="D2", doc_role="DPA", raw_text="Notify within 24 hours."
                ),
            ],
        )
        rep = DealRoomCoherenceReport(
            packet_id=pid,
            as_of_date=date(2026, 9, 15),
            territorial_scope=TerritorialScope.ALL_MALAYSIA,
            regimes_evaluated=["ACT_709"],
            overall_risk=RiskSeverity.LOW,
            is_coherent=True,
            remediation_en="OK",
            remediation_bm="OK",
            pii_scrub_summary=PIIScrubSummary(
                original_length=10,
                masked_text="Laws of Malaysia.",
                redaction_count=0,
                scrub_latency_ms=0.0,
            ),
            audit_session_id=f"sess-{self.seq}",
            attestation_manifest=self._base_manifest,
            attestation_record=self._base_rec,
            telemetry=TelemetrySummary(
                prompt_tokens=0,
                completion_tokens=0,
                total_tokens=0,
                estimated_cost_usd=0.0,
                estimated_cost_myr=0.0,
                latency_ms=0.1,
                retry_count=0,
                is_verified_grounded=True,
            ),
        )
        self.store.save_packet(tenant_id=tenant, request=req, report=rep)
        if tenant == "t-alpha":
            self.saved_ids.append(pid)
        # Cross-tenant lookup must remain strictly None
        other = "t-beta" if tenant == "t-alpha" else "t-alpha"
        assert self.store.get_packet(pid, tenant_id=other) is None

    @invariant()
    def check_history_terminates_and_is_tenant_isolated(self) -> None:
        for pid in self.saved_ids[-5:]:
            hist = self.store.get_packet_history(pid, tenant_id="t-alpha", max_depth=8)
            assert len(hist) <= 8
            assert all(h.packet_id for h in hist)
            assert self.store.get_packet_history(pid, tenant_id="t-beta") == []


DealRoomHistoryAndRoundDiffStateMachine.TestCase.settings = _FAST_SM_SETTINGS
TestDealRoomHistoryMachine = DealRoomHistoryAndRoundDiffStateMachine.TestCase


# --- 6. HIST-46 / HIST-48: Multi-connection SQLite WAL hash-chain linearizability & synced caches ---


@settings(max_examples=12, suppress_health_check=[HealthCheck.too_slow])
@given(
    n_threads=st.integers(min_value=2, max_value=6),
    n_conns=st.integers(min_value=2, max_value=4),
)
def test_hist46_hist48_sqlite_wal_hash_chain_linearizability_and_cache_sync(
    n_threads: int, n_conns: int
) -> None:
    assert get_sqlite_path_lock(":memory:") is not get_sqlite_path_lock(":memory:")
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "att_lin.db"
        ledgers = [
            AttestationLedger(db_path=db_path, signer=_SHARED_SIGNER)
            for _ in range(n_conns)
        ]
        try:

            def _worker(idx: int) -> None:
                led = ledgers[idx % n_conns]
                mid = "MAN-DUP" if idx == 0 else f"MAN-UNIQ-{idx}"
                m = ComplianceAttestationManifest(
                    manifest_id=mid,
                    document_id=f"DOC-{idx}",
                    input_doc_sha256="a" * 64,
                    as_of_date=date(2026, 9, 15),
                    regimes=["ACT_709"],
                    territorial_scope="All Malaysia",
                    graph_state_hash="b" * 64,
                    manifest_sha256="",
                )
                led.record(m)

            with ThreadPoolExecutor(max_workers=n_threads) as pool:
                list(pool.map(_worker, range(n_threads)))

            recs = ledgers[0].list_records()
            assert len(recs) == n_threads
            seqs = []
            for r in recs:
                pair = ledgers[0].get_with_seq(r.manifest_id)
                assert pair is not None
                seqs.append(pair[0])
            assert sorted(seqs) == list(range(1, n_threads + 1))
            ver = ledgers[0].verify(manifest_id=recs[-1].manifest_id)
            assert ver.verified is True and ver.ledger_chain_valid is True
        finally:
            for led in ledgers:
                led.close()

    # HIST-48: _SyncedComplianceCache clears both outer dict and default_clause_cache; TelemetryRegistry stays bounded
    default_clause_cache.set("k1", {"ok": True})
    synced = _SyncedComplianceCache()
    synced["outer"] = {"x": 1}  # type: ignore[assignment]
    synced.clear()
    assert len(synced) == 0 and default_clause_cache.get("k1") is None

    reg = TelemetryRegistry(maxlen=5)
    for i in range(10):
        reg.record_span(
            ComplianceSpanRecord(
                span_id=f"SP-{i}",
                document_id="D",
                reference_date="2026-09-15",
                active_statute_count=1,
                telemetry=TelemetrySummary(
                    prompt_tokens=0,
                    completion_tokens=0,
                    total_tokens=0,
                    estimated_cost_usd=0.0,
                    estimated_cost_myr=0.0,
                    latency_ms=0.1,
                    retry_count=0,
                    is_verified_grounded=True,
                ),
                timestamp_epoch=float(i + 1),
            )
        )
    assert len(reg.list_spans()) <= 5
