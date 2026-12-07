"""Zero-Token Multi-Round Deal-Room Convergence & Cross-Document Evasion Solver."""

from __future__ import annotations

import uuid
from datetime import date
from typing import Any

from lexgraph_lah.deal_room.concession_margins import compute_concession_margins
from lexgraph_lah.deal_room.round_diff_delta_helpers import scan_round_view
from lexgraph_lah.deal_room.round_diff_deltas import build_clause_deltas
from lexgraph_lah.deal_room.round_diff_evasion import detect_evasion_witnesses
from lexgraph_lah.deal_room.round_diff_io import RoundSource, load_round_input
from lexgraph_lah.deal_room.round_diff_models import (
    DealRoomRoundDiffReport,
    EvasionWitness,
)
from lexgraph_lah.deal_room.round_diff_report import (
    finalize_round_diff_report,
    score_round_convergence,
)
from lexgraph_lah.deal_room.signoff_gate import SignOffMatrixResolver
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver, normalize_regimes
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    default_pii_session_store,
)
from lexgraph_lah.schemas.domain import DealRoomDocRole, TerritorialScope
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    default_attestation_ledger,
)
from lexgraph_lah.telemetry.tracer import measure_latency_ms

_DEFAULT_REGIMES = (
    "ACT_709",
    "ACT_854",
    "BNM_RMIT",
    "ACT_777_BO",
    "CYBERCRIMES_BILL_2026",
    "ACT_53",
)


class DealRoomRoundDiffSolver:
    """Deterministic zero-token solver comparing Round t-1 vs Round t deal packets."""

    def __init__(
        self,
        *,
        store: TemporalGraphStore | None = None,
        ledger: AttestationLedger | None = None,
        pii_store: EncryptedPIISessionStore | None = None,
        playbook_store: Any = None,
    ) -> None:
        self._store = store
        self._ledger = ledger
        self._pii_store = pii_store
        self._playbook = playbook_store

    def diff(
        self,
        baseline: RoundSource,
        incoming: RoundSource,
        *,
        as_of_date: date | None = None,
        territory: TerritorialScope = TerritorialScope.ALL_MALAYSIA,
        regimes: list[str] | None = None,
        tenant_id: str = "default-tenant",
        audit_session_id: str | None = None,
        tenant_playbook: Any = None,
        baseline_label: str = "ROUND-1",
        incoming_label: str = "ROUND-2",
        role_overrides: dict[str, DealRoomDocRole] | None = None,
        record_telemetry: bool = True,
        ablate_precedence_dag: bool = False,
    ) -> DealRoomRoundDiffReport:
        gs = self._store or get_default_temporal_store()
        att_ledger = self._ledger or default_attestation_ledger
        pii_st = self._pii_store or default_pii_session_store
        pb = tenant_playbook if tenant_playbook is not None else self._playbook
        eff_date = as_of_date or date.today()
        eff_regs = normalize_regimes(regimes or list(_DEFAULT_REGIMES))
        sess_id = audit_session_id or f"rdiff-{uuid.uuid4().hex[:10]}"

        with measure_latency_ms() as elapsed:
            env = DeonticEnvelopeResolver(gs).resolve(
                regimes=eff_regs, as_of_date=eff_date, territorial_scope=territory
            )
            base_v, inc_v = (
                load_round_input(
                    src,
                    packet_label=lbl,
                    as_of_date=eff_date,
                    territory=territory,
                    regimes=eff_regs,
                    tenant_id=tenant_id,
                    session_id=sess_id,
                    store=gs,
                    pii_store=pii_st,
                    role_overrides=role_overrides,
                )
                for src, lbl in ((baseline, baseline_label), (incoming, incoming_label))
            )
            b_br, _, _ = scan_round_view(base_v, env, eff_date, gs, eff_regs)
            i_br, inc_by_key, advs = scan_round_view(inc_v, env, eff_date, gs, eff_regs)
            witnesses: list[EvasionWitness] = []
            w_by_dc: dict[tuple[str, str], EvasionWitness] = {}
            if not ablate_precedence_dag:
                witnesses, w_by_dc = detect_evasion_witnesses(
                    base_v, inc_v, b_br, i_br, inc_by_key
                )
            deltas = build_clause_deltas(
                base_v,
                inc_v,
                b_br,
                i_br,
                w_by_dc,
                playbook=pb,
                tenant_id=tenant_id,
                regimes=eff_regs,
                territory=territory,
            )
            margins = compute_concession_margins(
                base_v, inc_v, envelope=env, regimes=eff_regs
            )
            inc_cf = (
                list(inc_v.coherence_report.conflicts) if inc_v.coherence_report else []
            )
            signoff = SignOffMatrixResolver().resolve(
                deltas=deltas,
                evasion_witnesses=witnesses,
                advisories=advs,
                concession_margins=margins,
                incoming_conflicts=inc_cf,
            )
            counts, score = score_round_convergence(
                deltas, sum(len(v) for v in b_br.values()), len(inc_cf)
            )

        return finalize_round_diff_report(
            base_v=base_v,
            inc_v=inc_v,
            eff_date=eff_date,
            territory=territory,
            eff_regimes=eff_regs,
            sess_id=sess_id,
            tenant_id=tenant_id,
            env=env,
            elapsed_ms=elapsed[0],
            deltas=deltas,
            witnesses=witnesses,
            advisories=advs,
            signoff=signoff,
            margins=margins,
            inc_conflicts=inc_cf,
            counts=counts,
            conv_score=score,
            att_ledger=att_ledger,
            record_telemetry=record_telemetry,
        )


def diff_deal_room_rounds(
    baseline: RoundSource, incoming: RoundSource, **kwargs: Any
) -> DealRoomRoundDiffReport:
    return DealRoomRoundDiffSolver().diff(baseline, incoming, **kwargs)
