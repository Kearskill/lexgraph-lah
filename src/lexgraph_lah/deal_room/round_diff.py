"""Zero-Token Multi-Round Deal-Room Convergence & Cross-Document Evasion Solver."""

from __future__ import annotations

import uuid
from datetime import date
from typing import Any

from lexgraph_lah.compliance.sectors import applicable_regimes
from lexgraph_lah.core.clock import today
from lexgraph_lah.deal_room.concession_margins import compute_concession_margins
from lexgraph_lah.deal_room.round_diff_delta_helpers import scan_round_view
from lexgraph_lah.deal_room.round_diff_deltas import build_clause_deltas
from lexgraph_lah.deal_room.round_diff_evasion import detect_evasion_witnesses
from lexgraph_lah.deal_room.round_diff_io import RoundSource, load_round_input
from lexgraph_lah.deal_room.round_diff_models import (
    DealRoomRoundDiffReport,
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
    "ACT_563",
    "ACT_889",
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
        self._store, self._ledger, self._pii_store, self._playbook = (
            store,
            ledger,
            pii_store,
            playbook_store,
        )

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
        gs, att_l = (
            self._store or get_default_temporal_store(),
            self._ledger or default_attestation_ledger,
        )
        pii_st, pb = (
            self._pii_store or default_pii_session_store,
            (tenant_playbook if tenant_playbook is not None else self._playbook),
        )
        eff_d = as_of_date or today()
        chosen = normalize_regimes(regimes) if regimes else None
        sess = audit_session_id or f"rdiff-{uuid.uuid4().hex[:10]}"
        with measure_latency_ms() as el:
            base_v, inc_v = (
                load_round_input(
                    s,
                    packet_label=lbl,
                    as_of_date=eff_d,
                    territory=territory,
                    regimes=chosen,
                    tenant_id=tenant_id,
                    session_id=sess,
                    store=gs,
                    pii_store=pii_st,
                    role_overrides=role_overrides,
                )
                for s, lbl in ((baseline, baseline_label), (incoming, incoming_label))
            )
            eff_r = chosen or applicable_regimes(
                "\n".join(
                    s.scrubbed_text for v in (base_v, inc_v) for s in v.snapshots
                ),
                _DEFAULT_REGIMES,
            )
            env = DeonticEnvelopeResolver(gs).resolve(
                regimes=eff_r, as_of_date=eff_d, territorial_scope=territory
            )
            b_br, _, _ = scan_round_view(base_v, env, eff_d, gs)
            i_br, inc_by_k, advs = scan_round_view(inc_v, env, eff_d, gs)
            wits, w_dc = (
                ([], {})
                if ablate_precedence_dag
                else detect_evasion_witnesses(base_v, inc_v, b_br, i_br, inc_by_k)
            )
            deltas = build_clause_deltas(
                base_v,
                inc_v,
                b_br,
                i_br,
                w_dc,
                playbook=pb,
                tenant_id=tenant_id,
                regimes=eff_r,
                territory=territory,
            )
            margins = compute_concession_margins(
                base_v, inc_v, envelope=env, regimes=eff_r
            )
            inc_cf = (
                list(inc_v.coherence_report.conflicts) if inc_v.coherence_report else []
            )
            signoff = SignOffMatrixResolver().resolve(
                deltas=deltas,
                evasion_witnesses=wits,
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
            eff_date=eff_d,
            territory=territory,
            eff_regimes=eff_r,
            sess_id=sess,
            tenant_id=tenant_id,
            env=env,
            elapsed_ms=el[0],
            deltas=deltas,
            witnesses=wits,
            advisories=advs,
            signoff=signoff,
            margins=margins,
            inc_conflicts=inc_cf,
            counts=counts,
            conv_score=score,
            att_ledger=att_l,
            record_telemetry=record_telemetry,
        )


def diff_deal_room_rounds(
    baseline: RoundSource, incoming: RoundSource, **kwargs: Any
) -> DealRoomRoundDiffReport:
    return DealRoomRoundDiffSolver().diff(baseline, incoming, **kwargs)
