"""Zero-token Sub-Processor SLA Cascade Verifier & Multi-Regulator Incident Timeline Playbook."""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Iterable
from datetime import UTC, date, datetime, timedelta, timezone, tzinfo
from typing import TYPE_CHECKING, Any, NamedTuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from lexgraph_lah.core import rules as _rl
from lexgraph_lah.core.clock import today
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver, normalize_regimes
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.clause_facts import read_clause, read_incident_notice
from lexgraph_lah.ingestion.clause_patterns import TELLS_REGULATOR_ONLY_RE
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.middleware.pii_scrubber import scrub_malaysian_pii
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    default_attestation_ledger,
)
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import (
    ComplianceSpanRecord,
    measure_latency_ms,
    telemetry_registry,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

PARTY_ROLE_DEFAULT_REGIMES: dict[_d.PartyRole, list[str]] = {
    "DATA_USER_CONTROLLER": ["ACT_709"],
    "NCII_ENTITY": ["ACT_854", "ACT_709"],
    "BNM_FINANCIAL_INSTITUTION": ["BNM_RMIT", "ACT_854", "ACT_709"],
    "PUBLIC_SECTOR_AGENCY_ACT_864": ["ACT_864", "ACT_854", "ACT_709"],
}
_BUSINESS_DAYS_RE = re.compile(
    r"\b(?:business|working)\s+days?\b|\bhari\s+bekerja\b", re.IGNORECASE
)
# Deadlines in the same table that have nothing to do with incidents.
_NOT_INCIDENT_NOTICES = {
    "stamp_duty_payment_max_days",
    "myinvois_cancellation_rejection_max_hours",
}
_HR_UNITS = {"hour", "hours", "jam"}
_DAY_UNITS = {"day", "days", "hari"}


def get_kuala_lumpur_tz() -> tzinfo:
    """Returns `Asia/Kuala_Lumpur` ZoneInfo with deterministic UTC+08:00 fallback when tzdata is absent."""
    try:
        return ZoneInfo("Asia/Kuala_Lumpur")
    except ZoneInfoNotFoundError:
        return timezone(timedelta(hours=8), name="Asia/Kuala_Lumpur")


def _parse_discovery_timestamp(raw_ts: str) -> tuple[datetime, datetime]:
    c = raw_ts.strip()
    dt = datetime.fromisoformat(c[:-1] + "+00:00" if c.endswith("Z") else c)
    kl = get_kuala_lumpur_tz()
    myt = dt.replace(tzinfo=kl) if dt.tzinfo is None else dt.astimezone(kl)
    return myt.astimezone(UTC), myt


class VendorWindows(NamedTuple):
    """How long a contract gives the vendor to report an incident."""

    notice_hours: float | None = None  # the slowest of its clauses
    report_days: float | None = None
    business_days: bool = False
    refused: bool = False  # a clause lets the vendor stay silent, or sets no deadline
    clause_id: str = ""
    quote: str = ""


def vendor_windows(clauses: Iterable[_d.ContractClauseNode]) -> VendorWindows:
    """Reads the incident-notice terms of a contract from its clauses."""
    clauses = list(clauses)
    # A single clause was handed in for this check; a whole contract has many others.
    read = read_incident_notice if len(clauses) == 1 else read_clause
    found = VendorWindows()
    for clause in clauses:
        facts = read(clause.text)
        if refusal := facts.get("incident_notice_refused"):
            found = found._replace(
                refused=True,
                clause_id=found.clause_id or clause.clause_id,
                quote=found.quote or refusal.quote,
            )
        notice = facts.get("incident_notice_max_hours")
        if notice and not TELLS_REGULATOR_ONLY_RE.search(notice.quote):
            hours = float(notice.value)
            if found.notice_hours is None or hours > found.notice_hours:
                found = found._replace(
                    notice_hours=hours,
                    business_days=bool(_BUSINESS_DAYS_RE.search(notice.quote)),
                    clause_id=clause.clause_id,
                    quote=notice.quote,
                )
        if report := facts.get("full_report_max_days"):
            days = max(float(report.value), found.report_days or 0.0)
            found = found._replace(report_days=days)
    return found


def _fmt_h(h: float, bm: bool = False) -> str:
    if h < 1.0:
        return (
            f"{round(h * 60.0)} minit"
            if bm
            else f"{round(h * 60.0)} minutes ({h:g} hours)"
        )
    if bm:
        return f"{int(h)} jam" if h.is_integer() else f"{h:g} jam"
    return (
        (f"{int(h)} hour" if int(h) == 1 else f"{int(h)} hours")
        if h.is_integer()
        else f"{h:g} hours"
    )


def _ob_hours(ob: _d.RecipientNoticeObligation) -> float | None:
    if not isinstance(ob.threshold_value, (int, float)) or isinstance(
        ob.threshold_value, bool
    ):
        return None
    v, u = float(ob.threshold_value), ob.unit.strip().lower()
    return v if u in _HR_UNITS else (v * 24.0 if u in _DAY_UNITS else None)


def incident_deadlines(
    envelope: _d.CompositeDeonticEnvelope,
) -> dict[str, tuple[float, str]]:
    """The shortest time each regime gives to report an incident, with the rule's node id."""
    found: dict[str, tuple[float, str]] = {}
    for ob in envelope.recipient_obligations.values():
        hours = _ob_hours(ob)
        if hours is None or ob.metric_key in _NOT_INCIDENT_NOTICES:
            continue
        if ob.regime_id not in found or hours < found[ob.regime_id][0]:
            found[ob.regime_id] = (hours, ob.node_id)
    return found


def _missing_deadline_redlines(
    envelope: _d.CompositeDeonticEnvelope, *, refused: bool
) -> tuple[str, str]:
    """What to add to a contract that sets no deadline for reporting incidents."""
    strictest = min(
        (
            (h, ob)
            for ob in envelope.recipient_obligations.values()
            if ob.metric_key not in _NOT_INCIDENT_NOTICES
            and (h := _ob_hours(ob)) is not None
        ),
        key=lambda i: i[0],
        default=None,
    )
    if strictest is None:
        return "", ""
    hours, ob = strictest
    within = round((0.5 if hours <= 2.0 else 0.75) * hours, 2)
    return (
        (
            "The contract lets the vendor stay silent about incidents"
            if refused
            else "The contract sets no deadline for reporting incidents"
        )
        + f", but {ob.recipient} must be told within {_fmt_h(hours)} ({ob.citation}). Add: Sub-Processor shall notify Client of any suspected or confirmed security, personal data, or cyber incident within {_fmt_h(within)} of detection.",
        (
            "Kontrak membenarkan vendor berdiam diri tentang insiden"
            if refused
            else "Kontrak tidak menetapkan had masa untuk melaporkan insiden"
        )
        + f", tetapi {ob.recipient} mesti dimaklumkan dalam tempoh {_fmt_h(hours, True)} ({ob.citation}). Tambah: Sub-Pemproses hendaklah memaklumkan Pelanggan mengenai sebarang insiden keselamatan siber atau pelanggaran data peribadi dalam tempoh {_fmt_h(within, True)} selepas pengesanan.",
    )


def _bilingual_redlines(
    checks: list[_d.SLACascadeCheckItem], role: _d.PartyRole
) -> tuple[str, str]:
    br = [c for c in checks if c.status == "SLA_CASCADE_BREACH"]
    if not br:
        return (
            "No SLA cascade redline required — vendor notification timeline preserves a >= 25% regulatory triage buffer.",
            "Tiada pindaan SLA diperlukan — tempoh notis vendor mengekalkan penampan triaj >= 25%.",
        )
    st = min(checks, key=lambda c: c.regulator_deadline_hours)
    rh = st.recommended_max_vendor_hours
    rs = ", ".join(
        f"{b.recipient} ({_fmt_h(b.regulator_deadline_hours)} via {b.citation})"
        for b in sorted(br, key=lambda x: x.regulator_deadline_hours)
    )
    return (
        f"Sub-Processor Incident Notification SLA ({role}): Sub-Processor shall notify Client of any suspected or confirmed security, personal data, or cyber incident within {_fmt_h(rh)} of detection (preserving at least a 25% operational triage buffer prior to downstream regulatory deadlines: {rs}).",
        f"SLA Pemberitahuan Insiden Sub-Pemproses ({role}): Sub-Pemproses hendaklah memaklumkan Pelanggan mengenai sebarang insiden keselamatan siber atau pelanggaran data peribadi dalam tempoh {_fmt_h(rh, True)} selepas pengesanan bagi mengekalkan penampan triaj sekurang-kurangnya 25% sebelum had masa berkanun ({st.citation}).",
    )


def _scope_enum(val: _d.TerritorialScope | str | None) -> _d.TerritorialScope:
    return (
        val
        if isinstance(val, _d.TerritorialScope)
        else (_d.TerritorialScope(val) if val else _d.TerritorialScope.ALL_MALAYSIA)
    )


def verify_sla_cascade(
    *,
    party_role: _d.PartyRole = "DATA_USER_CONTROLLER",
    contract_text: str | None = None,
    clauses: list[str] | None = None,
    document_id: str = "SLA-CASCADE-001",
    as_of_date: date | None = None,
    regimes: list[str] | None = None,
    territorial_scope: _d.TerritorialScope | str | None = None,
    store: TemporalGraphStore | None = None,
    record_telemetry: bool = True,
) -> _d.SLACascadeReport:
    """Zero-token upstream-vs-downstream SLA Cascade Verifier comparing vendor windows against DeonticEnvelope."""
    gs = store or get_default_temporal_store()
    eff_d = as_of_date or today()
    eff_r = (
        normalize_regimes(regimes)
        if regimes
        else list(PARTY_ROLE_DEFAULT_REGIMES[party_role])
    )
    sc = _scope_enum(territorial_scope)
    raw = "\n".join(
        x
        for x in [
            contract_text or "",
            *(c.strip() for c in (clauses or []) if c.strip()),
        ]
        if x
    ).strip()
    with measure_latency_ms() as el:
        pii = scrub_malaysian_pii(raw)
        stxt = pii.masked_text
        ast_g, _ = build_contract_ast(
            document_id=document_id,
            raw_text=stxt or "[EMPTY_CONTRACT]",
            token_style="vault",
        )
        env = DeonticEnvelopeResolver(gs).resolve(
            regimes=eff_r, as_of_date=eff_d, territorial_scope=sc
        )
        vendor = vendor_windows(ast_g.clauses) if stxt.strip() else VendorWindows()
        eh, ed = vendor.notice_hours, vendor.report_days
        checks: list[_d.SLACascadeCheckItem] = []
        if eh is not None:
            for ob in sorted(
                env.recipient_obligations.values(),
                key=lambda i: (_ob_hours(i) or 1e9, i.recipient),
            ):
                rh = _ob_hours(ob)
                if rh is None or ob.metric_key in _NOT_INCIDENT_NOTICES:
                    continue
                vh = (
                    ed * 24.0
                    if ob.notice_stage == "FULL_REPORT" and ed is not None
                    else eh
                )
                slack, deficit = round(rh - vh, 4), round(max(0.0, vh - rh), 4)
                ratio = round(slack / rh, 4) if rh > 0 else 0.0
                st, rsn, sev = (
                    (
                        "SLA_CASCADE_BREACH",
                        "IMPOSSIBLE_TIMELINE",
                        _d.RiskSeverity.CRITICAL,
                    )
                    if vh >= rh
                    else (
                        (
                            "SLA_CASCADE_BREACH",
                            "INSUFFICIENT_TRIAGE_BUFFER",
                            _d.RiskSeverity.HIGH,
                        )
                        if ratio < 0.25
                        else ("COMPLIANT", "NONE", _d.RiskSeverity.LOW)
                    )
                )
                checks.append(
                    _d.SLACascadeCheckItem(
                        recipient=ob.recipient,
                        notice_stage=ob.notice_stage,
                        regime_id=ob.regime_id,
                        citation=ob.citation,
                        node_id=ob.node_id,
                        vendor_notice_hours=vh,
                        regulator_deadline_hours=rh,
                        slack_hours=slack,
                        deficit_hours=deficit,
                        triage_buffer_ratio=ratio,
                        min_required_buffer_hours=round(0.25 * rh, 4),
                        recommended_max_vendor_hours=round(
                            (0.5 if rh <= 2.0 else 0.75) * rh, 2
                        ),
                        status=st,  # type: ignore[arg-type]
                        breach_reason=rsn,  # type: ignore[arg-type]
                        severity=sev,
                        clause_id=vendor.clause_id,
                        clause_excerpt=vendor.quote[:240],
                    )
                )
        breach = any(c.status == "SLA_CASCADE_BREACH" for c in checks)
        if vendor.refused or (stxt.strip() and eh is None):
            # Without a deadline, the client cannot count on meeting its own.
            breach = breach or vendor.refused
            risk = _d.RiskSeverity.HIGH if breach else _d.RiskSeverity.MEDIUM
            ren, rbm = _missing_deadline_redlines(env, refused=vendor.refused)
        else:
            risk = (
                max(checks, key=lambda c: _rl.SEVERITY_RANK[c.severity]).severity
                if checks
                else _d.RiskSeverity.LOW
            )
            ren, rbm = _bilingual_redlines(checks, party_role)
    tid = f"sla-{uuid.uuid4().hex[:8]}"
    tel = compute_telemetry_summary(0, 0, el[0], 0, True, trace_id=tid)
    if record_telemetry:
        telemetry_registry.record_span(
            ComplianceSpanRecord(
                span_id=tid,
                document_id=document_id,
                reference_date=eff_d.isoformat(),
                active_statute_count=len(env.active_node_ids),
                telemetry=tel,
                timestamp_epoch=time.time(),
                extra_attributes={
                    "sla_cascade.party_role": party_role,
                    "sla_cascade.breach_detected": breach,
                },
            )
        )
    return _d.SLACascadeReport(
        document_id=document_id,
        party_role=party_role,
        as_of_date=eff_d,
        territorial_scope=sc,
        regimes=eff_r,
        extracted_vendor_notice_hours=eh,
        is_business_days_window=vendor.business_days,
        cascade_breach_detected=breach,
        overall_risk=risk,
        checks=checks,
        recommended_redline_en=ren,
        recommended_redline_bm=rbm,
        pii_scrub=pii,
        telemetry=tel,
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
    )


def compile_incident_playbook(
    req: _d.IncidentPlaybookRequest,
    *,
    store: TemporalGraphStore | None = None,
    ledger: AttestationLedger | None = None,
    tenant_id: str = "default-tenant",
) -> _d.IncidentPlaybookResponse:
    """Zero-token Multi-Regulator Incident Playbook Simulator with Act 388 s. 54 deadline calculation."""
    gs, kl = store or get_default_temporal_store(), get_kuala_lumpur_tz()
    disc_u, disc_m = _parse_discovery_timestamp(req.discovery_timestamp)
    eff_d = req.as_of_date or disc_m.date()
    eff_r = (
        normalize_regimes(req.triggered_regimes)
        if req.triggered_regimes
        else list(PARTY_ROLE_DEFAULT_REGIMES[req.party_role])
    )
    with measure_latency_ms() as el:
        env = DeonticEnvelopeResolver(gs).resolve(
            regimes=eff_r, as_of_date=eff_d, territorial_scope=req.territorial_scope
        )
        a388_sp = _rl.span_ids_for(gs, ["ACT-388-SEC-54-V1"])
        raw_ms: list[tuple[float, _d.IncidentTimelineMilestone]] = []
        for ob in env.recipient_obligations.values():
            if not isinstance(ob.threshold_value, (int, float)) or isinstance(
                ob.threshold_value, bool
            ):
                continue
            val, u = float(ob.threshold_value), ob.unit.strip().lower()
            if u not in (_HR_UNITS | _DAY_UNITS):
                continue
            sids = _rl.span_ids_for(gs, [ob.node_id])
            if u in _DAY_UNITS:
                rt, adj = _rl.roll_act_388_s54(disc_m.date(), round(val))
                dm = datetime(
                    adj.year,
                    adj.month,
                    adj.day,
                    disc_m.hour,
                    disc_m.minute,
                    disc_m.second,
                    tzinfo=kl,
                )
                du = dm.astimezone(UTC)
                hd, s54 = round((du - disc_u).total_seconds() / 3600.0, 2), True
                meta: dict[str, Any] | None = {
                    "statute": "Interpretation Acts 1948 and 1967 [Act 388] s. 54",
                    "node_id": "ACT-388-SEC-54-V1",
                    "discovery_day_excluded": disc_m.date().isoformat(),
                    "unadjusted_expiry_date": rt.isoformat(),
                    "effective_expiry_date": adj.isoformat(),
                    "rolled_from_weekly_holiday": rt != adj,
                }
                sids = list(dict.fromkeys([*sids, *a388_sp]))
            else:
                du = disc_u + timedelta(hours=val)
                dm, hd, s54, meta = du.astimezone(kl), round(val, 2), False, None
            raw_ms.append(
                (
                    hd,
                    _d.IncidentTimelineMilestone(
                        milestone_order=0,
                        recipient=ob.recipient,
                        notice_stage=ob.notice_stage,
                        regime_id=ob.regime_id,
                        node_id=ob.node_id,
                        citation=ob.citation,
                        statutory_window_value=val,
                        statutory_window_unit=ob.unit or ("days" if s54 else "hours"),
                        deadline_utc=du.isoformat(),
                        deadline_myt=dm.isoformat(),
                        hours_from_discovery=hd,
                        act_388_s54_applied=s54,
                        act_388_s54_metadata=meta,
                        description=ob.description,
                        source_span_ids=sids,
                    ),
                )
            )
        raw_ms.sort(key=lambda i: (i[0], i[1].recipient))
        ms = [
            m.model_copy(update={"milestone_order": idx})
            for idx, (_, m) in enumerate(raw_ms, start=1)
        ]
        casc = (
            verify_sla_cascade(
                party_role=req.party_role,
                contract_text=req.contract_text,
                clauses=req.clauses,
                document_id=req.document_id,
                as_of_date=eff_d,
                regimes=eff_r,
                territorial_scope=req.territorial_scope,
                store=gs,
                record_telemetry=False,
            )
            if (req.contract_text or req.clauses)
            else None
        )
        warns = (
            [c for c in casc.checks if c.status == "SLA_CASCADE_BREACH"] if casc else []
        )
    in_sha = _rl.sha256_hex(
        _rl.canonical_json(
            {
                "document_id": req.document_id,
                "discovery_timestamp_utc": disc_u.isoformat(),
                "party_role": req.party_role,
                "triggered_regimes": eff_r,
                "contract_text_sha256": _rl.sha256_hex(
                    (req.contract_text or "") + "\n" + "\n".join(req.clauses or [])
                ),
            }
        )
    )
    all_sp = sorted(
        {s for m in ms for s in m.source_span_ids}
        | set(_rl.span_ids_for(gs, env.active_node_ids))
    )
    man, tel, att = _rl.record_zero_token_attestation(
        ledger=ledger or default_attestation_ledger,
        store=gs,
        document_id=req.document_id,
        input_doc_sha256=in_sha,
        graph_state_hash=_rl.compute_envelope_state_hash(env, eff_d),
        as_of_date=eff_d,
        regimes=eff_r,
        territorial_scope=req.territorial_scope.value,
        latency_ms=el[0],
        citation_span_ids=all_sp,
        tenant_id=tenant_id,
        trace_prefix="play",
        active_statute_count=len(env.active_node_ids),
        extra_attributes={
            "incident_playbook.party_role": req.party_role,
            "incident_playbook.milestone_count": len(ms),
            "incident_playbook.cascade_warnings": len(warns),
        },
    )
    return _d.IncidentPlaybookResponse(
        document_id=req.document_id,
        party_role=req.party_role,
        discovery_timestamp_utc=disc_u.isoformat(),
        discovery_timestamp_myt=disc_m.isoformat(),
        as_of_date=eff_d,
        territorial_scope=req.territorial_scope,
        triggered_regimes=eff_r,
        milestones=ms,
        sla_cascade_report=casc,
        sla_cascade_warnings=warns,
        recommended_redline_en=casc.recommended_redline_en if casc else "",
        recommended_redline_bm=casc.recommended_redline_bm if casc else "",
        attestation_manifest=man,
        attestation_record=att,
        telemetry=tel,
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
    )
