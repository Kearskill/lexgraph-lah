"""Tenant-isolated 3-tier counsel precedent playbook backed by statutory floor checks."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Callable, Collection
from datetime import UTC, date, datetime
from itertools import chain
from pathlib import Path
from typing import Any, NamedTuple, Protocol, TypeGuard

from lexgraph_lah.compliance.clause_checks import clause_issues
from lexgraph_lah.compliance.clause_rules import RULES
from lexgraph_lah.compliance.fiscal_aige_scanner import ClauseText, business_breaches
from lexgraph_lah.config import settings
from lexgraph_lah.core.clock import today
from lexgraph_lah.core.rules import citations_known, has_any, parse_dsl_rows
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver, normalize_regimes
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.hitl.review_store import HITLReviewLedger, default_hitl_review_ledger
from lexgraph_lah.ingestion.business_patterns import TOPICS
from lexgraph_lah.ingestion.clause_facts import read_clause, read_incident_notice
from lexgraph_lah.ingestion.contract_ast import extract_clause_metrics
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    compute_manifest_sha256,
    default_attestation_ledger,
)
from lexgraph_lah.storage.sql import SQLAdapter, SQLModelBackend

_WEEKLY_HOURS_RE = re.compile(
    r"(?<![\d.])(\d{1,4}(?:\.\d{1,2})?)[-\s]*(hours?|hrs?|jam)\s*(?:per\s+week|weekly|a\s+week|seminggu)",
    re.IGNORECASE,
)
_UNSORTED = "general_commercial_clause"
_NOTICE_METRICS = frozenset(
    {
        "incident_notice_max_hours",
        "incident_notice_refused",
        "full_report_max_days",
        "subject_notice_max_days",
        "subject_notice_refused",
    }
)
# Positions on these clauses are read as incident notices even if they do not say so.
_NOTICE_ARCHETYPES = frozenset(
    {
        "pdpa_breach_notification",
        "ncii_cyber_incident_notice",
        "bnm_rmit_incident_and_outsourcing",
    }
)
# The data-protection problems that a position on each kind of clause deals with.
_DEALS_WITH: dict[str, frozenset[str]] = {
    "pdpa_breach_notification": _NOTICE_METRICS,
    "ncii_cyber_incident_notice": _NOTICE_METRICS,
    "bnm_rmit_incident_and_outsourcing": _NOTICE_METRICS | {"regulator_audit_access"},
    "data_incident_liability": frozenset({"processor_direct_liability"}),
    "personal_data_security": frozenset({"personal_data_unencrypted"}),
    "personal_data_disclosure": frozenset({"personal_data_disclosed_without_consent"}),
    "personal_data_retention": frozenset({"personal_data_kept_indefinitely"}),
    "data_protection_officer": frozenset({"dpo_refused"}),
    "cross_border_data_transfer": frozenset({"personal_data_sent_abroad_unprotected"}),
}
_DATA_METRICS = frozenset().union(*_DEALS_WITH.values())
# The laws behind each kind of business clause, and what such a clause is about even if
# it does not say so.
_LAWS_OF_KIND: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "gig_workers_act_872": (
        frozenset({"ACT_872"}),
        frozenset({"gig_context_present"}),
    ),
    "gov_procurement_act_882": (
        frozenset({"ACT_882"}),
        frozenset({"gov_procurement_context_present"}),
    ),
    "fiscal_myinvois_and_stamp_duty": (frozenset({"ACT_53", "ACT_378"}), frozenset()),
    "bnm_rmit_incident_and_outsourcing": (frozenset({"BNM_RMIT"}), frozenset()),
    "data_sharing_public_agency_s17": (
        frozenset({"ACT_864"}),
        frozenset({"public_sector_data_present"}),
    ),
}
_RULE_TITLED = {r.title: r for r in RULES}
_BOUND_OF = {
    "incident_notice_refused": "incident_notice_max_hours",
    "subject_notice_refused": "data_subject_breach_notice_max_days",
    "subject_notice_max_days": "data_subject_breach_notice_max_days",
}


_BLOCKING = frozenset({_d.RiskSeverity.HIGH, _d.RiskSeverity.CRITICAL})


class StatutoryFloorViolationError(ValueError):
    """Raised when a playbook promotion weakens a mandatory IN_FORCE statutory bound."""

    def __init__(
        self,
        message: str,
        *,
        metric_key: str,
        proposed_value: float | str | bool | None,
        statutory_floor_value: float | str | bool | None,
        dominating_regime: str,
        dominating_citation: str,
        dominating_node_id: str,
        waiver_requires_admin: bool = True,
    ) -> None:
        super().__init__(message)
        self.code, self.message = "STATUTORY_FLOOR_VIOLATION", message
        self.metric_key, self.proposed_value = metric_key, proposed_value
        self.statutory_floor_value = statutory_floor_value
        self.dominating_regime, self.dominating_citation = (
            dominating_regime,
            dominating_citation,
        )
        self.dominating_node_id, self.waiver_requires_admin = (
            dominating_node_id,
            waiver_requires_admin,
        )

    def to_detail_dict(self) -> dict[str, Any]:
        return {
            "error_code": self.code,
            "message": self.message,
            "metric_key": self.metric_key,
            "proposed_value": self.proposed_value,
            "statutory_floor_value": self.statutory_floor_value,
            "dominating_regime": self.dominating_regime,
            "dominating_citation": self.dominating_citation,
            "dominating_node_id": self.dominating_node_id,
            "waiver_requires_admin": self.waiver_requires_admin,
        }


def _sha256_hex(payload: Any) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode(
            "utf-8"
        )
    ).hexdigest()


_ARCHETYPE_DSL = """
gig_workers_act_872|ACT-872|gig_context_present|gig worker;pekerja gig;act 872
gov_procurement_act_882|ACT-882|gov_procurement_context_present|government procurement;perolehan kerajaan;procurement appeal tribunal;act 882
mosti_aige_ai_governance|MOSTI-AIGE|aige_ai_system_present|mosti;aige;ai governance;human-in-the-loop
fiscal_myinvois_and_stamp_duty|ACT-53;ACT-378|e_invoice_present;myinvois_consolidated_billing;stamp_duty_mentioned|myinvois;lhdn;stamp duty;act 53;act 378
bnm_rmit_incident_and_outsourcing|BNM-|bnm_crypto_key_owned_by_vendor;bnm_subcontractor_unrestricted|rmit;bnm;cryptographic key;outsourcing
ncii_cyber_incident_notice|ACT-854||ncii;nacsa;act 854;220/2024;cyber
data_sharing_public_agency_s17|ACT-864||act 864;data sharing act;akta perkongsian data;s. 17(1)
pdpa_breach_notification||incident_notice_max_hours;incident_notice_refused;full_report_max_days;subject_notice_max_days;subject_notice_refused|data breach;breach notice;breach notification;pelanggaran data;kebocoran data;insiden data;security incident;insiden keselamatan;s. 12b
data_incident_liability||processor_direct_liability|
personal_data_security||personal_data_unencrypted|
personal_data_disclosure||personal_data_disclosed_without_consent|
personal_data_retention||personal_data_kept_indefinitely|
data_protection_officer||dpo_refused|data protection officer;pegawai perlindungan data
cross_border_data_transfer||personal_data_sent_abroad_unprotected|cross-border transfer;cross-border data;rentas sempadan;transfer outside malaysia;s. 129
employment_working_hours_and_overtime|||working hours;waktu kerja;overtime;act 265;cap 67;cap 76
"""
_ARCHETYPE_RULES = tuple(
    (
        a,
        tuple(filter(None, sp.split(";"))),
        tuple(filter(None, mk.split(";"))),
        tuple(filter(None, kw.split(";"))),
    )
    for a, sp, mk, kw in parse_dsl_rows(_ARCHETYPE_DSL, 4)
)
_SPECIAL_METRICS: dict[str, tuple[str, ...]] = {
    "employment_working_hours_and_overtime": ("weekly_hours",),
}
_FLOOR_TMPL_DSL = """
incident_notice_max_hours|Mandatory initial breach notification <= {v} {u} ({c} / {r})
max_weekly_work_hours|Maximum statutory weekly working hours <= {v} {u} ({c})
gig_agreement_contents_required|Written terms for the gig worker, notice and a hearing before deactivation, no waiver of rights, and PERKESO deductions (Act 872 ss 3, 8, 14 and 83)
stamp_duty_return_max_days|Stamp duty return within {v} {u} of signing ({c})
bnm_crypto_key_ownership_fi_retained|Encryption keys owned and controlled by the financial institution, prior notice of sub-contractors and audit access for BNM (BNM Outsourcing & RMiT)
"""
_FLOOR_TEMPLATES = parse_dsl_rows(_FLOOR_TMPL_DSL, 2)


def infer_clause_archetype(
    clause_text: str,
    *,
    metric_hints: dict[str, Any] | None = None,
    statute_ids: list[str] | None = None,
) -> str:
    """Deterministic AST + statutory classifier into normalized Malaysian clause archetypes."""
    low = (clause_text or "").lower()
    metrics = (
        metric_hints
        if metric_hints is not None
        else extract_clause_metrics(clause_text)
    )
    sblob = " ".join(statute_ids or []).upper()
    for arch, s_pats, m_keys, kws in _ARCHETYPE_RULES:
        spec = any(
            metrics.get(k) is not None for k in _SPECIAL_METRICS.get(arch, ())
        ) or (
            arch == "bnm_rmit_incident_and_outsourcing"
            and metrics.get("regulator_audit_access") is False
        )
        if (
            spec
            or any(sp in sblob for sp in s_pats)
            or any(metrics.get(mk) for mk in m_keys if mk not in TOPICS)
            or has_any(low, kws)
        ):
            return arch
    # A subject that is only touched on decides last: a breach notice that names a tax
    # number is not about e-invoices.
    return next(
        (a for a, _, keys, _ in _ARCHETYPE_RULES if any(metrics.get(k) for k in keys)),
        _UNSORTED,
    )


def compute_clause_ast_fingerprint(
    clause_text: str,
    *,
    clause_archetype: str | None = None,
    regimes: list[str] | None = None,
    territorial_scope: str = _d.TerritorialScope.ALL_MALAYSIA.value,
) -> str:
    """Compute stable Clause-AST structural fingerprint."""
    metrics = extract_clause_metrics(clause_text or "")
    arch = clause_archetype or infer_clause_archetype(clause_text, metric_hints=metrics)
    collapsed = re.sub(
        r"\s+", " ", re.sub(r"[^a-z0-9\s]", " ", (clause_text or "").lower())
    ).strip()
    return _sha256_hex(
        {
            "schema_v": 1,
            "archetype": arch,
            "regimes": sorted(normalize_regimes(regimes) if regimes else []),
            "territorial_scope": str(territorial_scope),
            "metric_keys_present": sorted(
                k for k, v in metrics.items() if v is not None and v is not False
            ),
            "text_stem": collapsed[:240],
        }
    )


def compute_statutory_floor_text(
    clause_archetype: str, envelope: _d.CompositeDeonticEnvelope, *, as_of_date: date
) -> tuple[str, dict[str, Any]]:
    """Build immutable TIER_3_STATUTORY_FLOOR position from DeonticEnvelopeResolver."""
    bounds = {
        mk: {
            k: getattr(b, k)
            for k in (
                "modality",
                "operator",
                "strictest_value",
                "unit",
                "dominating_regime",
                "dominating_citation",
                "dominating_node_id",
            )
        }
        for mk, b in sorted(envelope.bounds_in_force.items())
    }
    clauses = [
        tmpl.format(
            v=bounds[mk]["strictest_value"],
            u=bounds[mk]["unit"] or "hours",
            c=bounds[mk]["dominating_citation"],
            r=bounds[mk]["dominating_regime"],
        )
        for mk, tmpl in _FLOOR_TEMPLATES
        if mk in bounds
    ] or [
        f"{mk} {b['operator']} {b['strictest_value']} ({b['dominating_citation']})"
        for mk, b in list(bounds.items())[:3]
    ]
    body = (
        "; ".join(clauses) or "Maintain active Malaysian statutory compliance baseline."
    )
    return (
        f"[TIER_3_STATUTORY_FLOOR as_of={as_of_date.isoformat()} archetype={clause_archetype}] {body}",
        bounds,
    )


def _viol(
    msg: str, mk: str, prop: float | str | bool | None, fv: Any, b: Any
) -> StatutoryFloorViolationError:
    return StatutoryFloorViolationError(
        msg,
        metric_key=mk,
        proposed_value=prop,
        statutory_floor_value=fv,
        dominating_regime=b.dominating_regime,
        dominating_citation=b.dominating_citation,
        dominating_node_id=b.dominating_node_id,
    )


def _mandatory_bound(bounds: dict[str, Any], key: str) -> Any | None:
    return (
        b
        if (b := bounds.get(key)) is not None
        and b.modality not in {"VOLUNTARY_GUIDELINE", "PRE_COMMENCEMENT_ADVISORY"}
        else None
    )


def _is_num(val: Any) -> TypeGuard[int | float]:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _data_protection_violation(
    text: str,
    *,
    clause_archetype: str,
    envelope: _d.CompositeDeonticEnvelope,
    store: TemporalGraphStore,
) -> StatutoryFloorViolationError | None:
    """Judges a position on incidents, liability or personal data as every engine does."""
    read = (
        read_incident_notice if clause_archetype in _NOTICE_ARCHETYPES else read_clause
    )
    metrics = {str(k): fact.value for k, fact in read(text).items()}
    for issue in clause_issues(metrics, envelope, envelope.as_of_date, store):
        if issue.severity not in _BLOCKING:
            continue
        key = _BOUND_OF.get(issue.metric, issue.metric)
        value = metrics.get(issue.metric)
        node = store.nodes[issue.node_ids[0]]
        bound = envelope.bounds_in_force.get(key)
        return StatutoryFloorViolationError(
            f"{issue.category}: {issue.texts[0]}",
            metric_key=key,
            proposed_value=value if _is_num(value) else "NON_COMPLIANT_CLAUSE",
            statutory_floor_value=bound.strictest_value if bound else None,
            dominating_regime=bound.dominating_regime if bound else node.regime_code,
            dominating_citation=bound.dominating_citation if bound else node.citation,
            dominating_node_id=bound.dominating_node_id if bound else node.node_id,
        )
    return None


def _business_problems(
    text: str,
    *,
    clause_archetype: str,
    envelope: _d.CompositeDeonticEnvelope,
    store: TemporalGraphStore,
) -> dict[str, _d.ClauseAudit]:
    """What the business laws of `envelope` say against a text, by rule id."""
    _, topics = _LAWS_OF_KIND.get(clause_archetype, (None, frozenset()))
    clause = ClauseText("POSITION", text, extract_clause_metrics(text, topics=topics))
    return dict(
        business_breaches(
            [clause], envelope.regimes_evaluated, envelope.as_of_date, store
        )
    )


def _business_violation(
    problems: dict[str, _d.ClauseAudit], store: TemporalGraphStore
) -> StatutoryFloorViolationError | None:
    for rule_id, finding in problems.items():
        if finding.severity not in _BLOCKING:
            continue
        law = store.nodes[finding.violated_statute_ids[0]]
        limit = finding.concession_headroom or {}
        return StatutoryFloorViolationError(
            f"{finding.category}: {finding.rationale}",
            metric_key=str(limit.get("metric_key") or rule_id),
            proposed_value=limit.get("current", "NON_COMPLIANT_CLAUSE"),
            statutory_floor_value=limit.get("floor"),
            dominating_regime=law.regime_code,
            dominating_citation=law.citation,
            dominating_node_id=law.node_id,
        )
    return None


def validate_against_statutory_floor(
    candidate_text: str,
    *,
    clause_archetype: str,
    envelope: _d.CompositeDeonticEnvelope,
    store: TemporalGraphStore | None = None,
) -> tuple[bool, StatutoryFloorViolationError | None]:
    """Verify candidate text against mandatory IN_FORCE bounds."""
    if not (text := (candidate_text or "").strip()):
        return True, None
    store = store or get_default_temporal_store()
    low, metrics, bounds = (
        text.lower(),
        extract_clause_metrics(text),
        envelope.bounds_in_force,
    )
    if found := _data_protection_violation(
        text,
        clause_archetype=clause_archetype,
        envelope=envelope,
        store=store,
    ):
        return False, found
    if (hb := _mandatory_bound(bounds, "max_weekly_work_hours")) and _is_num(
        hb.strictest_value
    ):
        cw = metrics.get("weekly_hours")
        if cw is None and (m := _WEEKLY_HOURS_RE.search(low)):
            cw = float(m.group(1))
        if _is_num(cw) and float(cw) > (fw := float(hb.strictest_value)):
            return False, _viol(
                f"Proposed {float(cw):g}h/week working schedule exceeds the mandatory statutory ceiling of {fw:g}h/week ({hb.dominating_citation}).",
                "max_weekly_work_hours",
                cw,
                fw,
                hb,
            )
    problems = _business_problems(
        text, clause_archetype=clause_archetype, envelope=envelope, store=store
    )
    if broken := _business_violation(problems, store):
        return False, broken
    if (ab := _mandatory_bound(bounds, "regulator_audit_access")) is not None and (
        metrics.get("regulator_audit_access") is False
    ):
        return False, _viol(
            f"Clause excludes the regulator's right of audit. ({ab.dominating_citation} / {ab.dominating_regime})",
            "regulator_audit_access",
            "NON_COMPLIANT_CLAUSE",
            ab.strictest_value,
            ab,
        )
    return True, None


class HousePosition(NamedTuple):
    """A tenant's own wording for a clause, to use instead of the standard redline."""

    rule: _d.PrecedentPlaybookRule
    tier: _d.PlaybookTier
    text: str

    def deals_with(self, problem: str) -> bool:
        """True when the wording settles a problem, given as a clause metric or category."""
        kind = self.rule.clause_archetype
        if problem in _DATA_METRICS:
            return problem in _DEALS_WITH.get(kind, ())
        if broken := _RULE_TITLED.get(problem):
            if self.rule.settles:
                return broken.rule_id in self.rule.settles
            laws, _ = _LAWS_OF_KIND.get(kind, (frozenset({broken.law}), None))
            return broken.law in laws
        return kind not in _DEALS_WITH


class PlaybookBackend(Protocol):
    """Persistence contract for tenant-isolated 3-tier Precedent Playbook rules."""

    def list_rules(self, *, tenant_id: str) -> list[_d.PrecedentPlaybookRule]: ...
    def get_rule(
        self, rule_id: str, *, tenant_id: str
    ) -> _d.PrecedentPlaybookRule | None: ...
    def upsert_rule(
        self, rule: _d.PrecedentPlaybookRule
    ) -> _d.PrecedentPlaybookRule: ...
    def delete_tenant_rules(self, *, tenant_id: str) -> int: ...


class _SQLPlaybookBackend(SQLModelBackend):
    _ddl_keys = ("precedent_playbook_rules",)

    def list_rules(self, *, tenant_id: str) -> list[_d.PrecedentPlaybookRule]:
        self._ensure_ready()
        rows = self._sql.fetchall(
            "SELECT payload_json FROM precedent_playbook_rules WHERE tenant_id = ? ORDER BY updated_at ASC, rule_id ASC",
            (tenant_id,),
        )
        return [_d.PrecedentPlaybookRule.model_validate_json(str(r[0])) for r in rows]

    def get_rule(
        self, rule_id: str, *, tenant_id: str
    ) -> _d.PrecedentPlaybookRule | None:
        self._ensure_ready()
        row = self._sql.fetchone(
            "SELECT payload_json FROM precedent_playbook_rules WHERE tenant_id = ? AND rule_id = ? LIMIT 1",
            (tenant_id, rule_id),
        )
        return (
            _d.PrecedentPlaybookRule.model_validate_json(str(row[0]))
            if row is not None
            else None
        )

    def upsert_rule(self, rule: _d.PrecedentPlaybookRule) -> _d.PrecedentPlaybookRule:
        self._ensure_ready()
        with self._sql.tx():
            self._sql.upsert(
                "precedent_playbook_rules",
                (
                    "rule_id",
                    "tenant_id",
                    "ast_fingerprint",
                    "clause_archetype",
                    "updated_at",
                    "payload_json",
                ),
                ("tenant_id", "rule_id"),
                (
                    rule.rule_id,
                    rule.tenant_id,
                    rule.ast_fingerprint,
                    rule.clause_archetype,
                    rule.updated_at,
                    rule.model_dump_json(),
                ),
            )
        return rule

    def delete_tenant_rules(self, *, tenant_id: str) -> int:
        self._ensure_ready()
        return self._sql.delete_where(
            "precedent_playbook_rules", "tenant_id = ?", (tenant_id,)
        )


class SQLitePlaybookBackend(_SQLPlaybookBackend):
    """SQLite WAL-mode persistence backend strictly partitioned by tenant_id."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._init_adapter(SQLAdapter("sqlite", db_path=self._db_path))


class InMemoryPlaybookBackend(SQLitePlaybookBackend):
    """In-memory SQLite-backed playbook store strictly partitioned by tenant_id."""

    def __init__(self) -> None:
        super().__init__(db_path=":memory:")


class PostgresPlaybookBackend(_SQLPlaybookBackend):
    """Multi-replica PostgreSQL storage backend strictly partitioned by tenant_id."""

    def __init__(
        self, dsn: str, *, connection_factory: Callable[[], Any] | None = None
    ) -> None:
        self._dsn, self._connection_factory = dsn, connection_factory
        self._init_adapter(
            SQLAdapter("postgres", dsn=dsn, connection_factory=connection_factory)
        )


def _build_default_playbook_backend() -> PlaybookBackend:
    mode = str(settings.playbook_store_backend).strip().lower()
    if mode == "postgres" and settings.playbook_postgres_dsn:
        return PostgresPlaybookBackend(settings.playbook_postgres_dsn)
    return (
        SQLitePlaybookBackend(settings.playbook_db_path)
        if mode == "sqlite"
        else InMemoryPlaybookBackend()
    )


class PrecedentPlaybookStore:
    """Tenant-isolated 3-tier counsel precedent playbook manager."""

    def __init__(
        self,
        *,
        backend: PlaybookBackend | None = None,
        review_ledger: HITLReviewLedger | None = None,
        store: TemporalGraphStore | None = None,
        attestation_ledger: AttestationLedger | None = None,
    ) -> None:
        self._backend = backend or _build_default_playbook_backend()
        self._review_ledger = review_ledger or default_hitl_review_ledger
        self._store = store or get_default_temporal_store()
        self._attestation_ledger = attestation_ledger or default_attestation_ledger

    def list_rules(self, *, tenant_id: str) -> _d.PlaybookListResponse:
        rules = self._backend.list_rules(tenant_id=tenant_id)
        return _d.PlaybookListResponse(
            tenant_id=tenant_id,
            playbook_digest=self.get_tenant_playbook_digest(tenant_id),
            total=len(rules),
            rules=rules,
        )

    def get_tenant_playbook_digest(self, tenant_id: str) -> str:
        rules = self._backend.list_rules(tenant_id=tenant_id)
        keys = (
            "rule_id",
            "ast_fingerprint",
            "tier_1_preferred",
            "tier_2_fallback",
            "tier_3_statutory_floor",
            "updated_at",
            "attestation_chain_hash",
        )
        return _sha256_hex(
            {
                "tenant_id": tenant_id,
                "rules": [{k: getattr(r, k) for k in keys} for r in rules],
            }
        )

    def _record_attestation(
        self,
        *,
        document_id: str,
        payload: dict[str, Any],
        envelope: _d.CompositeDeonticEnvelope,
        as_of_date: date,
        regimes: list[str],
        territorial_scope: str,
        citation_span_ids: list[str],
        prefix: str = "PB",
    ) -> tuple[str, str, str, str]:
        verified = citations_known(citation_span_ids)
        m = _d.ComplianceAttestationManifest(
            manifest_id=f"{prefix}-{uuid.uuid4().hex[:12].upper()}",
            document_id=document_id,
            input_doc_sha256=_sha256_hex(payload),
            graph_state_hash=envelope.envelope_hash,
            as_of_date=as_of_date,
            regimes=regimes,
            territorial_scope=territorial_scope,
            is_verified_grounded=verified,
            retry_count=0,
            estimated_cost_usd=0.0,
            estimated_cost_myr=0.0,
            total_tokens=0,
            model_used="deterministic-playbook-zero-token",
            citation_span_ids=citation_span_ids,
        )
        m.manifest_sha256 = compute_manifest_sha256(m)
        rec = self._attestation_ledger.record(
            m,
            _d.TelemetrySummary(
                prompt_tokens=0,
                completion_tokens=0,
                total_tokens=0,
                estimated_cost_usd=0.0,
                estimated_cost_myr=0.0,
                latency_ms=0.0,
                retry_count=0,
                is_verified_grounded=verified,
                model_name="deterministic-playbook-zero-token",
                cache_hit=False,
            ),
        )
        return m.manifest_id, rec.signature_b64, rec.chain_hash, rec.signing_key_id

    def promote_rule(
        self,
        *,
        tenant_id: str,
        request: _d.PlaybookPromoteRequest,
        actor_id: str = "counsel",
        actor_role: str = "auditor",
    ) -> _d.PrecedentPlaybookRule:
        review = (
            self._review_ledger.get_review(request.review_id, tenant_id=tenant_id)
            if request.review_id
            else None
        )
        if request.review_id and review is None:
            raise KeyError(
                f"HITL review '{request.review_id}' not found for tenant '{tenant_id}'."
            )
        regimes = normalize_regimes(
            request.regimes
            or (review.regimes if review and review.regimes else ["ACT_709"])
        )
        scope_str = (
            request.territorial_scope
            or (review.territorial_scope if review else None)
            or _d.TerritorialScope.ALL_MALAYSIA.value
        )
        as_of = request.as_of_date or (review.as_of_date if review else today())
        src = (
            request.original_clause_text
            or (review.scrubbed_clause_text if review else None)
            or request.tier_1_preferred
            or request.tier_2_fallback
            or ""
        ).strip()
        if not src:
            raise ValueError(
                "Either review_id, original_clause_text, tier_1_preferred, or tier_2_fallback must be provided."
            )
        tier_1 = (
            request.tier_1_preferred
            or (review.scrubbed_counsel_modified_text if review else None)
            or (review.scrubbed_recommended_redline if review else None)
            or src
        ).strip()
        tier_2 = request.tier_2_fallback
        if tier_2 is None and review is not None:
            tier_2 = {
                "MODIFY_REDLINE": (
                    review.scrubbed_counsel_modified_text
                    or review.scrubbed_recommended_redline
                    or src
                ).strip(),
                "REJECT_FALSE_POSITIVE": src,
                "ACCEPT_REDLINE": (
                    review.scrubbed_recommended_redline or tier_1
                ).strip(),
            }.get(review.decision)
        arch = request.clause_archetype or infer_clause_archetype(
            src, statute_ids=review.statutory_node_ids if review else None
        )
        ast_fp = compute_clause_ast_fingerprint(
            src, clause_archetype=arch, regimes=regimes, territorial_scope=scope_str
        )
        env = DeonticEnvelopeResolver(self._store).resolve(
            regimes=regimes, as_of_date=as_of, territorial_scope=scope_str
        )
        floor_txt, floor_bounds = compute_statutory_floor_text(
            arch, env, as_of_date=as_of
        )
        checks = (
            [tier_1]
            + ([tier_2] if tier_2 else [])
            + (
                [review.scrubbed_clause_text]
                if review and review.decision == "REJECT_FALSE_POSITIVE"
                else []
            )
        )
        viol = next(
            (
                err
                for c in checks
                if not (
                    res := validate_against_statutory_floor(
                        c, clause_archetype=arch, envelope=env, store=self._store
                    )
                )[0]
                and (err := res[1]) is not None
            ),
            None,
        )
        settles = _business_problems(
            src, clause_archetype=arch, envelope=env, store=self._store
        )
        waiver_mid = waiver_by = None
        wrat = (request.waiver_rationale or request.rationale or "").strip()
        if viol is not None:
            rn = str(actor_role).strip().lower()
            if not (rn == "admin" and request.statutory_risk_waiver and wrat):
                if request.statutory_risk_waiver and rn != "admin":
                    raise StatutoryFloorViolationError(
                        f"{viol.message} Statutory risk waiver requires 'admin' role (current role: '{rn}').",
                        metric_key=viol.metric_key,
                        proposed_value=viol.proposed_value,
                        statutory_floor_value=viol.statutory_floor_value,
                        dominating_regime=viol.dominating_regime,
                        dominating_citation=viol.dominating_citation,
                        dominating_node_id=viol.dominating_node_id,
                    )
                raise viol
            waiver_mid, _, _, _ = self._record_attestation(
                document_id=f"STATUTORY_RISK_WAIVER:{tenant_id}:{arch}",
                payload={
                    "event_type": "STATUTORY_RISK_WAIVER",
                    "tenant_id": tenant_id,
                    "actor_id": actor_id,
                    "actor_role": rn,
                    "metric_key": viol.metric_key,
                    "proposed_value": viol.proposed_value,
                    "statutory_floor_value": viol.statutory_floor_value,
                    "dominating_citation": viol.dominating_citation,
                    "waiver_rationale": wrat,
                    "ast_fingerprint": ast_fp,
                },
                envelope=env,
                as_of_date=as_of,
                regimes=regimes,
                territorial_scope=scope_str,
                citation_span_ids=[viol.dominating_node_id],
                prefix="WAIVER",
            )
            waiver_by = actor_id
        rid, now_iso = f"PBR-{ast_fp[:12].upper()}", datetime.now(UTC).isoformat()
        ex = self._backend.get_rule(rid, tenant_id=tenant_id)
        att_id, sig, ch, kid = self._record_attestation(
            document_id=f"PLAYBOOK_PROMOTE:{tenant_id}:{rid}",
            payload={
                "event_type": "PLAYBOOK_PROMOTE",
                "rule_id": rid,
                "tenant_id": tenant_id,
                "clause_archetype": arch,
                "ast_fingerprint": ast_fp,
                "tier_1_preferred": tier_1,
                "tier_2_fallback": tier_2,
                "tier_3_statutory_floor": floor_txt,
                "statutory_risk_waiver": waiver_mid is not None,
            },
            envelope=env,
            as_of_date=as_of,
            regimes=regimes,
            territorial_scope=scope_str,
            citation_span_ids=list(review.statutory_node_ids)
            if review and review.statutory_node_ids
            else list(env.active_node_ids[:6]),
        )
        return self._backend.upsert_rule(
            _d.PrecedentPlaybookRule(
                rule_id=rid,
                tenant_id=tenant_id,
                clause_archetype=arch,
                ast_fingerprint=ast_fp,
                regimes=regimes,
                territorial_scope=scope_str,
                as_of_date=as_of,
                tier_1_preferred=tier_1,
                tier_2_fallback=tier_2,
                tier_3_statutory_floor=floor_txt,
                settles=sorted(settles),
                statutory_floor_bounds=floor_bounds,
                source_review_id=review.review_id if review else None,
                source_decision=review.decision if review else None,
                rationale=request.rationale
                or (review.scrubbed_rationale if review else "")
                or "Counsel-approved tenant negotiation precedent.",
                statutory_risk_waiver=waiver_mid is not None,
                waiver_rationale=wrat if waiver_mid else None,
                waiver_approved_by=waiver_by,
                waiver_attestation_manifest_id=waiver_mid,
                attestation_manifest_id=att_id,
                attestation_signature_b64=sig,
                attestation_chain_hash=ch,
                signing_key_id=kid,
                created_by=actor_id,
                created_at=ex.created_at if ex else now_iso,
                updated_at=now_iso,
            )
        )

    def match_clause(
        self,
        *,
        tenant_id: str,
        clause_text: str,
        regimes: list[str] | None = None,
        territorial_scope: str = _d.TerritorialScope.ALL_MALAYSIA.value,
        problems: Collection[str] = (),
    ) -> _d.PrecedentPlaybookRule | None:
        """Finds the rule saved for this very clause, or else the latest for its kind.

        Among rules of that kind, one written for the same `problems` (rule ids) comes first.
        """
        if not (rules := self._backend.list_rules(tenant_id=tenant_id)):
            return None
        arch = infer_clause_archetype(clause_text)
        fp = compute_clause_ast_fingerprint(
            clause_text,
            clause_archetype=arch,
            regimes=regimes,
            territorial_scope=territorial_scope,
        )
        tgt = set(normalize_regimes(regimes)) if regimes else set()
        latest_first = [
            r
            for r in reversed(rules)
            if r.territorial_scope
            in {territorial_scope, _d.TerritorialScope.ALL_MALAYSIA.value}
            and (not tgt or not r.regimes or tgt & set(r.regimes))
        ]
        return next(
            chain(
                (r for r in reversed(rules) if r.ast_fingerprint == fp),
                (r for r in latest_first if not set(problems).isdisjoint(r.settles)),
                (r for r in latest_first if r.clause_archetype == arch != _UNSORTED),
            ),
            None,
        )

    def position_for(
        self,
        *,
        tenant_id: str,
        clause_text: str,
        envelope: _d.CompositeDeonticEnvelope,
        preferred_tier: _d.PlaybookTier = "TIER_2_FALLBACK",
    ) -> HousePosition | None:
        """The tenant's own wording for a clause, if the law in force allows it.

        A fallback that is looser than the law gives way to the preferred wording. Wording
        saved under a statutory risk waiver is used as it is. The statutory floor has no
        wording of its own: the standard redline states it.
        """
        if preferred_tier == "TIER_3_STATUTORY_FLOOR":
            return None
        if not self._backend.list_rules(tenant_id=tenant_id):
            return None
        rule = self.match_clause(
            tenant_id=tenant_id,
            clause_text=clause_text,
            regimes=list(envelope.regimes_evaluated),
            territorial_scope=envelope.territorial_scope.value,
            problems=_business_problems(
                clause_text,
                clause_archetype=infer_clause_archetype(clause_text),
                envelope=envelope,
                store=self._store,
            ),
        )
        if rule is None:
            return None
        positions: list[tuple[_d.PlaybookTier, str | None]] = [
            ("TIER_1_PREFERRED", rule.tier_1_preferred)
        ]
        if preferred_tier == "TIER_2_FALLBACK":
            positions.insert(0, ("TIER_2_FALLBACK", rule.tier_2_fallback))
        for tier, text in positions:
            if text and (
                rule.statutory_risk_waiver
                or validate_against_statutory_floor(
                    text,
                    clause_archetype=rule.clause_archetype,
                    envelope=envelope,
                    store=self._store,
                )[0]
            ):
                return HousePosition(rule, tier, text)
        return None


default_precedent_playbook_store = PrecedentPlaybookStore()

__all__ = [
    "HousePosition",
    "InMemoryPlaybookBackend",
    "PlaybookBackend",
    "PostgresPlaybookBackend",
    "PrecedentPlaybookStore",
    "SQLitePlaybookBackend",
    "StatutoryFloorViolationError",
    "compute_clause_ast_fingerprint",
    "compute_statutory_floor_text",
    "default_precedent_playbook_store",
    "infer_clause_archetype",
    "validate_against_statutory_floor",
]
