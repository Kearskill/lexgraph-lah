"""Checks a contract or privacy notice against the Personal Data Protection Act 2010.

The clauses are judged by `clause_checks`, like everywhere else. This module adds what a
privacy notice must contain, and words the result for practitioners and laypeople.
"""

from __future__ import annotations

import re
import time
import uuid
from datetime import date
from typing import NamedTuple

from lexgraph_lah.compliance.clause_checks import (
    ClauseIssue,
    clause_issues,
    hours_text,
    notice_target,
)
from lexgraph_lah.config import settings
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.core.clock import today
from lexgraph_lah.graph.bilingual_critic import audit_bilingual_pair
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.reranker import rerank_statutes_and_spans
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.ingestion.clause_context import in_context
from lexgraph_lah.ingestion.clause_facts import (
    ClauseFact,
    addresses_person,
    mentions_dpo,
    mentions_personal_data,
    read_clause,
    security_commitment,
)
from lexgraph_lah.ingestion.clause_split import split_clauses
from lexgraph_lah.ingestion.text_canonicalizer import is_malay
from lexgraph_lah.middleware.pii_scrubber import scrub_malaysian_pii
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import (
    ComplianceSpanRecord,
    measure_latency_ms,
    telemetry_registry,
)

_PDP, _PORTAL, _LOM = (
    "https://www.pdp.gov.my",
    "https://portal.pdp.gov.my",
    "https://lom.agc.gov.my",
)
_LOW, _MEDIUM = _d.RiskSeverity.LOW, _d.RiskSeverity.MEDIUM
_MAX_QUERIES, _MAX_QUOTE_CHARS = 12, 200
_MIN_NOTICE_CHARS = 600  # one sentence to a customer is not a privacy notice
_KEY_PROVISIONS = (
    "PDPA-2010-SEC-9-V2",
    "PDPA-2010-SEC-12B-V1",
    "PDPA-2010-SEC-6-V1",
    "PDPA-2010-SEC-7-V1",
    "PDPA-2010-SEC-8-V1",
)


class _Rule(NamedTuple):
    """What the scan says about one duty, apart from the finding itself."""

    rule_id: str
    principle: str
    section_ref: str
    question: str
    steps: tuple[str, ...]  # what a member of the public can do
    portal: str = _PDP


_SECURITY = _Rule(
    "ACT709-SEC9-SECURITY",
    "Security Principle & Processor Liability",
    "Section 9 [Act 709]",
    "Does the document keep the security duties that Section 9 puts on data controllers and processors?",
    (
        "Ask how your NRIC, phone number and financial records are protected.",
        f"Report a company that does not protect your data at {_PDP}.",
    ),
)
_BREACH = _Rule(
    "ACT709-SEC12B-BREACH",
    "Mandatory Data Breach Notification",
    "Section 12B [Act 709] and Commissioner's Circular No. 2/2025",
    "Can the Commissioner and the people affected be told of a data breach within the legal time limits?",
    (
        f"Report a data leak at {_PORTAL}.",
        "Ask the company which of your data was leaked and what it is doing about it.",
    ),
    _PORTAL,
)
_RULES = {
    "processor_direct_liability": _SECURITY._replace(
        section_ref="Sections 5(1A) & 9 [Act 709]",
        question="May a data processor contract out of its liability for keeping personal data secure?",
    ),
    "personal_data_unencrypted": _SECURITY,
    "incident_notice_max_hours": _BREACH,
    "incident_notice_refused": _BREACH,
    "subject_notice_max_days": _BREACH,
    "subject_notice_refused": _BREACH,
    "personal_data_disclosed_without_consent": _Rule(
        "ACT709-SEC8-DISCLOSURE",
        "General & Disclosure Principles (Consent)",
        "Sections 6 & 8 [Act 709]",
        "May personal data be sold or disclosed without the consent of the people it is about?",
        (f"Withdraw your marketing consent, or report misuse at {_PDP}.",),
    ),
    "personal_data_sent_abroad_unprotected": _Rule(
        "ACT709-SEC129-TRANSFER",
        "Cross-Border Data Transfer",
        "Section 129 [Act 709]",
        "Do transfers of personal data out of Malaysia meet the conditions of Section 129?",
        ("Ask in which countries your data is stored and how it is protected there.",),
    ),
    "personal_data_kept_indefinitely": _Rule(
        "ACT709-SEC10-RETENTION",
        "Retention Principle",
        "Section 10 [Act 709]",
        "Is personal data destroyed once it is no longer needed for its purpose?",
        (
            "Ask for your data to be deleted when you close an account or end a contract.",
        ),
    ),
    "dpo_refused": _Rule(
        "ACT709-SEC12A-DPO",
        "Data Protection Officer (DPO) Appointment",
        "Section 12A [Act 709] and Commissioner's Circular No. 1/2025",
        "Is a data protection officer appointed where Section 12A requires one?",
        (f"Look for the company's data protection officer, or ask {_PDP} for help.",),
        _PORTAL,
    ),
}
_NOTICE_RULE = _Rule(
    "ACT709-SEC7-NOTICE",
    "Notice and Choice Principle (Bilingual BM & EN)",
    "Section 7(3) [Act 709]",
    "Is the privacy notice given in both Bahasa Melayu and English?",
    ("Ask for the notice in the language that you prefer.",),
)
_NOTICE_ISSUE = ClauseIssue(
    "privacy_notice_language",
    "Bilingual Privacy Notice",
    _MEDIUM,
    ["PDPA-2010-SEC-7-V1"],
    (
        "Section 7(3) requires a privacy notice in both Bahasa Melayu and English. This one does not say that it is available in both.",
        "In Malaysia you must be able to read a privacy notice in Bahasa Melayu and in English.",
        "Seksyen 7(3) menghendaki notis privasi dalam Bahasa Melayu dan Bahasa Inggeris. Notis ini tidak menyatakan bahawa ia disediakan dalam kedua-dua bahasa.",
        "Di Malaysia, anda berhak membaca notis privasi dalam Bahasa Melayu dan Bahasa Inggeris.",
    ),
    (
        "This Privacy Notice is available in Bahasa Melayu and in English.",
        "Notis Privasi ini disediakan dalam Bahasa Melayu dan Bahasa Inggeris.",
    ),
)
_DPO_ISSUE = ClauseIssue(
    "privacy_notice_dpo",
    "Data Protection Officer",
    _MEDIUM,
    [],  # filled in with the provisions in force
    (
        "The notice names no data protection officer. Section 12A requires one where processing covers more than 20,000 data subjects, sensitive data of more than 10,000, or regular and systematic monitoring.",
        "The notice does not say whom to contact about your personal data.",
        "Notis ini tidak menamakan pegawai perlindungan data. Seksyen 12A menghendakinya jika pemprosesan melibatkan lebih 20,000 subjek data, data sensitif lebih 10,000 subjek data, atau pemantauan yang kerap dan sistematik.",
        "Notis ini tidak menyatakan siapa yang boleh dihubungi tentang data peribadi anda.",
    ),
    (
        "Our Data Protection Officer can be reached at [e-mail address and telephone number].",
        "Pegawai Perlindungan Data kami boleh dihubungi melalui [alamat e-mel dan nombor telefon].",
    ),
)
# "Acme Privacy Notice", but not "Vendor shall comply with the Privacy Policy".
_NOTICE_TITLE_RE = re.compile(
    r"\W*(?:(?:[A-Z0-9][\w&.'’()-]*|our|this|the)\s+){0,6}"
    r"(?i:privacy\s+(?:notice|policy|statement)|(?:personal\s+)?data\s+protection\s+(?:notice|policy)"
    r"|(?:notis|dasar|penyata|polisi)\s+(?:privasi|perlindungan\s+data))\b"
)
_NAMES_MALAY_RE = re.compile(
    r"\b(?:bahasa\s+(?:melayu|malaysia)|malay)\b", re.IGNORECASE
)
_NAMES_ENGLISH_RE = re.compile(r"\b(?:english|inggeris)\b", re.IGNORECASE)


def _relevance(
    text: str, nodes: list[_d.StatutoryNode], thr: float, scope: _d.TerritorialScope
) -> float:
    """How closely the text matches the law, taking its sentences on personal data first."""
    sentences = [
        s.strip()
        for s in re.split(r"(?<=[.!?\n;])\s+", text.strip())
        if len(s.strip()) >= 8
    ] or [text.strip()]
    sentences.sort(key=lambda s: not mentions_personal_data(s))
    scores = (
        rerank_statutes_and_spans(
            query=q, nodes=nodes, abstention_threshold=thr, territorial_scope=scope
        )[1]
        for q in sentences[:_MAX_QUERIES]
    )
    return round(max(scores), 4)


def _bilingual(
    store: TemporalGraphStore, nids: list[str], dt: date | None
) -> tuple[list[_d.BilingualClausePair], list[_d.BilingualDivergenceReport]]:
    pairs, warns, seen = [], [], set()
    for nid in nids:
        if (pair := store.get_bilingual_pair(nid)) is None or (
            key := f"{pair.act_number}:{pair.section_code}"
        ) in seen:
            continue
        seen.add(key)
        rep = audit_bilingual_pair(
            en_node=pair.en_node,
            bm_node=pair.bm_node,
            authoritative_node_id=pair.authoritative_node_id,
            as_of_date=dt,
            provision_id=nid,
            act_name=pair.act_name,
            act_number=pair.act_number,
            section_code=pair.section_code,
        )
        pairs.append(pair.model_copy(update={"divergence_report": rep}))
        if rep.has_divergence:
            warns.append(rep)
    return pairs, warns


def build_persona_summaries(
    doc_id: str,
    as_of_date: date,
    gaps: list[_d.PDPAGapItem],
    overall_risk: _d.RiskSeverity,
) -> tuple[_d.IRACAnalysis, _d.RakyatGuidance]:
    """Sums the scan up for a practitioner (IRAC) and for a member of the public."""
    portals = [_PDP, _PORTAL, _LOM]
    bad = sorted(
        (g for g in gaps if g.status != "COMPLIANT"),
        key=lambda g: _rl.SEVERITY_RANK[g.severity],
        reverse=True,
    )
    if not bad:
        found = "; ".join(g.gap_description for g in gaps)
        return _d.IRACAnalysis(
            issue=f"Whether {doc_id} meets the Act 709 (PDPA) duties in force on {as_of_date}.",
            rule="Personal Data Protection Act 2010 [Act 709].",
            application=found or "No clause that conflicts with the Act was found.",
            conclusion=f"Overall Risk: {overall_risk.value}. No conflict was found in the points this scan covers.",
        ), _d.RakyatGuidance(
            plain_summary_en=(
                "We found no personal data problems in this document. The scan looks at security, data leaks, "
                "consent, storage time, transfers abroad and the data protection officer. It can miss things, "
                "so ask a lawyer about important documents."
            ),
            plain_summary_bm=(
                "Kami tidak menemui masalah data peribadi dalam dokumen ini. Imbasan ini melihat keselamatan, "
                "kebocoran data, persetujuan, tempoh simpanan, pemindahan ke luar negara dan pegawai perlindungan "
                "data. Ia mungkin terlepas sesuatu, jadi rujuk peguam bagi dokumen penting."
            ),
            gov_my_checklist=[
                "Keep a copy of this document and of the privacy notice that comes with it.",
                f"Read about your rights at {_PDP}.",
            ],
            official_portals=portals,
        )
    cited = ", ".join(dict.fromkeys(g.section_ref for g in bad))
    top = "; ".join(f"{g.principle_name} ({g.severity.value})" for g in bad)
    plain = [g.rakyat_guidance for g in bad]
    why_en = " ".join(dict.fromkeys(t.plain_summary_en for t in plain[:3]))
    why_bm = " ".join(dict.fromkeys(t.plain_summary_bm for t in plain[:3]))
    steps = list(dict.fromkeys(step for t in plain for step in t.gov_my_checklist))
    return _d.IRACAnalysis(
        issue=f"Whether {doc_id} exposes the data controller or processor to liability under {cited} as of {as_of_date}.",
        rule=f"Personal Data Protection Act 2010 [Act 709]: {cited}.",
        application=f"Found {len(bad)} problem(s): {top}.",
        conclusion=f"Overall Risk: {overall_risk.value}. Correct the clauses before signing.",
    ), _d.RakyatGuidance(
        plain_summary_en=f"Warning ({overall_risk.value} risk): this document has {len(bad)} data protection problem(s) under Malaysian law ({cited}). {why_en}",
        plain_summary_bm=f"Amaran (risiko {overall_risk.value}): dokumen ini mempunyai {len(bad)} masalah perlindungan data di bawah undang-undang Malaysia ({cited}). {why_bm}",
        gov_my_checklist=[
            *steps,
            f"Anyone can lodge a complaint under the Act at {_PDP}.",
        ],
        official_portals=portals,
    )


class _Scan:
    """The findings of one scan, and the provisions they cite."""

    def __init__(
        self, store: TemporalGraphStore, as_of: date, env: _d.CompositeDeonticEnvelope
    ) -> None:
        self.store, self.as_of, self.env = store, as_of, env
        self.items: list[_d.PDPAGapItem] = []
        self.cited: list[str] = []

    def _add(
        self, rule: _Rule, issue: ClauseIssue, quote: str, text: str, status: str
    ) -> None:
        self.cited += issue.node_ids
        if "PDPA-2010-SEC-9-V1" in issue.node_ids:  # before Section 5(1A) existed
            rule = rule._replace(section_ref=_SECURITY.section_ref)
        span_ids, spans = _rl.spans_for_nodes(self.store, issue.node_ids)
        law = self.store.nodes[issue.node_ids[0]]
        en, plain_en, _, plain_bm = issue.texts
        wording = issue.redline_for(text)
        verdict = f"{status.replace('_', ' ').capitalize()} ({issue.severity.value})."
        self.items.append(
            _d.PDPAGapItem(
                rule_id=rule.rule_id,
                principle_name=rule.principle,
                section_ref=rule.section_ref,
                status=status,
                severity=issue.severity,
                exact_quote=quote,
                gap_description=en,
                remediation_action=wording,
                source_span_ids=span_ids,
                source_spans=spans,
                authority_tier=law.authority_tier,
                gazette_ref=law.gazette_ref,
                irac=_d.IRACAnalysis(
                    issue=rule.question,
                    rule=f"{law.act_number}: {law.text}",
                    application=en,
                    conclusion=verdict
                    if status == "COMPLIANT"
                    else f"{verdict} Use instead: {wording}",
                ),
                rakyat_guidance=_d.RakyatGuidance(
                    plain_summary_en=plain_en,
                    plain_summary_bm=plain_bm,
                    gov_my_checklist=list(rule.steps),
                    official_portals=[rule.portal],
                ),
            )
        )

    def _met(self, rule: _Rule, quote: str, node_ids: list[str], *texts: str) -> None:
        """Records a duty that the document meets."""
        en, plain_en, bm, plain_bm = texts
        keep = ("Keep this wording.", "Kekalkan perkataan ini.")
        met = ClauseIssue("", "", _LOW, node_ids, (en, plain_en, bm, plain_bm), keep)
        self._add(rule, met, quote, quote, "COMPLIANT")

    def _in_force(self, *node_ids: str) -> list[str]:
        active = set(self.env.active_node_ids)
        return [n for n in self.store.in_force(node_ids, self.as_of) if n in active]

    def read_clauses(self, text: str) -> None:
        """Finds what the clauses say about personal data: conflicts, and duties met."""
        limit = notice_target(self.env, self.env.active_node_ids).limit_hours
        slowest, security = ClauseFact("", 0.0), ""
        for _, start, end, context in split_clauses(text):
            clause = text[start:end]
            read = read_clause(in_context(clause, context))
            facts = {str(name): fact for name, fact in read.items()}
            metrics = {name: fact.value for name, fact in facts.items()}
            for issue in clause_issues(metrics, self.env, self.as_of, self.store):
                rule = _RULES.get(issue.metric)
                # Without a deadline in force, slow notice is a weakness, not a breach.
                if rule and (limit or rule is not _BREACH):
                    quote = facts[issue.metric].quote
                    self._add(rule, issue, quote, clause, "NON_COMPLIANT")
            notice = facts.get("incident_notice_max_hours", slowest)
            if limit and float(slowest.value) < float(notice.value) <= limit:
                slowest = notice
            security = security or security_commitment(clause)
        if slowest.quote:
            within = hours_text(float(slowest.value))
            self._met(
                _BREACH,
                slowest.quote,
                self._in_force("PDPA-2010-SEC-12B-V1", "PDPD-DBN-2025-02"),
                f"Requires notice of an incident within {within}, inside the {limit:g}-hour limit.",
                f"A data leak must be reported within {within}.",
                f"Menghendaki notis insiden dalam tempoh {slowest.value:g} jam, dalam had {limit:g} jam.",
                f"Kebocoran data mesti dilaporkan dalam tempoh {slowest.value:g} jam.",
            )
        refused = any(i.rule_id == _SECURITY.rule_id for i in self.items)
        if security and not refused and (law := self._in_force("PDPA-2010-SEC-9-V2")):
            self._met(
                _SECURITY,
                security,
                law,
                "Commits a party to protecting personal data, as Section 9 requires.",
                "The document promises to protect your personal data.",
                "Mewajibkan satu pihak melindungi data peribadi, seperti yang dikehendaki oleh Seksyen 9.",
                "Dokumen ini berjanji untuk melindungi data peribadi anda.",
            )

    def check_privacy_notice(self, text: str) -> None:
        """Finds what a privacy notice should say and this one does not."""
        titled = bool(_NOTICE_TITLE_RE.match(text.lstrip()))
        if not titled and not (
            len(text) > _MIN_NOTICE_CHARS and addresses_person(text)
        ):
            return
        quote = text.strip().split("\n", 1)[0][:_MAX_QUOTE_CHARS]
        in_both = {is_malay(p) for p in text.split("\n") if len(p) > 60} == {
            True,
            False,
        }
        if not in_both and not (
            _NAMES_MALAY_RE.search(text) and _NAMES_ENGLISH_RE.search(text)
        ):
            self._add(_NOTICE_RULE, _NOTICE_ISSUE, quote, text, "PARTIAL_GAP")
        officer = self._in_force("PDPA-2010-SEC-12A-V1", "JPDP-CIRC-01-2025")
        if titled and officer and not mentions_dpo(text):
            issue = _DPO_ISSUE._replace(node_ids=officer)
            self._add(_RULES["dpo_refused"], issue, quote, text, "PARTIAL_GAP")


def scan_pdpa_compliance(
    req: _d.PDPAComplianceScanRequest,
    store: TemporalGraphStore | None = None,
    record_telemetry: bool = True,
    *,
    precomputed_active_nodes: list[_d.StatutoryNode] | None = None,
    precomputed_bilingual_cache: dict[
        tuple[str, tuple[str, ...]],
        tuple[list[_d.BilingualClausePair], list[_d.BilingualDivergenceReport]],
    ]
    | None = None,
) -> _d.PDPAComplianceScanResponse:
    """Scans a document, with personal details masked, for conflicts with Act 709."""
    gs = store or get_default_temporal_store()
    eff_d = req.as_of_date or today()
    thr = (
        req.abstention_threshold
        if req.abstention_threshold is not None
        else settings.abstention_threshold
    )
    with measure_latency_ms() as el:
        pii = scrub_malaysian_pii(req.raw_text)
        text = pii.masked_text
        nodes = (
            precomputed_active_nodes
            if precomputed_active_nodes is not None
            else gs.query_point_in_time(
                eff_d,
                include_citations=True,
                include_translations=True,
                territorial_scope=req.territorial_scope,
            )
        )
        env = DeonticEnvelopeResolver(gs).resolve(
            regimes=["ACT_709"],
            as_of_date=eff_d,
            territorial_scope=req.territorial_scope,
        )
        scan = _Scan(gs, eff_d, env)
        scan.read_clauses(text)
        score = _relevance(text, nodes, thr, req.territorial_scope)
        if not scan.items and not mentions_personal_data(text):
            tel = compute_telemetry_summary(
                0, 0, el[0], 0, True, trace_id=f"scan-{uuid.uuid4().hex[:8]}"
            )
            return _d.PDPAComplianceScanResponse(
                document_id=req.document_id,
                as_of_date=eff_d,
                territorial_scope=req.territorial_scope,
                persona=req.persona,
                max_relevance_score=score,
                pii_scrub=pii,
                disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
                is_abstained=True,
                abstention_reason="ABSTAINED: The document says nothing about personal data or data incidents, so there is nothing to check against Act 709.",
                overall_risk=_LOW,
                compliance_score_pct=None,
                telemetry=tel,
            )
        scan.check_privacy_notice(text)
        gaps = sorted(
            scan.items, key=lambda x: _rl.SEVERITY_RANK[x.severity], reverse=True
        )
        risk = gaps[0].severity if gaps else _LOW
        met = sum(1 for x in gaps if x.status == "COMPLIANT")
        pct = round(100.0 * met / len(gaps), 2) if gaps else None
        always = gs.in_force(_KEY_PROVISIONS, eff_d)
        imp = list(dict.fromkeys((*scan.cited, *always)))
        if precomputed_bilingual_cache is not None:
            key = (eff_d.isoformat(), tuple(imp))
            if key not in precomputed_bilingual_cache:
                precomputed_bilingual_cache[key] = _bilingual(gs, imp, eff_d)
            pairs, divergences = precomputed_bilingual_cache[key]
            bil, warns = list(pairs), list(divergences)
        else:
            bil, warns = _bilingual(gs, imp, eff_d)
        irac, rak = build_persona_summaries(req.document_id, eff_d, gaps, risk)

    sid = f"scan-{uuid.uuid4().hex[:8]}"
    tel = compute_telemetry_summary(0, 0, el[0], 0, True, trace_id=sid)
    if record_telemetry:
        telemetry_registry.record_span(
            ComplianceSpanRecord(
                span_id=sid,
                document_id=req.document_id,
                reference_date=eff_d.isoformat(),
                active_statute_count=len(nodes),
                telemetry=tel,
                timestamp_epoch=time.time(),
            )
        )
    return _d.PDPAComplianceScanResponse(
        document_id=req.document_id,
        as_of_date=eff_d,
        territorial_scope=req.territorial_scope,
        persona=req.persona,
        max_relevance_score=score,
        pii_scrub=pii,
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
        overall_risk=risk,
        compliance_score_pct=pct,
        gaps=gaps,
        bilingual_provisions=bil,
        bilingual_divergence_warnings=warns,
        irac_summary=irac,
        rakyat_summary=rak,
        telemetry=tel,
    )
