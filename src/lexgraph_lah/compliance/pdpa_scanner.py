from __future__ import annotations

import re
import time
import uuid
from datetime import date

from lexgraph_lah.config import settings
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.graph.bilingual_critic import audit_bilingual_pair
from lexgraph_lah.graph.reranker import rerank_statutes_and_spans
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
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
_TIERS = {
    "T2": _d.AuthorityTier.TIER_2_PRINCIPAL_ACT,
    "T4": _d.AuthorityTier.TIER_4_SUBSIDIARY_LEGISLATION,
    "T5": _d.AuthorityTier.TIER_5_AGENCY_CIRCULAR,
}
_SEVS = {
    "C": _d.RiskSeverity.CRITICAL,
    "H": _d.RiskSeverity.HIGH,
    "M": _d.RiskSeverity.MEDIUM,
    "L": _d.RiskSeverity.LOW,
}
_KWS = dict(
    _rl.parse_kw_dsl("""
sec9|security,liability,processor,encryption,plaintext,keselamatan
breach|breach,incident,notify,notification,kebocoran,pecah data
dis|sell,marketing,disclose,disclosure,cross-border,offshore,consent,persetujuan,penzahiran
notice|notice,notis,privacy,english,bahasa melayu,policy,dasar
ret|indefinitely,forever,retain,deleted
dpo|dpo,data protection officer,pegawai perlindungan data,processor,data
s9_bad|zero statutory liability,waive,unencrypted,plaintext,waives all rights to inspect,exclude
b_del|14 days,10 days,14 business days,sole discretion,without notice,30 days
b_72|72 hours,24 hours,48 hours,72 jam
dis_bad|without consent,without data subject consent,sell or disclose,marketing brokers,tanpa persetujuan
dis_cb|cross-border,offshore,mirrored to regional,rentas sempadan
ret_bad|indefinitely,forever,never deleted,permanently retained
dpo_no|no dpo,without a dpo,not appoint a dpo,waive dpo
dpo_ok|dpo,data protection officer,pegawai perlindungan data,ppd
""")
)
_GAP_MAP = {
    r[0]: r[1:]
    for r in _rl.parse_dsl_rows(
        """
sec9_nc|ACT709-SEC9-SECURITY|Security Principle & Processor Liability|NON_COMPLIANT|C|sec9|T2|{desc}|Remove liability waivers and require ISO/IEC 27001 technical safeguards, encryption at rest, and direct Data Processor compliance with Section 9.|Can a Data Processor exclude statutory security liability or store personal data in plaintext?|Act 709 {s9}: Both Data Users and Data Processors must implement practical security safeguards.|Quoted clause ('{q}') purports to waive/undermine mandatory security obligations.|Non-compliant (CRITICAL). Clause is unenforceable against statutory liability and must be redlined.|Companies handling your data cannot contract out of keeping your NRIC and personal records safe.|Syarikat atau vendor tidak boleh mengecualikan tanggungjawab mereka untuk melindungi data peribadi anda.|Require encryption for NRIC, phone, and financial records.;;Verify vendor accountability at {pdp}.|{pdp}
sec9_ok|ACT709-SEC9-SECURITY|Security Principle & Processor Liability|COMPLIANT|L|sec9|T2|Security obligations align with {s9}.|Maintain periodic security audits and encryption controls.|Does the document uphold Act 709 Section 9 Security Principle controls?|Act 709 {s9} mandates practical organizational and technical security safeguards.|No liability exclusions or plaintext storage terms were detected.|Compliant with Section 9.|Security requirements look aligned with Malaysian personal data rules.|Langkah keselamatan dokumen ini selaras dengan Prinsip Keselamatan Akta 709.|Review security controls annually.|{pdp}
breach_nc|ACT709-SEC12B-BREACH|Mandatory 72-Hour Data Breach Notification|NON_COMPLIANT|H|breach|T4|Breach notification window exceeds or omits the mandatory 72-hour Commissioner notification timeline under Section 12B and P.U. (A) 342/2024.|Mandate Data Processor notification within 24 hours so the Data User can notify the Commissioner within 72 hours via portal.pdp.gov.my.|Does the breach notification window comply with Section 12B and P.U. (A) 342/2024?|Section 12B [Act A1727] & P.U. (A) 342/2024 require Commissioner notification within 72 hours.|Quoted clause ('{q}') delays or omits the 72-hour mandatory reporting window.|Non-compliant (HIGH). Revise SLA to <= 24h processor-to-user and <= 72h user-to-Commissioner.|If your personal data is leaked, the company must alert Malaysia's PDPA Commissioner within 72 hours (3 days).|Jika berlaku kebocoran data peribadi, syarikat wajib melaporkan kepada Pesuruhjaya dalam masa 72 jam.|Report confirmed data leaks within 72 hours at {portal}.;;Alert affected individuals promptly if there is risk of significant harm.|{portal}
breach_ok|ACT709-SEC12B-BREACH|Mandatory 72-Hour Data Breach Notification|COMPLIANT|L|breach|T4|Breach notification SLA meets the 72-hour statutory requirement.|Keep incident response runbook aligned with P.U. (A) 342/2024 template.|Does the breach SLA satisfy Section 12B?|Section 12B mandates 72-hour Commissioner notification.|Clause prescribes <= 72-hour notification.|Compliant with Section 12B & P.U. (A) 342/2024.|The 72-hour data leak notification requirement is properly included.|Tempoh pemberitahuan kebocoran data 72 jam telah dipatuhi.|Keep JPDP breach portal credentials ready at {portal}.|{portal}
dis_nc|ACT709-SEC8-DISCLOSURE|General & Disclosure Principles (Consent & Section 130)|NON_COMPLIANT|C|dis|T2|Unauthorized third-party disclosure or sale of personal data triggers Section 130 offences (RM 500,000 fine / 3 years imprisonment).|Prohibit third-party sale/disclosure unless explicit written consent is obtained under Sections 6 and 8.|May personal data be sold or disclosed to external brokers without data subject consent?|Sections 6, 8 & 130 of Act 709 prohibit non-consensual collection or third-party disclosure.|Quoted text ('{q}') permits unauthorized third-party disclosure.|Non-compliant (CRITICAL). Triggers criminal liability under Section 130.|Businesses cannot sell or share your personal details with marketers without your clear permission.|Perniagaan dilarang menjual atau berkongsi data peribadi anda tanpa persetujuan jelas anda.|Withdraw marketing consent or report misuse at {pdp}.|{pdp}
dis_cb|ACT709-SEC8-DISCLOSURE|Disclosure & Cross-Border Safeguards|PARTIAL_GAP|M|dis|T2|Cross-border/regional data mirroring lacks explicit adequacy or data subject consent verification.|Require explicit consent or equivalent statutory safeguards before offshore transfer.|Are offshore subprocessing transfers adequately conditioned under Act 709?|Cross-border transfers require adequacy/equivalent protection or express data subject consent.|Clause ('{q}') permits mirroring without express adequacy safeguards.|Partial Gap (MEDIUM). Add contractual adequacy and consent conditions.|Sending your data outside Malaysia requires extra legal protection or your consent.|Pemindahan data ke luar Malaysia memerlukan perlindungan setara atau persetujuan anda.|Confirm overseas storage safeguards in your privacy notice.|{pdp}
notice|ACT709-SEC7-NOTICE|Notice and Choice Principle (Bilingual BM & EN)|PARTIAL_GAP|M|notice|T2|Section 7(3) requires written privacy notice in BOTH Bahasa Melayu and English; policy does not confirm bilingual availability.|Publish the Privacy Notice in both Bahasa Melayu and English.|Does the privacy notice satisfy Section 7(3) bilingual requirements?|Section 7(3) of Act 709 mandates notice in both the national language (BM) and English.|Text does not specify dual BM and English notice delivery.|Partial Gap (MEDIUM). Provide synchronized BM & EN privacy notices.|In Malaysia, privacy notices must be provided in both Bahasa Melayu and English so everyone understands.|Notis privasi di Malaysia wajib disediakan dalam Bahasa Melayu dan Bahasa Inggeris.|Ensure both BM and English privacy notices are linked on your site.|{pdp}
ret|ACT709-SEC10-RETENTION|Retention Principle|NON_COMPLIANT|H|ret|T2|Indefinite personal data retention violates Section 10 requirement to destroy data once purpose is fulfilled.|Define explicit retention schedules and permanent deletion/anonymization workflows.|Is indefinite retention of personal data lawful under Section 10?|Section 10 mandates personal data must not be kept longer than necessary.|Quoted clause ('{q}') permits indefinite storage.|Non-compliant (HIGH). Enforce bounded retention and deletion.|Companies cannot keep your personal data forever after you stop using their service.|Syarikat tidak boleh menyimpan data peribadi anda selama-lamanya selepas tujuan tamat.|Request deletion once an account or contract ends.|{pdp}
dpo|ACT709-SEC12A-DPO|Data Protection Officer (DPO) Appointment|{st}|{sev}|dpo|T5|Document omits or rejects appointment of a Data Protection Officer (DPO) and JPDP registration required under Section 12A and JPDP Circular 01/2025.|Appoint a qualified DPO and submit registration details via {portal}.|Does the entity satisfy Section 12A DPO appointment obligations?|Section 12A [Act A1727] & JPDP Circular 01/2025 require DPO appointment and Commissioner notification.|No compliant DPO designation/registration clause is present.|Gap identified. Designate DPO contact and register via portal.pdp.gov.my.|Organizations processing large or sensitive data must designate a Data Protection Officer you can contact.|Organisasi perlu melantik Pegawai Perlindungan Data (DPO) untuk dihubungi jika ada isu privasi.|Register DPO contact info via {portal}.|{portal}
""",
        17,
    )
}
_PERSONA_MAP = {
    r[0]: r[1:]
    for r in _rl.parse_dsl_rows(
        """
ok|Whether {doc} complies with Act 709 (PDPA) obligations active on {dt}.|Personal Data Protection Act 2010 [Act 709] (as amended by Act A1727 & P.U. (A) 342/2024 where effective).|Evaluated clauses align with statutory Security, Consent, Disclosure, and Breach Notification controls.|Overall Risk: {rk}. No material statutory non-compliance gaps detected.|Your document meets Malaysia's personal data protection checks for this date. No urgent compliance violations were found.|Dokumen anda mematuhi semakan perlindungan data peribadi Malaysia bagi tarikh rujukan ini. Tiada pelanggaran berkanun utama dikesan.|Keep a signed copy of your bilingual Bahasa Melayu and English Privacy Notice accessible to customers.;;Verify your Data Protection Officer (DPO) contact channel is updated on portal.pdp.gov.my (if applicable post-2025).;;Review vendor data processing agreements annually at pdp.gov.my.
bad|Whether {doc} exposes the Data User / Data Processor to statutory liability under {cited} as of {dt}.|Personal Data Protection Act 2010 [Act 709] Part II Principles (ss. 6-12), Section 130 Unlawful Disclosure, and where effective (>= 2025-01-01), PDPA (Amendment) Act 2024 [Act A1727] ss. 9(1A), 12A, 12B & P.U. (A) 342/2024.|Detected {n} statutory gap(s): {top}.|Overall Risk: {rk}. Immediate contractual redline and statutory remediation required prior to execution.|Warning ({rk} Risk): This document has {n} data protection issue(s) under Malaysian law ({cited}). For example, it may weaken security protection, delay breach alerts past the 72-hour legal limit, or omit clear consent/DPO safeguards.|Amaran (Risiko {rk}): Dokumen ini mempunyai {n} jurang pematuhan di bawah Akta 709 ({cited}), seperti pengecualian liabiliti pemproses data atau kelewatan notis kebocoran data melebihi 72 jam.|Do NOT sign or publish clauses that waive processor security liability or permit selling personal data without consent.;;Update breach reporting timelines so the Commissioner (JPDP) can be notified within 72 hours via https://portal.pdp.gov.my.;;Provide a clear bilingual Privacy Notice (Bahasa Melayu & English) and appoint a DPO if required under Section 12A.;;Members of the public can lodge PDPA complaints or verify statutory rules at https://www.pdp.gov.my.
""",
        8,
    )
}


def _match_sent(text: str, kws: tuple[str, ...]) -> str:
    segs = [s.strip() for s in re.split(r"(?<=[.!?\n])\s+", text.strip()) if s.strip()]
    return next(
        (s for s in segs if any(k in s.lower() for k in kws)),
        segs[0] if segs else text.strip(),
    )


def _max_chunk_rel(
    txt: str, nodes: list[_d.StatutoryNode], thr: float, sc: _d.TerritorialScope
) -> tuple[bool, float]:
    chunks = [
        c.strip()
        for c in re.split(r"(?<=[.!?\n;])\s+", txt.strip())
        if len(c.strip()) >= 8
    ] or [txt.strip()]
    best, ok = 0.0, False
    for q in chunks:
        ab, score, *_ = rerank_statutes_and_spans(
            query=q, nodes=nodes, abstention_threshold=thr, territorial_scope=sc
        )
        best, ok = max(best, score), ok or not ab
    if not ok:
        ab, score, *_ = rerank_statutes_and_spans(
            query=txt, nodes=nodes, abstention_threshold=thr, territorial_scope=sc
        )
        best, ok = max(best, score), not ab
    return (not ok), round(best, 4)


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
    """Synthesizes top-level Practitioner (IRAC) and Rakyat Literacy Mode summaries."""
    bad = [g for g in gaps if g.status != "COMPLIANT"]
    ctx = {
        "doc": doc_id,
        "dt": as_of_date.isoformat(),
        "rk": overall_risk.value,
        "n": len(bad),
        "cited": ", ".join(g.section_ref for g in bad),
        "top": "; ".join(f"{g.principle_name} ({g.severity.value})" for g in bad),
    }
    f = [x.format(**ctx) for x in _PERSONA_MAP["bad" if bad else "ok"]]
    return _d.IRACAnalysis(
        issue=f[0], rule=f[1], application=f[2], conclusion=f[3]
    ), _d.RakyatGuidance(
        plain_summary_en=f[4],
        plain_summary_bm=f[5],
        gov_my_checklist=f[6].split(";;"),
        official_portals=[_PDP, _PORTAL, _LOM],
    )


def _mk_gap(
    store: TemporalGraphStore,
    txt: str,
    key: str,
    sref: str,
    nids: list[str],
    gaz: str,
    **kw: str,
) -> _d.PDPAGapItem:
    r = _GAP_MAP[key]
    q = _match_sent(txt, _KWS[r[4]])
    ctx = {"pdp": _PDP, "portal": _PORTAL, "q": q, **kw}
    f = [s.format(**ctx) for s in r]
    sids, spans = _rl.spans_for_nodes(store, nids)
    return _d.PDPAGapItem(
        rule_id=f[0],
        principle_name=f[1],
        section_ref=sref,
        status=f[2],
        severity=_SEVS[f[3]],  # type: ignore[arg-type]
        exact_quote=q,
        gap_description=f[6],
        remediation_action=f[7],
        source_span_ids=sids,
        source_spans=spans,
        authority_tier=_TIERS[r[5]],
        gazette_ref=gaz,
        irac=_d.IRACAnalysis(
            issue=f[8], rule=f[9], application=f[10], conclusion=f[11]
        ),
        rakyat_guidance=_d.RakyatGuidance(
            plain_summary_en=f[12],
            plain_summary_bm=f[13],
            gov_my_checklist=f[14].split(";;"),
            official_portals=f[15].split(";;"),
        ),
    )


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
    """Pre-flight PII-scrubbed Act 709 Compliance Gap Scanner returning strict Pydantic schema outputs."""
    gs = store or get_default_temporal_store()
    eff_d = req.as_of_date or date.today()
    thr = (
        req.abstention_threshold
        if req.abstention_threshold is not None
        else settings.abstention_threshold
    )
    with measure_latency_ms() as el:
        pii = scrub_malaysian_pii(req.raw_text)
        stxt, low = pii.masked_text, pii.masked_text.lower()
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
        abstained, max_sc = _max_chunk_rel(stxt, nodes, thr, req.territorial_scope)
        if abstained:
            tel = compute_telemetry_summary(
                0, 0, el[0], 0, True, trace_id=f"scan-{uuid.uuid4().hex[:8]}"
            )
            return _d.PDPAComplianceScanResponse(
                document_id=req.document_id,
                as_of_date=eff_d,
                territorial_scope=req.territorial_scope,
                persona=req.persona,
                max_relevance_score=max_sc,
                pii_scrub=pii,
                disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
                is_abstained=True,
                abstention_reason=f"ABSTAINED: Document returned 0 verified Malaysian statutory SourceSpans above relevance threshold {thr:.2f} (max_score={max_sc:.4f}).",
                overall_risk=_d.RiskSeverity.LOW,
                compliance_score_pct=0.0,
                gaps=[],
                bilingual_provisions=[],
                irac_summary=None,
                rakyat_summary=None,
                telemetry=tel,
            )

        p25 = eff_d >= date(2025, 1, 1)
        s9 = "PDPA-2010-SEC-9-V2" if p25 else "PDPA-2010-SEC-9-V1"
        s9n, imp, gaps = (
            [s9] + (["PDPA-2010-SEC-9-V2-SUB-1A"] if p25 else []),
            [s9, "PDPA-2010-SEC-130-V1"],
            [],
        )

        def g(k: str, sr: str, ns: list[str], gz: str, **kw: str) -> None:
            gaps.append(_mk_gap(gs, stxt, k, sr, ns, gz, **kw))

        if _rl.has_any(low, _KWS["s9_bad"]):
            ds = (
                f"Clause excludes processor statutory liability or permits unencrypted/unsecured processing in breach of {s9} (penalties up to RM 1,000,000)."
                if p25
                else "Clause weakens practical security safeguards required under PDPA 2010 Section 9 (V1)."
            )
            g(
                "sec9_nc",
                "Section 9 & 9(1A) [Act 709]" if p25 else "Section 9 [Act 709]",
                s9n,
                "Act A1727 / P.U. (B) 512/2024" if p25 else "Act 709",
                s9=s9,
                desc=ds,
            )
        else:
            g(
                "sec9_ok",
                "Section 9 [Act 709]",
                s9n,
                "Act A1727" if p25 else "Act 709",
                s9=s9,
            )
        if p25:
            bn = ["PDPA-2010-SEC-12B-V1", "PUA-342-2024-REG-3"]
            imp.extend(bn)
            has72 = _rl.has_any(low, _KWS["b_72"])
            if _rl.has_any(low, _KWS["b_del"]) or ("breach" in low and not has72):
                g(
                    "breach_nc",
                    "Section 12B [Act 709] & Reg 3 [P.U. (A) 342/2024]",
                    bn,
                    "P.U. (A) 342/2024",
                )
            elif has72:
                g(
                    "breach_ok",
                    "Section 12B [Act 709] & Reg 3 [P.U. (A) 342/2024]",
                    bn,
                    "P.U. (A) 342/2024",
                )
        dn = ["PDPA-2010-SEC-6-V1", "PDPA-2010-SEC-8-V1", "PDPA-2010-SEC-130-V1"]
        imp.extend(dn[:2])
        if _rl.has_any(low, _KWS["dis_bad"]):
            g("dis_nc", "Sections 6, 8 & 130 [Act 709]", dn, "Act 709")
        elif _rl.has_any(low, _KWS["dis_cb"]) and "consent" not in low:
            g("dis_cb", "Sections 8 & 129 [Act 709]", dn, "Act 709")
        imp.append("PDPA-2010-SEC-7-V1")
        if _rl.has_any(low, ("privacy", "policy", "notice")) and not (
            ("bahasa melayu" in low or "malay" in low)
            and ("english" in low or "inggeris" in low)
        ):
            g("notice", "Section 7(3) [Act 709]", ["PDPA-2010-SEC-7-V1"], "Act 709")
        if _rl.has_any(low, _KWS["ret_bad"]):
            imp.append("PDPA-2010-SEC-10-V1")
            g("ret", "Section 10 [Act 709]", ["PDPA-2010-SEC-10-V1"], "Act 709")
        if p25:
            dpon = ["PDPA-2010-SEC-12A-V1", "JPDP-CIRC-01-2025"]
            imp.extend(dpon)
            no_d = _rl.has_any(low, _KWS["dpo_no"])
            if no_d or (not _rl.has_any(low, _KWS["dpo_ok"]) and gaps):
                g(
                    "dpo",
                    "Section 12A [Act 709] & JPDP Circular 01/2025",
                    dpon,
                    "JPDP Circular 01/2025",
                    st="NON_COMPLIANT" if no_d else "PARTIAL_GAP",
                    sev="H" if no_d else "M",
                )

        risk = (
            max(gaps, key=lambda x: _rl.SEVERITY_RANK[x.severity]).severity
            if gaps
            else _d.RiskSeverity.LOW
        )
        pct = (
            round(
                (sum(1 for x in gaps if x.status == "COMPLIANT") / len(gaps)) * 100.0, 2
            )
            if gaps
            else 100.0
        )
        if precomputed_bilingual_cache is not None:
            bk = (eff_d.isoformat(), tuple(imp))
            cached = (
                precomputed_bilingual_cache.setdefault(bk, _bilingual(gs, imp, eff_d))
                if bk not in precomputed_bilingual_cache
                else precomputed_bilingual_cache[bk]
            )
            bil, warns = list(cached[0]), list(cached[1])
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
        max_relevance_score=max_sc,
        pii_scrub=pii,
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
        is_abstained=False,
        abstention_reason=None,
        overall_risk=risk,
        compliance_score_pct=pct,
        gaps=gaps,
        bilingual_provisions=bil,
        bilingual_divergence_warnings=warns,
        irac_summary=irac,
        rakyat_summary=rak,
        telemetry=tel,
    )
