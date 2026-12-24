import asyncio
import json
import re
import uuid
from datetime import date
from typing import Any, Literal, NamedTuple

import httpx
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_google_genai import ChatGoogleGenerativeAI
from langgraph.graph import END, StateGraph
from pydantic import ValidationError

from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.config import settings
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.graph.deontic_solver import (
    DeonticEnvelopeResolver,
    normalize_regimes,
)
from lexgraph_lah.graph.reranker import rerank_statutes_and_spans
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.hitl.precedent_playbook import default_precedent_playbook_store
from lexgraph_lah.ingestion.contract_ast import (
    build_contract_ast,
    extract_numeric_sla_from_text,
)
from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.schemas.state import AgentState
from lexgraph_lah.security.doc_firewall import scan_document_security
from lexgraph_lah.telemetry.cost_tracker import (
    compute_telemetry_summary,
    resolve_provider_model_id,
    select_model_tier,
)
from lexgraph_lah.telemetry.tracer import emit_otel_attributes

MAX_RETRIES = 2
_DEFAULT_TEMPORAL_STORE: TemporalGraphStore = get_default_temporal_store()
_DEFAULT_ENVELOPE_RESOLVER = DeonticEnvelopeResolver(_DEFAULT_TEMPORAL_STORE)
_OFFLINE_KEYS = {"mock-key-for-ci", "mock-ci-key-zero-cost", "your_key_here", ""}
_LEGAL_DOMAIN_ANCHOR_RE = re.compile(
    r"\b(?:data\s+processor|data\s+user|personal\s+data|pemproses\s+data|pengguna\s+data|"
    r"data\s+peribadi|pdpa|act\s+709|act\s+854|akta\s+709|akta\s+854|ncii|nacsa|rmit|"
    r"bnm|breach|kebocoran|insiden|incident|incidents|cyber|technology|financial\s+institution|"
    r"vendor|liability|liabiliti|audit|security|keselamatan|encryption|plaintext|disclosure|"
    r"penzahiran|consent|persetujuan|cross-border|rentas\s+sempadan|notwithstanding|"
    r"walau\s+apa\s+pun|indemnit|sub-?processor|cloud|awan|exit\s+plan|pelan\s+keluar|"
    r"sabah|sarawak|labuan|cap\.?\s*67|cap\.?\s*76|act\s+265|akta\s+265|act\s+658|akta\s+658|"
    r"electronic\s+commerce|perdagangan\s+elektronik|working\s+hours|waktu\s+kerja|overtime|"
    r"kerja\s+lebih\s+masa|non-resident|employment\s+act|act\s+864|akta\s+864|data\s+sharing|"
    r"perkongsian\s+data|public\s+sector\s+data|act\s+866|akta\s+866|online\s+safety|"
    r"harmful\s+content|safety\s+plan|mykad\s+age|act\s+873|akta\s+873|consumer\s+credit|bnpl|"
    r"rule[\s-]+of[\s-]+78|peraturan\s+78|skp|act\s+562|akta\s+562|digital\s+signature|"
    r"act\s+563|akta\s+563|computer\s+crimes|mssp|soc\s+monitoring|penetration\s+testing|"
    r"p\.u\.\s*\(a\)\s*221/2024|biometric|data\s+portability|breach\s+register|"
    r"affected\s+data\s+subject|act\s+378|akta\s+378|stamp\s+act|stamp\s+duty|duti\s+setem|"
    r"sdsas|act\s+53|akta\s+53|income\s+tax|myinvois|e-?invoic|e-?invois|82c|120\(1\)\(d\)|"
    r"mosti|aige|ai\s+governance|human-in-the-loop|kecerdasan\s+buatan|cryptographic\s+key|"
    r"byok|sub-?contract|outsourcing|penyumberan\s+luar|gig\s+worker|pekerja\s+gig|perkeso|"
    r"platform\s+provider|algorithmic\s+deactivation|government\s+procurement|perolehan\s+kerajaan|"
    r"procurement\s+appeal\s+tribunal|rent-seeking|act\s*872|act\s*882|akta\s*872|akta\s*882|"
    r"cross-border\s+insolvency|insolvensi\s+rentas\s+sempadan|comi|local\s+creditor|"
    r"p\.u\.\s*\(a\)\s*299/2026|p\.u\.\s*\(b\)\s*311/2026|act\s*877|akta\s*877|"
    r"act\s*777|akta\s*777|a1701|companies\s+act|akta\s+syarikat|beneficial\s+owner|"
    r"pemunya\s+benefisial|e-?bos|pd\s*7/2021|cybercrimes?\s+bill|jenayah\s+siber|"
    r"mydigital\s*id|service\s+agreement|employment\s+contract|commercial\s+contract|"
    r"jadual\s+pembayaran|billing\s+schedule|payment\s+schedule|monthly\s+salary)\b",
    re.IGNORECASE,
)
_EXTRA_ENV_SPECS = tuple(
    (
        mk,
        tuple(k1.split(";")),
        None if k2 == "-" else tuple(k2.split(";")),
        cat,
        _d.RiskSeverity.CRITICAL if sv == "C" else _d.RiskSeverity.HIGH,
        rat,
        red,
    )
    for mk, k1, k2, cat, sv, rat, red in _rl.parse_dsl_rows(
        """
mssp_soc_pentest_nacsa_license_required|unlicensed;without nacsa license;without nacsa licence;no nacsa licence;tanpa lesen nacsa|soc;penetration test;pentest;mssp;managed security|MSSP NACSA Licensing Breach|H|Vendor provides managed SOC monitoring or penetration testing without a mandatory NACSA licence under Cyber Security Act 2024 s. 27 & P.U. (A) 221/2024.|Vendor shall maintain a valid NACSA Cyber Security Service Provider Licence under P.U. (A) 221/2024 throughout the term for all managed SOC and penetration testing services.
public_sector_third_party_data_protection|public sector;public-sector;government;shared data;data migration;analytics|no statutory duty;disclaims;waives;exempt from act 864;not bound|Public-Sector Shared Data Vendor Liability|C|Under Data Sharing Act 2025 [Act 864] s. 17(1), statutory shared-data protection obligations extend directly to third-party vendors performing migration, integration, or analytics.|Contractor acknowledges and assumes direct statutory duties under Section 17(1) of the Data Sharing Act 2025 [Act 864] to protect all public-sector shared data.
rule_of_78_interest_prohibition|rule of 78;rule-of-78;flat-rate interest;flat rate interest;peraturan 78|-|Prohibited Consumer Credit Interest Clause|H|Rule-of-78 / flat-rate interest calculation clauses are prohibited under Consumer Credit Act 2025 [Act 873] s. 35.|Finance charges shall be calculated strictly on a reducing-balance basis in compliance with Consumer Credit Act 2025 [Act 873] and SKP licensing requirements.
""",
        7,
    )
)
_FISCAL_RAW = (
    "LHDN MyInvois|Stamp|Omitted Stamp|Foreign Residential|MyInvois|MOSTI AIGE|"
    "BNM Outsourcing|Gig Workers Act|Government Procurement Act|"
    "Cross-Border Insolvency Act|MACC Act 2009|Competition Act 2010|"
    "Financial Services Act 2013|Consumer Protection Act 1999"
)
_FISCAL_CAT_PFX = tuple(_FISCAL_RAW.split("|"))
_DS_NOTICE_RE = re.compile(
    r"(?:data\s+subject|affected\s+individuals?|subjek\s+data)[^.;\n]{0,80}?(?:[89]|\d{2,})\s*(?:days?|hari)"
)
_RISKY_KWS = (
    "unlimited",
    "waive",
    "sole discretion",
    "without notice",
    "exclude",
    "without consent",
)
_PERSONAL_DATA_KWS = ("personal data", "data peribadi")
_TRANSFER_ABROAD_KWS = (
    "cross-border",
    "offshore",
    "overseas",
    "outside malaysia",
    "outside of malaysia",
    "rentas sempadan",
    "luar negara",
    "luar malaysia",
)
_TRANSFER_SAFEGUARD_KWS = (
    "consent",
    "adequa",
    "safeguard",
    "binding corporate",
    "contractual clauses",
    "section 129",
    "s. 129",
    "shall not",
    "persetujuan",
    "perlindungan setara",
    "seksyen 129",
    "tidak boleh",
)
_NEUT_KWS = (
    "notwithstanding",
    "supersedes",
    "shall not apply",
    "shall not limit",
    "does not limit",
    "uncapped",
    "walau apa pun",
    "mengatasi",
    "tidak mengehadkan",
)
_TRANSIENT_TOKS = (
    "429",
    "500",
    "502",
    "503",
    "504",
    "rate limit",
    "resource exhausted",
    "temporarily unavailable",
    "service unavailable",
    "timeout",
)


class _NoticeTarget(NamedTuple):
    """The incident-notice terms to recommend, and the law behind them."""

    hours: float
    report_days: float | None
    node_id: str
    limit_hours: float | None  # None when no statutory limit is in force


class _Issue(NamedTuple):
    """One problem in a clause, worded for practitioners and laypeople in EN and BM."""

    category: str
    severity: _d.RiskSeverity
    node_ids: list[str]
    texts: tuple[str, str, str, str]
    redline: str


def _resolve_notice_sla_target(
    envelope: _d.CompositeDeonticEnvelope | None, active_ids: set[str]
) -> _NoticeTarget:
    hours, report_days, limit = 24.0, None, None
    node_id = (
        "PDPA-2010-SEC-9-V2"
        if "PDPA-2010-SEC-9-V2" in active_ids
        else "PDPA-2010-SEC-9-V1"
    )
    if envelope and (b := envelope.resolved_bounds.get("incident_notice_max_hours")):
        node_id, limit = b.dominating_node_id, float(b.strictest_value)
        hours = 1.0 if limit <= 1.0 else (4.0 if limit <= 6.0 else min(24.0, limit))
    if envelope and (rb := envelope.resolved_bounds.get("full_report_max_days")):
        report_days = float(rb.strictest_value)
    return _NoticeTarget(hours, report_days, node_id, limit)


def _clause_issues(
    clause: _d.ContractClauseNode,
    bounds: dict[str, _d.ResolvedMetricBound],
    active_ids: set[str],
    notice: _NoticeTarget,
    trap: _d.ShadowOverrideTrap | None,
    as_of_date: date,
) -> list[_Issue]:
    """Finds what a clause says that conflicts with the law in force on `as_of_date`."""
    issues: list[_Issue] = []
    metrics, low = clause.extracted_metrics, clause.text.lower()

    def in_force(*node_ids: str) -> list[str]:
        found = _DEFAULT_TEMPORAL_STORE.in_force(node_ids, as_of_date)
        return [n for n in found if n in active_ids]

    def sources(metric: str) -> list[str]:
        """Active provisions that set the bound on `metric`."""
        return in_force(*(c.node_id for c in bounds[metric].provenance_chain))

    pdpa = in_force("PDPA-2010-SEC-9-V2")

    if metrics.get("processor_direct_liability") is not None:
        if "processor_direct_liability" in bounds:
            nodes = sources("processor_direct_liability")
            fine = "PDPA-2010-SEC-9-V2" in nodes
            issues.append(
                _Issue(
                    "Statutory Liability Exclusion",
                    _d.RiskSeverity.CRITICAL,
                    nodes,
                    (
                        f"Directly contravenes {', '.join(nodes)}: data processors bear these security duties themselves{', with penalties up to RM 1,000,000 under Act 709' if fine else ''}.",
                        "A vendor cannot avoid legal responsibility if your personal data is leaked.",
                        f"Bercanggah secara langsung dengan {', '.join(nodes)}: pemproses data sendiri menanggung kewajipan keselamatan ini{', dengan penalti sehingga RM 1,000,000 di bawah Akta 709' if fine else ''}.",
                        "Vendor tidak boleh melepaskan tanggungjawab undang-undang jika data peribadi anda bocor.",
                    ),
                    "The Data Processor shall comply with all direct statutory obligations under Section 9 of the Personal Data Protection Act 2010 (as amended) and no contractual liability cap shall limit statutory duties.",
                )
            )
        elif pdpa:
            issues.append(
                _Issue(
                    "Statutory Liability Exclusion",
                    _d.RiskSeverity.MEDIUM,
                    pdpa,
                    (
                        f"Undermines the security guarantees that {pdpa[0]} requires a data user to obtain from its processor. Data processors were not yet directly liable on this date.",
                        "The company that collected your data stays legally responsible for it, even if its vendor leaks it.",
                        f"Melemahkan jaminan keselamatan yang perlu diperoleh pengguna data daripada pemprosesnya di bawah {pdpa[0]}. Pemproses data belum bertanggungan secara langsung pada tarikh ini.",
                        "Syarikat yang mengumpul data anda kekal bertanggungjawab di sisi undang-undang walaupun vendornya yang membocorkannya.",
                    ),
                    "The Data Processor shall provide the security guarantees required by Section 9 of the Personal Data Protection Act 2010 and no contractual liability cap shall limit statutory duties.",
                )
            )

    hours, limit = metrics.get("incident_notice_max_hours"), notice.limit_hours
    if isinstance(hours, float) and hours > (limit or 72.0):
        nodes = sources("incident_notice_max_hours") if limit else pdpa
        report = (
            f" and deliver a comprehensive report within {notice.report_days:g} days"
            if notice.report_days
            else ""
        )
        if nodes:
            issues.append(
                _Issue(
                    "Data Breach Notification",
                    _d.RiskSeverity.HIGH if limit else _d.RiskSeverity.MEDIUM,
                    nodes,
                    (
                        f"Allows {hours:g} hours, but the strictest statutory notification limit in force is {limit:g} hours ({notice.node_id}). A {notice.hours:g}-hour contractual limit is recommended.",
                        f"The law sets a {limit:g}-hour limit for reporting data leaks, so the vendor must raise the alarm within {notice.hours:g} hours, not {hours:g} hours later.",
                        f"Membenarkan {hours:g} jam, tetapi had pemberitahuan berkanun paling ketat yang berkuat kuasa ialah {limit:g} jam ({notice.node_id}). Had kontrak {notice.hours:g} jam disyorkan.",
                        f"Undang-undang menetapkan had {limit:g} jam untuk melaporkan kebocoran data, jadi vendor mesti memaklumkannya dalam tempoh {notice.hours:g} jam, bukan {hours:g} jam.",
                    )
                    if limit
                    else (
                        f"No statutory breach-notification deadline was in force on this date, but a {hours:g}-hour delay weakens the practical security steps required by {nodes[0]}.",
                        "No law set a deadline for data leak alerts on this date, but a long delay leaves your personal data at risk.",
                        f"Tiada had masa pemberitahuan berkanun berkuat kuasa pada tarikh ini, tetapi kelewatan {hours:g} jam melemahkan langkah keselamatan praktikal yang dikehendaki oleh {nodes[0]}.",
                        "Tiada undang-undang menetapkan had masa notis kebocoran data pada tarikh ini, tetapi kelewatan mendedahkan data peribadi anda kepada risiko.",
                    ),
                    f"Notification of a personal data or cyber security incident shall be provided within {notice.hours:g} hours{report}{' to satisfy all statutory deadlines' if limit else ''}, notwithstanding any conflicting limitation clause.",
                )
            )

    days, max_days = metrics.get("full_report_max_days"), notice.report_days
    if isinstance(days, float) and max_days and days > max_days:
        issues.append(
            _Issue(
                "Incident Full Report Deadline",
                _d.RiskSeverity.HIGH,
                sources("full_report_max_days"),
                (
                    f"Allows {days:g} days for the full incident report, but the statutory limit is {max_days:g} days.",
                    f"The full report on an incident could arrive after the legal {max_days:g}-day limit.",
                    f"Membenarkan {days:g} hari untuk laporan penuh insiden, tetapi had berkanun ialah {max_days:g} hari.",
                    f"Laporan penuh insiden mungkin melepasi had undang-undang {max_days:g} hari.",
                ),
                f"Vendor shall submit a full incident report within {max_days:g} days.",
            )
        )

    if (
        metrics.get("regulator_audit_access") is False
        and "regulator_audit_access" in bounds
    ):
        nodes = sources("regulator_audit_access")
        issues.append(
            _Issue(
                "Regulator Audit Access",
                _d.RiskSeverity.HIGH,
                nodes,
                (
                    f"Removes the regulator audit access required by {', '.join(nodes)}.",
                    "Regulators could be blocked from checking how your data is protected.",
                    f"Menghapuskan akses audit pengawal selia yang dikehendaki oleh {', '.join(nodes)}.",
                    "Pengawal selia mungkin dihalang daripada memeriksa cara data anda dilindungi.",
                ),
                "Vendor shall grant regulators, including BNM and NACSA, unrestricted audit access.",
            )
        )

    if (
        _rl.has_any(low, _PERSONAL_DATA_KWS)
        and _rl.has_any(low, _TRANSFER_ABROAD_KWS)
        and not (
            _rl.has_any(low, _TRANSFER_SAFEGUARD_KWS)
            and not _rl.has_any(low, ("without", "tanpa"))
        )
        and (nodes := in_force("PDPA-2010-SEC-129-V2"))
    ):
        issues.append(
            _Issue(
                "Cross-Border Data Transfer",
                _d.RiskSeverity.MEDIUM,
                nodes,
                (
                    f"Lets personal data leave Malaysia without the safeguards or consent that {nodes[0]} requires.",
                    "Your personal data could be sent abroad without protection or your consent.",
                    f"Membenarkan data peribadi dihantar ke luar Malaysia tanpa perlindungan atau persetujuan yang dikehendaki oleh {nodes[0]}.",
                    "Data peribadi anda mungkin dihantar ke luar negara tanpa perlindungan atau persetujuan anda.",
                ),
                "Personal data may only be transferred outside Malaysia with prior written consent of the Data User and equivalent statutory protection safeguards.",
            )
        )

    if trap:
        by, phrase = trap.overriding_clause_id, trap.trigger_phrase
        issues.append(
            _Issue(
                "Overridden Protection",
                _d.RiskSeverity.CRITICAL,
                in_force(notice.node_id) or pdpa,
                (
                    f"{by} ('{phrase}') cancels the protections in this clause.",
                    f"Another clause ({by}) cancels the protection that this clause gives you.",
                    f"{by} ('{phrase}') membatalkan perlindungan dalam klausa ini.",
                    f"Klausa lain ({by}) membatalkan perlindungan yang diberikan oleh klausa ini.",
                ),
                f"This clause prevails over {by} notwithstanding any limitation or cap.",
            )
        )
    return issues


def _format_rationale(
    pe: str, re_: str, pb: str, rb: str, persona: str, language: str
) -> str:
    is_r, lg = persona.upper() == "RAKYAT", language.lower()
    en, bm = (re_ if is_r else pe), (rb if is_r else pb)
    return bm if lg in {"bm", "ms"} else en if lg == "en" else f"{en} [BM: {bm}]"


def _build_executive_summary(
    clauses: list[_d.ClauseAudit],
    envelope: _d.CompositeDeonticEnvelope | None,
    ast_graph: _d.ContractASTGraph | None,
    persona: str,
    language: str,
) -> str:
    tc = (
        len(ast_graph.shadow_override_traps) + len(ast_graph.narrow_definition_traps)
        if ast_graph
        else 0
    )
    rs = (
        ", ".join(envelope.regimes_evaluated)
        if envelope and envelope.regimes_evaluated
        else "ACT_709"
    )
    ns = (
        f" Strictest incident notice envelope: <= {b.strictest_value}h ({b.dominating_regime})."
        if envelope and (b := envelope.resolved_bounds.get("incident_notice_max_hours"))
        else ""
    )
    return _format_rationale(
        f"Multi-regime audit across [{rs}] identified {len(clauses)} clause(s) and {tc} intra-contract AST trap(s).{ns}",
        f"We checked your contract under Malaysian rules [{rs}] and found {len(clauses)} item(s) needing attention (including {tc} hidden override/definition trap(s)).{ns}",
        f"Audit pelbagai rejim [{rs}] mengesan {len(clauses)} klausa dan {tc} perangkap AST kontrak.{ns}",
        f"Semakan kontrak di bawah undang-undang Malaysia [{rs}] menemui {len(clauses)} perkara dan {tc} perangkap tersembunyi untuk diperbaiki.{ns}",
        persona,
        language,
    )


def _offline_deterministic_assess(state: AgentState, safe_text: str) -> dict[str, Any]:
    ret = state.get("retrieved_statutes") or []
    aids = {s.node_id for s in ret}
    persona, language = (
        str(state.get("persona") or "PRACTITIONER"),
        str(state.get("language") or "bilingual"),
    )
    ed, ad = state.get("deontic_envelope"), state.get("contract_ast")
    env = _d.CompositeDeonticEnvelope(**ed) if isinstance(ed, dict) else None
    ast_g = _d.ContractASTGraph(**ad) if isinstance(ad, dict) else None
    pdpa = (
        "PDPA-2010-SEC-9-V2" if "PDPA-2010-SEC-9-V2" in aids else "PDPA-2010-SEC-9-V1"
    )
    notice = _resolve_notice_sla_target(env, aids)
    ph, pd, dom = notice.hours, notice.report_days, notice.node_id
    eff_d = (
        date.fromisoformat(r) if (r := state.get("reference_date")) else date.today()
    )
    clauses, cov = list[_d.ClauseAudit](), set[str]()
    sh_tgt: dict[str, _d.ShadowOverrideTrap] = {}
    for tr in ast_g.shadow_override_traps if ast_g else ():
        sh_tgt.setdefault(tr.target_clause_id, tr)

    def _emit(
        cid: str,
        cat: str,
        q: str,
        sev: _d.RiskSeverity,
        rat: str,
        red: str,
        viol: list[str],
        *,
        ss: list[str] | None = None,
        trap: _d.ShadowOverrideTrap | None = None,
        oid: str | None = None,
        oq: str | None = None,
        ash: bool = False,
        p_h: float | None = None,
        p_d: float | None = None,
    ) -> None:
        clauses.append(
            _d.ClauseAudit(
                clause_id=cid,
                category=cat,
                exact_quote=q,
                severity=sev,
                rationale=rat,
                recommended_redline=red,
                violated_statute_ids=viol,
                source_span_ids=_rl.span_ids_for(
                    _DEFAULT_TEMPORAL_STORE, ss if ss is not None else viol
                ),
                overriding_clause_id=trap.overriding_clause_id if trap else oid,
                overriding_clause_quote=trap.overriding_quote if trap else oq,
                addresses_shadow_override=bool(trap) or ash,
                proposed_notice_hours=p_h,
                proposed_report_days=p_d,
            )
        )
        cov.add(cid)

    _fmt = lambda pe, re_, pb, rb: _format_rationale(pe, re_, pb, rb, persona, language)
    evids = [s for s in (dom, pdpa) if s in aids] or [pdpa]
    if ast_g:
        for tr in ast_g.shadow_override_traps:
            if (oid := tr.overriding_clause_id) in cov:
                continue
            tid, is_fv = (
                tr.target_clause_id,
                "foreign venue" in tr.trigger_phrase.lower(),
            )
            red = (
                f"Notwithstanding {oid}, this Agreement and all disputes shall remain exclusively governed by the laws of Malaysia with Kuala Lumpur / AIAC venue as specified in {tid}, without displacement by foreign arbitration or forum schedules."
                if is_fv
                else f"Notwithstanding anything to the contrary in {oid}, the Vendor's obligations under {tid}, Act 709, Act 854, and BNM RMiT (including {int(ph)}-hour incident notification and regulatory audit rights) shall NOT be limited, waived, or excluded."
            )
            _emit(
                oid,
                "Shadow Override Trap (Foreign Dispute Venue Shift)"
                if is_fv
                else "Shadow Override Trap (Priority Carve-Out)",
                tr.overriding_quote,
                tr.severity,
                _fmt(
                    f"Hostile priority override '{tr.trigger_phrase}' in {oid} subordinates statutory duties in {tid} under {', '.join(evids)}.",
                    f"A hidden clause ({oid}) uses '{tr.trigger_phrase}' to cancel out your safety protections in {tid}.",
                    f"Perangkap keutamaan tersembunyi '{tr.trigger_phrase}' dalam {oid} mengatasi perlindungan statutori dalam {tid}.",
                    f"Klausa tersembunyi ({oid}) membatalkan perlindungan keselamatan data dalam {tid}.",
                ),
                red,
                list(evids),
                oid=oid,
                oq=tr.overriding_quote,
                ash=True,
                p_h=None if is_fv else ph,
                p_d=None if is_fv else pd,
            )
        for nt in ast_g.narrow_definition_traps:
            if nt.definition_clause_id not in cov:
                _emit(
                    nt.definition_clause_id,
                    "Narrow Definition Trap",
                    nt.contract_definition,
                    _d.RiskSeverity.HIGH,
                    _fmt(
                        nt.statutory_conflict,
                        f"The contract defines '{nt.term_name}' too narrowly so serious leaks are ignored.",
                        f"Takrifan sempit bagi '{nt.term_name}' mengecualikan insiden yang wajib dilapor di bawah undang-undang.",
                        f"Definisi '{nt.term_name}' terlalu sempit dan menyembunyikan insiden kebocoran data.",
                    ),
                    f'"{nt.term_name}" shall include any suspected or confirmed unauthorized access, disclosure, loss, or cyber security incident affecting personal data or NCII systems within the full scope of Act 709 and Act 854.',
                    list(evids),
                )
        rb = env.resolved_bounds if env is not None else {}
        for cn in ast_g.clauses:
            if cn.clause_id in cov:
                continue
            trap = sh_tgt.get(cn.clause_id)
            if issues := _clause_issues(cn, rb, aids, notice, trap, eff_d):
                worst = max(issues, key=lambda i: _rl.SEVERITY_RANK[i.severity])
                kinds = {i.category for i in issues}
                late = "Data Breach Notification" in kinds
                _emit(
                    cn.clause_id,
                    worst.category,
                    cn.text,
                    worst.severity,
                    _fmt(*(" ".join(t) for t in zip(*(i.texts for i in issues)))),
                    " ".join(i.redline for i in issues),
                    list(dict.fromkeys(n for i in issues for n in i.node_ids)),
                    trap=trap,
                    p_h=ph if late else None,
                    p_d=pd
                    if late or "Incident Full Report Deadline" in kinds
                    else None,
                )
            elif rb:
                lc = cn.text.lower()
                hs = next(
                    (
                        (cat, sev, rat, red, [rb[mk].dominating_node_id])
                        for mk, k1, k2, cat, sev, rat, red in _EXTRA_ENV_SPECS
                        if mk in rb
                        and any(k in lc for k in k1)
                        and (k2 is None or any(k in lc for k in k2))
                    ),
                    None,
                )
                if hs:
                    _emit(cn.clause_id, hs[0], cn.text, hs[1], hs[2], hs[3], hs[4])
                elif "data_subject_breach_notice_max_days" in rb and (
                    "need not notify affected data subjects" in lc
                    or "no notice to affected data subjects" in lc
                    or bool(_DS_NOTICE_RE.search(lc))
                ):
                    _emit(
                        cn.clause_id,
                        "Dual-Recipient Data Breach Notification",
                        cn.text,
                        _d.RiskSeverity.HIGH,
                        "PDPA Phase 3 (2025-06-01) mandates notifying the Commissioner within 72 hours AND notifying affected data subjects within 7 days where significant harm occurs.",
                        "Data User shall notify the Commissioner within 72 hours and notify affected data subjects within 7 days of initial Commissioner notice, keeping a breach register for 2 years.",
                        [rb["data_subject_breach_notice_max_days"].dominating_node_id],
                        p_h=min(ph, 72.0),
                    )
        for fg in evaluate_fiscal_aige_clauses(
            ast_graph=ast_g,
            envelope=env,
            as_of_date=eff_d,
            store=_DEFAULT_TEMPORAL_STORE,
            active_statute_ids=aids,
        ):
            if fg.clause_id not in cov or fg.category.startswith(_FISCAL_CAT_PFX):
                clauses.append(fg)
                cov.add(fg.clause_id)

    if not clauses:
        checked = [(c.clause_id, c.text) for c in ast_g.clauses] if ast_g else []
        checked = checked or [("SEC-1.0", safe_text.strip())]
        unclear = next(
            (
                (cid, text, kw)
                for cid, text in checked
                for kw in _RISKY_KWS
                if kw in text.lower()
            ),
            None,
        )
        if unclear:
            cid, text, kw = unclear
            _emit(
                cid,
                "General Regulatory Review",
                text,
                _d.RiskSeverity.MEDIUM,
                f"Contains '{kw}'. No specific statutory conflict was found, so a person should review this clause against {pdpa}.",
                f"Confirm that this clause does not limit any duty under {pdpa} or {ph:g}-hour incident reporting.",
                [],
                ss=[pdpa],
            )
        else:
            _emit(
                checked[0][0],
                "Statutory Compliance Review",
                checked[0][1],
                _d.RiskSeverity.LOW,
                f"No conflict with {pdpa} or the other limits in force was found in {len(checked)} clause(s).",
                "No redline required — clause is compliant with active statutes.",
                [],
                ss=[pdpa],
            )

    if tid := str(state.get("tenant_id") or "").strip():
        er = list(env.regimes_evaluated) if env else list(state.get("regimes") or [])
        es = (
            env.territorial_scope.value
            if env
            else str(
                state.get("territorial_scope") or _d.TerritorialScope.ALL_MALAYSIA.value
            )
        )
        for cl in clauses:
            if mr := default_precedent_playbook_store.match_clause(
                tenant_id=tid,
                clause_text=cl.exact_quote,
                regimes=er,
                territorial_scope=es,
            ):
                tu: _d.PlaybookTier = (
                    "TIER_2_FALLBACK" if mr.tier_2_fallback else "TIER_1_PREFERRED"
                )
                pbt = mr.tier_2_fallback or mr.tier_1_preferred
                cl.playbook_rule_id, cl.playbook_tier_applied = mr.rule_id, tu
                if (
                    pbt
                    and pbt not in cl.recommended_redline
                    and cl.severity != _d.RiskSeverity.LOW
                ):
                    cl.recommended_redline = f"[Tenant Playbook {tu}: {mr.rule_id}] {pbt} | {cl.recommended_redline}"
    return {
        "extracted_clauses": clauses,
        "executive_summary": _build_executive_summary(
            clauses, env, ast_g, persona, language
        ),
        "prompt_tokens": max(420, len(safe_text) // 3 + 380),
        "completion_tokens": max(140, len(clauses) * 95 + 45),
    }


def get_llm(model_name: str | None = None):
    return ChatGoogleGenerativeAI(
        model=resolve_provider_model_id(model_name or settings.model_name),
        google_api_key=settings.gemini_api_key,
        temperature=0.0,
    )


def _is_transient_llm_error(exc: BaseException) -> bool:
    return isinstance(
        exc, (TimeoutError, ConnectionError, OSError, httpx.HTTPError)
    ) or any(t in str(exc).lower() for t in _TRANSIENT_TOKS)


async def _invoke_structured_llm_with_backoff(
    structured_llm: Any,
    messages: list[Any],
    *,
    max_retries: int | None = None,
    base_delay: float | None = None,
) -> dict[str, Any]:
    rt = max(0, int(settings.llm_max_retries if max_retries is None else max_retries))
    bd = max(
        0.0,
        float(settings.llm_backoff_base_seconds if base_delay is None else base_delay),
    )
    last_exc: Exception | None = None
    raw: Any = None
    for att in range(rt + 1):
        try:
            raw = await structured_llm.ainvoke(messages)
            break
        except (
            TimeoutError,
            ConnectionError,
            OSError,
            httpx.HTTPError,
            RuntimeError,
        ) as exc:
            last_exc = exc
            if att >= rt or not _is_transient_llm_error(exc):
                raise
            await asyncio.sleep(bd * (2**att))
    if raw is None and last_exc is not None:
        raise last_exc
    if isinstance(raw, _d.ClauseExtractionList):
        return {"parsed": raw, "raw": None}
    if not isinstance(raw, dict):
        raise TypeError(
            f"Unexpected structured LLM response type: {type(raw).__name__}."
        )
    if (po := raw.get("parsed")) is None:
        raise ValueError(
            f"Structured LLM failed ClauseExtractionList validation: {raw.get('parsing_error') or 'parsed is None'}"
        )
    if not isinstance(po, _d.ClauseExtractionList):
        try:
            po = _d.ClauseExtractionList.model_validate(po)
        except ValidationError as exc:
            raise ValueError(
                f"Structured LLM failed ClauseExtractionList schema validation: {exc}"
            ) from exc
    return {**raw, "parsed": po}


def _safe_text_from_state(state: AgentState) -> tuple[str, dict[str, Any] | None]:
    sd, pd = state.get("security_report") or {}, state.get("pii_scrub")
    fb = (
        sd["sanitized_text"]
        if isinstance(sd, dict) and "sanitized_text" in sd
        else state["raw_text"]
    )
    return (pd.get("masked_text", fb), pd) if isinstance(pd, dict) else (fb, None)


async def contract_ast_ingestor_node(state: AgentState) -> dict[str, Any]:
    rt = state["raw_text"]
    sr = scan_document_security(document_id=state["document_id"], raw_text=rt)
    wt = sr.sanitized_text if sr.findings else (sr.sanitized_text or rt)
    ts: Literal["vault", "legacy"] = "vault" if state.get("regimes") else "legacy"
    ag, _ = build_contract_ast(
        document_id=state["document_id"], raw_text=wt, token_style=ts
    )
    if settings.pii_scrub_enabled:
        tv = ReversiblePIIVault(token_style=ts)
        _, ps = tv.scrub(wt)
        pdict, vmap = ps.model_dump(mode="json"), tv.token_map
    else:
        pdict, vmap = None, {}
    return {
        "contract_ast": ag.model_dump(mode="json"),
        "security_report": sr.model_dump(mode="json"),
        "security_findings": [f.model_dump(mode="json") for f in sr.findings],
        "pii_scrub": pdict,
        "pii_vault_map": vmap,
        "prompt_tokens": 0,
        "completion_tokens": 0,
    }


def _compute_text_relevance(
    safe_text: str,
    active_statutes: list[_d.StatutoryNode],
    threshold: float,
    territorial_scope: str | None,
    as_of_date: date | None = None,
) -> tuple[bool, float]:
    chunks = [
        c.strip()
        for c in re.split(r"(?<=[.!?\n;])\s+", safe_text.strip())
        if len(c.strip()) >= 8
    ] or [safe_text.strip()]
    best, passed = 0.0, False
    for ch in chunks:
        ab, ms, _, _, _ = rerank_statutes_and_spans(
            query=ch,
            nodes=active_statutes,
            abstention_threshold=threshold,
            territorial_scope=territorial_scope,
        )
        best, passed = max(best, ms), passed or (not ab)
    if not passed:
        best = max(
            best,
            rerank_statutes_and_spans(
                query=safe_text,
                nodes=active_statutes,
                abstention_threshold=threshold,
                territorial_scope=territorial_scope,
            )[1],
        )
    is_ab = (
        (not passed)
        and best < threshold
        and not _LEGAL_DOMAIN_ANCHOR_RE.search(safe_text)
    )
    if best < threshold and active_statutes:
        from lexgraph_lah.retrieval.hybrid_retriever import default_hybrid_retriever

        hr = default_hybrid_retriever.explain(
            query=safe_text,
            as_of_date=as_of_date or date.today(),
            territorial_scope=territorial_scope,
            top_k=5,
            abstention_threshold=threshold,
            candidate_nodes=active_statutes,
            is_question=False,
        )
        best, is_ab = max(best, hr.max_score), (is_ab and hr.is_abstained)
    return is_ab, round(best, 4)


async def deontic_temporal_retriever_node(state: AgentState) -> dict[str, Any]:
    as_of = (
        date.fromisoformat(r) if (r := state.get("reference_date")) else date.today()
    )
    af, regs, ts = (
        state.get("act_filter"),
        state.get("regimes"),
        state.get("territorial_scope"),
    )
    thr = (
        float(rt)
        if (rt := state.get("abstention_threshold")) is not None
        else settings.abstention_threshold
    )
    active = (
        _DEFAULT_ENVELOPE_RESOLVER.filter_active_nodes_for_regimes(
            regimes=regs, as_of_date=as_of, territorial_scope=ts, act_filter=af
        )
        if regs
        else _DEFAULT_TEMPORAL_STORE.query_point_in_time(
            as_of_date=as_of, act_name=af, include_citations=True, territorial_scope=ts
        )
    )
    st, _ = _safe_text_from_state(state)
    is_ab, msc = _compute_text_relevance(st, active, thr, ts, as_of)
    env = _DEFAULT_ENVELOPE_RESOLVER.resolve(
        regimes=normalize_regimes(regs) if regs else ["ACT_709"],
        as_of_date=as_of,
        territorial_scope=ts,
    )
    return {
        "retrieved_statutes": active,
        "deontic_envelope": env.model_dump(mode="json"),
        "is_abstained": is_ab,
        "max_relevance_score": msc,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "abstention_reason": f"ABSTAINED: Document returned 0 verified Malaysian statutory SourceSpans above relevance threshold {thr:.2f} (max_score={msc:.4f})."
        if is_ab
        else None,
    }


async def temporal_retriever_node(state: AgentState) -> dict[str, Any]:
    return await deontic_temporal_retriever_node(state)


async def cross_clause_risk_assessor_node(state: AgentState) -> dict[str, Any]:
    st, pdict = _safe_text_from_state(state)
    if pdict is None and settings.pii_scrub_enabled:
        from lexgraph_lah.middleware.pii_scrubber import scrub_malaysian_pii

        ps = scrub_malaysian_pii(st)
        st, pdict = ps.masked_text, ps.model_dump(mode="json")
    ad, ed = state.get("contract_ast"), state.get("deontic_envelope")
    ac = (
        (
            len(ad.get("shadow_override_traps") or [])
            + len(ad.get("narrow_definition_traps") or [])
        )
        if isinstance(ad, dict)
        else 0
    )
    mdl, rsn = select_model_tier(
        retry_count=int(state.get("retry_count", 0)),
        regimes=state.get("regimes"),
        cross_clause_anomaly_count=ac,
        security_finding_count=len(state.get("security_findings") or []),
    )

    def _off(m: str, r: str, zero: bool) -> dict[str, Any]:
        o = _offline_deterministic_assess(state, safe_text=st)
        o.update({"pii_scrub": pdict, "selected_model": m, "model_routing_reason": r})
        if zero:
            o.update({"prompt_tokens": 0, "completion_tokens": 0})
        return o

    if state.get("force_deterministic_fallback"):
        emit_otel_attributes(
            {
                "lexgraph.budget_fallback": True,
                "lexgraph.model_routing_reason": "tenant_monthly_budget_exceeded_fallback",
            }
        )
        return _off(
            "deterministic_fallback", "tenant_monthly_budget_exceeded_fallback", True
        )
    llm = get_llm(mdl)
    if (
        isinstance(llm, ChatGoogleGenerativeAI)
        and settings.gemini_api_key.strip() in _OFFLINE_KEYS
    ):
        return _off(mdl, rsn, False)
    persona, language = (
        str(state.get("persona") or "PRACTITIONER"),
        str(state.get("language") or "bilingual"),
    )
    pp = [
        f"You are a Principal Malaysian Legal & Compliance AI Auditor. Analyze the contract text together with any Intra-Contract AST traps (`DEFINES_TERM`, `OVERRIDES_NOTWITHSTANDING`). Persona: {persona}. Language mode: {language}. CRITICAL RULE: `exact_quote` and `overriding_clause_quote` MUST be copied verbatim (character-for-character) from CONTRACT TEXT. Populate `proposed_notice_hours`, `proposed_report_days`, `overriding_clause_id`, and `addresses_shadow_override`."
    ]
    if ret := state.get("retrieved_statutes") or []:
        pp.append(
            "POINT-IN-TIME STATUTORY CONTEXT (Evaluate compliance strictly against these provisions active on the contract reference date):\n"
            + "\n".join(
                f"- [{s.node_id}] ({s.act_name} {s.section_code}, Tier {int(s.authority_tier)}, v{s.version}, valid_from={s.valid_from}, valid_to={s.valid_to or 'PRESENT'}): {s.text}"
                for s in ret
            )
        )
    if isinstance(ed, dict) and ed.get("resolved_bounds"):
        pp.append(
            "STRICTEST COMPOSITE DEONTIC ENVELOPE:\n"
            + "\n".join(
                f"- {k}: {v['operator']} {v['strictest_value']} {v.get('unit', '')} (dominating: {v['dominating_regime']} / {v['dominating_node_id']})"
                for k, v in ed["resolved_bounds"].items()
            )
        )
    if isinstance(ad, dict) and (
        (tr := ad.get("shadow_override_traps") or [])
        or (ad.get("narrow_definition_traps") or [])
    ):
        pp.append(
            "INTRA-CONTRACT AST TRAPS DETECTED:\n"
            + json.dumps(
                {
                    "shadow_traps": tr,
                    "narrow_definitions": ad.get("narrow_definition_traps") or [],
                }
            )
        )
    if state.get("auditor_feedback"):
        pp.append(f"PREVIOUS AUDIT FAILED: {state['auditor_feedback']}")
    res = await _invoke_structured_llm_with_backoff(
        llm.with_structured_output(_d.ClauseExtractionList, include_raw=True),
        [
            SystemMessage(content="\n\n".join(pp)),
            HumanMessage(content=f"CONTRACT TEXT:\n{st}"),
        ],
    )
    clauses = res["parsed"].clauses if res["parsed"] else []
    usage = getattr(res["raw"], "usage_metadata", {}) or {}
    return {
        "extracted_clauses": clauses,
        "executive_summary": _build_executive_summary(
            clauses,
            _d.CompositeDeonticEnvelope(**ed) if isinstance(ed, dict) else None,
            _d.ContractASTGraph(**ad) if isinstance(ad, dict) else None,
            persona,
            language,
        ),
        "pii_scrub": pdict,
        "selected_model": mdl,
        "model_routing_reason": rsn,
        "prompt_tokens": usage.get("input_tokens", 0),
        "completion_tokens": usage.get("output_tokens", 0),
    }


async def risk_assessor_node(state: AgentState) -> dict[str, Any]:
    return await cross_clause_risk_assessor_node(state)


async def counterfactual_auditor_node(state: AgentState) -> dict[str, Any]:
    """Node 4 (0 LLM tokens): Enforces verbatim quote, active lineage, envelope, and non-trivial redline."""
    rt = state["raw_text"]
    pd, ad, ed = (
        state.get("pii_scrub") or {},
        state.get("contract_ast") or {},
        state.get("deontic_envelope"),
    )
    mt = (
        rm
        if isinstance(pd, dict) and isinstance(rm := pd.get("masked_text", rt), str)
        else rt
    )
    at = (
        ra
        if isinstance(ad, dict) and isinstance(ra := ad.get("scrubbed_text", mt), str)
        else mt
    )
    surfs = (rt, mt, at)
    aids = {s.node_id for s in (state.get("retrieved_statutes") or [])}
    env = _d.CompositeDeonticEnvelope(**ed) if isinstance(ed, dict) else None
    sh_tgt = (
        {tr["target_clause_id"]: tr for tr in (ad.get("shadow_override_traps") or [])}
        if isinstance(ad, dict)
        else {}
    )
    pend = set(env.pending_commencement_node_ids) if env else set()
    fails, upd, hrej = list[str](), list[_d.ClauseAudit](), 0
    for cl in state["extracted_clauses"]:
        ok = hal = False
        ok = True
        if not cl.exact_quote or not any(cl.exact_quote in s for s in surfs):
            fails.append(
                f"[Invariant-A Verbatim Quote] {cl.clause_id}: exact_quote is not a verbatim substring."
            )
            ok, hal = False, True
        if cl.overriding_clause_quote and not any(
            cl.overriding_clause_quote in s for s in surfs
        ):
            fails.append(
                f"[Invariant-A Override Quote] {cl.clause_id}: overriding_clause_quote is not verbatim."
            )
            ok, hal = False, True
        allow = (
            aids | pend
            if (
                cl.is_pre_commencement_advisory
                or cl.deontic_modality == "PRE_COMMENCEMENT_ADVISORY"
            )
            else aids
        )
        if (
            allow
            and cl.violated_statute_ids
            and (stale := [sid for sid in cl.violated_statute_ids if sid not in allow])
        ):
            fails.append(
                f"[Invariant-B Temporal Lineage] {cl.clause_id}: cited statute(s) {stale} are NOT active on reference_date."
            )
            ok, hal = False, True
        hrej += int(hal)
        rc = cl.recommended_redline.strip()
        if not rc:
            fails.append(
                f"[Invariant-D Non-Trivial Mutation] {cl.clause_id}: recommended_redline is empty."
            )
            ok = False
        elif (
            cl.severity != _d.RiskSeverity.LOW or cl.violated_statute_ids
        ) and rc.lower() == cl.exact_quote.strip().lower():
            fails.append(
                f"[Invariant-D Non-Trivial Mutation] {cl.clause_id}: recommended_redline duplicates exact_quote verbatim."
            )
            ok = False
        if env and (cl.severity != _d.RiskSeverity.LOW or cl.violated_statute_ids):
            eh, ed_v = extract_numeric_sla_from_text(rc)
            for mk, sv, fn, u in (
                (
                    "incident_notice_max_hours",
                    cl.proposed_notice_hours
                    if cl.proposed_notice_hours is not None
                    else eh,
                    "proposed_notice_hours",
                    "h",
                ),
                (
                    "full_report_max_days",
                    cl.proposed_report_days
                    if cl.proposed_report_days is not None
                    else ed_v,
                    "proposed_report_days",
                    "d",
                ),
            ):
                if (
                    (b := env.resolved_bounds.get(mk)) is not None
                    and sv is not None
                    and sv > float(b.strictest_value)
                ):
                    fails.append(
                        f"[Invariant-C Deontic Envelope] {cl.clause_id}: {fn}={sv}{u} violates strictest bound <= {float(b.strictest_value)}{u} ({b.dominating_regime} {b.dominating_citation})."
                    )
                    ok = False
            if "processor_direct_liability" in env.resolved_bounds and any(
                k in rc.lower()
                for k in ("zero statutory liability", "bear no statutory liability")
            ):
                fails.append(
                    f"[Invariant-C Deontic Envelope] {cl.clause_id}: redline retains forbidden statutory liability waiver."
                )
                ok = False
        if (tr := sh_tgt.get(cl.clause_id)) and cl.severity != _d.RiskSeverity.LOW:
            ocid, rl = tr["overriding_clause_id"], cl.recommended_redline.lower()
            if not (
                cl.addresses_shadow_override
                or ocid.lower() in rl
                or any(k in rl for k in _NEUT_KWS)
            ):
                fails.append(
                    f"[Invariant-C Shadow Override] {cl.clause_id}: hostile OVERRIDES_NOTWITHSTANDING trap from {ocid} is not neutralized in recommended_redline."
                )
                ok = False
        upd.append(cl.model_copy(update={"satisfies_deontic_envelope": ok}))
    att = state.get("retry_count", 0) + 1
    out: dict[str, Any] = {
        "extracted_clauses": upd,
        "is_grounded": not fails,
        "auditor_feedback": " | ".join(fails)
        if fails
        else "All 4 counterfactual & verbatim invariants verified.",
        "counterfactual_log": [
            *(state.get("counterfactual_log") or []),
            {"attempt": att, "passed": not fails, "failures": fails},
        ],
        "hallucination_rejections": hrej,
        "prompt_tokens": 0,
        "completion_tokens": 0,
    }
    if fails:
        out["retry_count"] = att
    return out


async def citation_auditor_node(state: AgentState) -> dict[str, Any]:
    return await counterfactual_auditor_node(state)


async def redline_manifest_node(state: AgentState) -> dict[str, Any]:
    isha = _rl.sha256_hex(state["raw_text"])
    ret, ed = state.get("retrieved_statutes") or [], state.get("deontic_envelope") or {}
    as_of = (
        date.fromisoformat(rr) if (rr := state.get("reference_date")) else date.today()
    )
    regs = (
        normalize_regimes(state.get("regimes")) if state.get("regimes") else ["ACT_709"]
    )
    sc = state.get("territorial_scope") or _d.TerritorialScope.ALL_MALAYSIA.value
    gsha = _rl.sha256_hex(
        _rl.canonical_json(
            {
                "active_node_ids": sorted(s.node_id for s in ret),
                "envelope_hash": ed.get("envelope_hash", "")
                if isinstance(ed, dict)
                else "",
                "as_of_date": as_of.isoformat(),
            }
        )
    )
    tid, mdl = (
        state.get("trace_id") or f"span-{uuid.uuid4().hex[:8]}",
        state.get("selected_model"),
    )
    tel = compute_telemetry_summary(
        state.get("prompt_tokens", 0),
        state.get("completion_tokens", 0),
        0.0,
        state.get("retry_count", 0),
        bool(state.get("is_grounded", False) or state.get("is_abstained", False)),
        trace_id=tid,
        model_name=mdl,
    )
    msha = _rl.sha256_hex(
        _rl.canonical_json(
            {
                "document_id": state["document_id"],
                "input_doc_sha256": isha,
                "graph_state_hash": gsha,
                "as_of_date": as_of.isoformat(),
                "regimes": regs,
                "total_tokens": tel.total_tokens,
            }
        )
    )
    cids = sorted(
        {sid for c in state.get("extracted_clauses", []) for sid in c.source_span_ids}
        | {sp.span_id for s in ret for sp in s.source_spans}
    )
    man = _d.ComplianceAttestationManifest(
        manifest_id=f"ATT-{msha[:10].upper()}-{tid[-6:].upper()}",
        document_id=state["document_id"],
        input_doc_sha256=isha,
        graph_state_hash=gsha,
        as_of_date=as_of,
        regimes=regs,
        territorial_scope=sc,
        is_verified_grounded=tel.is_verified_grounded,
        retry_count=tel.retry_count,
        estimated_cost_usd=tel.estimated_cost_usd,
        estimated_cost_myr=tel.estimated_cost_myr,
        total_tokens=tel.total_tokens,
        model_used=mdl,
        trace_id=tid,
        citation_span_ids=cids,
        manifest_sha256=msha,
    )
    return {
        "trace_id": tid,
        "attestation_manifest": man.model_dump(mode="json"),
        "prompt_tokens": 0,
        "completion_tokens": 0,
    }


def route_after_retrieval(state: AgentState) -> str:
    return (
        "redline_manifest"
        if state.get("is_abstained")
        else "cross_clause_risk_assessor"
    )


def route_after_audit(state: AgentState) -> str:
    return (
        END
        if state["is_grounded"] or state.get("retry_count", 0) >= MAX_RETRIES
        else "risk_assessor"
    )


def _route_after_counterfactual_audit(state: AgentState) -> str:
    return (
        "redline_manifest"
        if state["is_grounded"] or state.get("retry_count", 0) >= MAX_RETRIES
        else "cross_clause_risk_assessor"
    )


def build_compliance_graph():
    wf = StateGraph(AgentState)
    for nm, fn in (
        ("contract_ast_ingestor", contract_ast_ingestor_node),
        ("deontic_temporal_retriever", deontic_temporal_retriever_node),
        ("cross_clause_risk_assessor", cross_clause_risk_assessor_node),
        ("counterfactual_auditor", counterfactual_auditor_node),
        ("redline_manifest", redline_manifest_node),
    ):
        wf.add_node(nm, fn)
    wf.set_entry_point("contract_ast_ingestor")
    wf.add_edge("contract_ast_ingestor", "deontic_temporal_retriever")
    wf.add_conditional_edges(
        "deontic_temporal_retriever",
        route_after_retrieval,
        {
            "cross_clause_risk_assessor": "cross_clause_risk_assessor",
            "redline_manifest": "redline_manifest",
        },
    )
    wf.add_edge("cross_clause_risk_assessor", "counterfactual_auditor")
    wf.add_conditional_edges(
        "counterfactual_auditor",
        _route_after_counterfactual_audit,
        {
            "cross_clause_risk_assessor": "cross_clause_risk_assessor",
            "redline_manifest": "redline_manifest",
        },
    )
    wf.add_edge("redline_manifest", END)
    return wf.compile()
