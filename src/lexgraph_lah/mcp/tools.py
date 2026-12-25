import asyncio
import base64
import concurrent.futures
from collections.abc import Callable
from datetime import date
from typing import Any

from lexgraph_lah.agents.graph import build_compliance_graph
from lexgraph_lah.compliance.deal_room_verifier import verify_deal_room_coherence
from lexgraph_lah.compliance.pdpa_scanner import scan_pdpa_compliance
from lexgraph_lah.compliance.regulatory_pack import compile_regulatory_pack
from lexgraph_lah.compliance.sectors import laws_to_check
from lexgraph_lah.compliance.sla_cascade import compile_incident_playbook
from lexgraph_lah.core.clock import today
from lexgraph_lah.deal_room.round_diff_snapshots import build_clause_snapshots
from lexgraph_lah.deal_room.store import default_deal_room_store
from lexgraph_lah.drafting.omnibus_addendum import compile_omnibus_addendum
from lexgraph_lah.graph.bilingual_critic import audit_bilingual_divergence
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.diff_engine import (
    diff_statute_lineage,
    evaluate_contract_delta_impact,
)
from lexgraph_lah.graph.portfolio_scanner import scan_portfolio_blast_radius
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.hitl.review_store import default_hitl_review_ledger
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.mcp.round_diff_tools import (
    ROUND_DIFF_MCP_TOOL_DEFINITIONS,
    dispatch_round_diff_mcp_tool,
    resolve_mcp_tenant,
)
from lexgraph_lah.mcp.v2_tools import V2_MCP_TOOL_DEFINITIONS, dispatch_v2_mcp_tool
from lexgraph_lah.mcp.v21_tools import V21_MCP_TOOL_DEFINITIONS, dispatch_v21_mcp_tool
from lexgraph_lah.middleware.pii_scrubber import (
    default_pii_session_store,
    scrub_malaysian_pii,
)
from lexgraph_lah.negotiation.counter_docx_compiler import (
    compile_counter_redline_docx,
)
from lexgraph_lah.negotiation.docx_redline_critic import (
    analyze_counterparty_docx_redlines,
)
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.schemas.state import AgentState
from lexgraph_lah.security.attestation_ledger import default_attestation_ledger
from lexgraph_lah.security.doc_firewall import scan_document_security

_PRIMS: dict[str, dict[str, Any]] = {
    "s": {"type": "string"},
    "d": {"type": "string", "format": "date"},
    "n": {"type": "number"},
    "b": {"type": "boolean"},
    "a": {"type": "array", "items": {"type": "string"}},
    "o": {"type": "object"},
    "os": {"type": "array", "items": {"type": "object"}},
    "sc": {"type": "string", "enum": [x.value for x in _d.TerritorialScope]},
    "pe": {"type": "string", "enum": [x.value for x in _d.OutputPersona]},
    "sd": {"type": "string", "default": "default-tenant"},
    "bf": {"type": "boolean", "default": False},
}


def _parse_prop(spec: str) -> dict[str, Any]:
    if spec in _PRIMS:
        return dict(_PRIMS[spec])
    if spec.startswith("{"):
        import json

        return dict(json.loads(spec))
    raise ValueError(f"Unknown MCP schema spec: {spec}")


def _parse_mcp_defs(raw: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for line in raw.strip().splitlines():
        name, req_s, props_s, desc = line.split("|", 3)
        props = {
            kv.split("=", 1)[0]: _parse_prop(kv.split("=", 1)[1])
            for kv in props_s.split(";")
            if kv
        }
        schema: dict[str, Any] = {"type": "object", "properties": props}
        if req_s != "-":
            schema["required"] = req_s.split(",") if req_s else []
        out.append({"name": name, "description": desc, "inputSchema": schema})
    return out


_MCP_TOOL_DSL = r"""
lexgraph_pdpa_compliance_scan|raw_text|document_id=s;raw_text=s;as_of_date=d;territorial_scope=sc;persona=pe|Scans contract or policy text against Malaysian PDPA 2010 [Act 709] & 2024 Amendment provisions after pre-flight Malaysian PII scrubbing, returning structured gap citations with SourceSpan IDs.
lexgraph_point_in_time_search|query|query=s;as_of_date=d;territorial_scope=s;abstention_threshold={"type":"number","default":0.78}|Executes bilingual (BM/EN/code-switched) point-in-time Malaysian statutory retrieval with 5-tier authority reranking, territorial scope isolation, and 0.78 Abstention Gate.
lexgraph_pii_scrub|text|text=s|Masks Malaysian NRIC, Passport, Phone, Email, and SSM registration numbers into typed placeholders.
resolve_deontic_envelope|regimes|regimes={"type":"array","items":{"type":"string"}};as_of_date=d;territorial_scope=sc|Zero-token O(V + E) Deontic Conflict Solver that resolves the Strictest Composite Statutory Envelope across colliding Malaysian regimes (Act 709 PDPA, Act 854 Cyber Security Act & P.U.(A) 220/2024, BNM RMiT, Act 265, Sabah Cap. 67, Sarawak Cap. 76, Labuan Act 704, Act 136, and Act 658) as of a specific point-in-time date and territorial scope.
detect_contract_shadow_overrides|raw_text|document_id=s;raw_text=s|Builds the Intra-Contract Dependency Graph (DEFINES_TERM, OVERRIDES_NOTWITHSTANDING, CROSS_REFERENCES) after reversible Malaysian PII vault scrubbing to detect hostile 'Notwithstanding' / 'Walau apa pun' shadow override traps and narrow definition traps.
audit_and_redline_contract|raw_text|document_id=s;raw_text=s;regimes=a;as_of_date=d;territorial_scope=sc;persona=pe;language={"type":"string","enum":["bm","ms","en","bilingual"]}|Executes the full 5-node Multi-Regime Counterfactual Compliance & Redline workflow (Contract AST -> Deontic Retriever -> Cross-Clause Assessor -> Counterfactual Auditor -> Cryptographic Attestation Manifest) with zero-PII guarantees.
diff_statutory_versions|provision_id,from_date,to_date|provision_id=s;from_date=d;to_date=d;contract_text=s;territorial_scope=sc;regimes=a;persona=pe|Zero-token bi-temporal statutory diff engine comparing a Malaysian statutory or P.U. gazette provision between `from_date` and `to_date` across AMENDED_BY and REPEALED_BY chains, with optional Contract Delta-Audit regression evaluation.
audit_bilingual_crosswalk|-|node_id=s;as_of_date=d;en_text=s;bm_text=s;authoritative_language={"type":"string","enum":["ms","bm","en"]};act_name=s;act_number=s;section_code=s|Zero-token Act 388 s. 63 Bilingual Divergence Critic inspecting paired Bahasa Melayu and English statutory SourceSpans for deontic modality mismatches, numeric/deadline discrepancies, RM penalty ceiling differences, and missing sub-clauses.
scan_document_security|-|document_id=s;raw_text=s;docx_base64=s;pdf_base64=s;filename=s|Zero-token Adversarial Document Sanitizer & Indirect Prompt Injection (IPI) Firewall. Detects hidden OOXML runs (<w:vanish/>, tiny/white fonts, macros/customXml), hidden PDF layers (3 Tr), and EN/BM prompt/statutory spoof overrides before ContractASTGraph ingestion.
scan_portfolio_blast_radius|from_date,to_date,contracts|from_date=d;to_date=d;contracts=CONTRACTS_SPEC;regimes=a;default_territorial_scope=sc;persona=pe|Zero-token Portfolio Gazette Blast-Radius Scanner evaluating up to 50 contracts between from_date and to_date against intervening statutory amendments, P.U. gazette commencements, and 5-territory deontic bounds with pre-flight PII scrubbing.
verify_compliance_attestation|-|manifest_id=s;raw_text=s;expected_doc_sha256=s;manifest=o|Cryptographically verifies a ComplianceAttestationManifest and its append-only SQLite WAL hash chain against the original contract SHA-256 digest, as_of_date snapshot, and SourceSpan citation IDs.
audit_counterparty_docx_redlines|-|document_id=s;docx_base64={"type":"string","description":"Base64-encoded counterparty redlined .docx binary."};filename=s;baseline_text=s;proposed_text=s;revisions=os;comments=os;as_of_date=d;regimes=a;territorial_scope=sc;audit_session_id=s|Zero-token counterparty OOXML track-changes (<w:ins>, <w:del>, <w:moveFrom>, <w:moveTo>) and comment-thread (<w:commentRangeStart>, word/comments.xml) negotiation critic. Detects IPI spoofing/hidden runs, evaluates baseline vs proposed clauses via DeonticEnvelopeResolver, and returns CounterpartyRedlineDiff + Ed25519 AttestationManifest.
compile_incident_playbook|discovery_timestamp|document_id=s;discovery_timestamp={"type":"string","description":"ISO-8601 incident discovery timestamp (normalized to Asia/Kuala_Lumpur)."};party_role={"type":"string","enum":["DATA_USER_CONTROLLER","NCII_ENTITY","BNM_FINANCIAL_INSTITUTION","PUBLIC_SECTOR_AGENCY_ACT_864"],"default":"DATA_USER_CONTROLLER"};triggered_regimes=a;territorial_scope=sc;as_of_date=d;contract_text=s;clauses=a|Zero-token multi-regulator incident timeline compiler (UTC + Asia/Kuala_Lumpur with Act 388 s. 54 computation-of-time metadata) and sub-processor SLA cascade verifier for Bank Negara Malaysia (2h), NACSA (6h/14d) and the PDPA (72h/7d). Without triggered_regimes, the party's role decides which laws apply.
record_hitl_review|clause_id,decision,original_clause_text,rationale|tenant_id=sd;audit_session_id=s;manifest_id=s;document_id=s;clause_id=s;decision={"type":"string","enum":["ACCEPT_REDLINE","MODIFY_REDLINE","REJECT_FALSE_POSITIVE","ESCALATE_TO_COUNSEL"]};original_clause_text=s;recommended_redline=s;counsel_modified_text=s;rationale=s;statutory_node_ids=a;regimes=a;as_of_date=d;territorial_scope=sc;reviewer_id=s|Records a practitioner Human-in-the-Loop (HITL) clause adjudication (ACCEPT_REDLINE, MODIFY_REDLINE, REJECT_FALSE_POSITIVE, ESCALATE_TO_COUNSEL) after mandatory Malaysian PII scrubbing and signs the entry into the Ed25519 AttestationLedger for golden regression export.
compile_counter_redline_docx||document_id=s;audit_session_id=s;tenant_id=s;docx_base64=s;filename=s;diff=o;baseline_text=s;proposed_text=s;revisions=os;comments=os;dispositions=o;counsel_author=s;counsel_initials=s;as_of_date=d;regimes=a;territorial_scope=sc;rehydrate_pii=b;use_tenant_playbook=b;preferred_playbook_tier={"type":"string","enum":["TIER_1_PREFERRED","TIER_2_FALLBACK","TIER_3_STATUTORY_FLOOR"]}|Zero-token round-trip Counterparty .docx Compiler ($0.00 USD / 0 LLM tokens). Mutates counterparty .docx OOXML track changes (<w:del>, <w:ins>, word/comments.xml) or synthesizes a counter-markup .docx from baseline/proposed text or CounterpartyRedlineDiff, applying counsel dispositions, bilingual statutory remediations or Tenant Playbook fallbacks, strict tenant-bound PII re-hydration, and Ed25519 AttestationLedger signing.
verify_deal_room_coherence|documents|packet_id=s;documents={"type":"array","minItems":2,"maxItems":15,"items":{"type":"object"}};as_of_date=d;regimes=a;territorial_scope=sc;audit_session_id=s;tenant_id=s|Zero-token Multi-Document Deal-Room Coherence Verifier ($0.00 USD / 0 LLM tokens). Analyzes 2..15 linked transaction documents (MSA, DPA, SLA_SCHEDULE, SUBPROCESSOR_FLOWDOWN, SOW_PRICING, AMENDMENT_SIDE_LETTER, CORPORATE_GUARANTEE) after firewall scanning and shared tenant PII vaulting to detect PRECEDENCE_INVERSION, CROSS_CONTRACT_FLOWDOWN_GAP, DEFINED_TERM_DRIFT, SPLIT_CONSIDERATION_FISCAL_TRAP, and TERRITORIAL_JURISDICTION_SPLIT with minimal conflict witnesses and Ed25519 attestation.
compile_deal_room_omnibus_addendum|packet_id|packet_id=s;tenant_id=sd;rehydrate_pii=bf;documents={"type":"array","minItems":2,"maxItems":15,"description":"Optional inline packet documents if packet_id is not yet saved.","items":{"type":"object"}};as_of_date=d;regimes=a;territorial_scope=s|Zero-token deterministic Bilingual (EN/BM) OOXML Omnibus Statutory Variation & Flow-Down Addendum .docx generator for a verified Deal-Room packet ($0.00 USD).
compile_regulatory_filing_pack|discovery_timestamp|document_id=s;discovery_timestamp=s;execution_date=d;party_role={"type":"string","enum":["DATA_USER_CONTROLLER","NCII_ENTITY","BNM_FINANCIAL_INSTITUTION","PUBLIC_SECTOR_AGENCY_ACT_864"],"default":"DATA_USER_CONTROLLER"};triggered_regimes=a;territorial_scope=s;as_of_date=d;organization_name=s;dpo_contact=s;incident_summary=s;transaction_value_myr=n;audit_session_id=s;rehydrate_pii=bf;format={"type":"string","enum":["json","docx","lexpack"],"default":"json"};tenant_id=sd|Drafts of the notices an incident calls for: to the Personal Data Protection Commissioner (72h) and the people affected (7 days after that), NACSA (6h and 14 days) and Bank Negara Malaysia (2h), plus the breach register. The party's role decides which apply. Missing facts are marked as blanks. execution_date adds a stamping sheet, transaction_value_myr an e-invoice checklist.
"""
_PRIMS["CONTRACTS_SPEC"] = {
    "type": "array",
    "minItems": 1,
    "maxItems": 50,
    "items": {
        "type": "object",
        "properties": {
            "contract_id": {"type": "string"},
            "document_id": {"type": "string"},
            "title": {"type": "string"},
            "text": {"type": "string"},
            "raw_text": {"type": "string"},
            "territorial_scope": _PRIMS["sc"],
            "regimes": _PRIMS["a"],
        },
    },
}

MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    *_parse_mcp_defs(_MCP_TOOL_DSL),
    *ROUND_DIFF_MCP_TOOL_DEFINITIONS,
    *V2_MCP_TOOL_DEFINITIONS,
    *V21_MCP_TOOL_DEFINITIONS,
]

_SEVERITY_RANK: dict[_d.RiskSeverity, int] = {
    _d.RiskSeverity.LOW: 1,
    _d.RiskSeverity.MEDIUM: 2,
    _d.RiskSeverity.HIGH: 3,
    _d.RiskSeverity.CRITICAL: 4,
}


def _d_opt(args: dict[str, Any], key: str) -> date | None:
    return date.fromisoformat(args[key]) if args.get(key) else None


def _h_pdpa(args: dict[str, Any]) -> dict[str, Any]:
    req = _d.PDPAComplianceScanRequest(
        document_id=args.get("document_id", "MCP-SCAN-001"),
        raw_text=args["raw_text"],
        as_of_date=_d_opt(args, "as_of_date"),
        territorial_scope=_d.TerritorialScope(
            args.get("territorial_scope", _d.TerritorialScope.ALL_MALAYSIA.value)
        ),
        persona=_d.OutputPersona(
            args.get("persona", _d.OutputPersona.PRACTITIONER.value)
        ),
    )
    return scan_pdpa_compliance(req).model_dump(mode="json")


def _h_search(args: dict[str, Any]) -> dict[str, Any]:
    return (
        get_default_temporal_store()
        .search_with_abstention(
            query=args["query"],
            as_of_date=_d_opt(args, "as_of_date") or today(),
            territorial_scope=args.get("territorial_scope"),
            abstention_threshold=float(args.get("abstention_threshold", 0.78)),
        )
        .model_dump(mode="json")
    )


def _h_envelope(args: dict[str, Any]) -> dict[str, Any]:
    return (
        DeonticEnvelopeResolver(get_default_temporal_store())
        .resolve(
            regimes=args.get("regimes"),
            as_of_date=_d_opt(args, "as_of_date") or today(),
            territorial_scope=args.get(
                "territorial_scope", _d.TerritorialScope.ALL_MALAYSIA.value
            ),
        )
        .model_dump(mode="json")
    )


def _h_ast(args: dict[str, Any]) -> dict[str, Any]:
    doc_id, raw_text = args.get("document_id", "MCP-AST-001"), args["raw_text"]
    sec_report = scan_document_security(document_id=doc_id, raw_text=raw_text)
    clean = (
        sec_report.sanitized_text
        if sec_report.findings
        else (sec_report.sanitized_text or raw_text)
    )
    ast_graph, _ = build_contract_ast(
        document_id=doc_id, raw_text=clean, token_style="vault"
    )
    payload = ast_graph.model_dump(mode="json")
    payload["security_findings"] = [
        f.model_dump(mode="json") for f in sec_report.findings
    ]
    payload["security_report"] = sec_report.model_dump(mode="json")
    return payload


def _h_diff(args: dict[str, Any]) -> dict[str, Any]:
    from_d, to_d, store = (
        date.fromisoformat(args["from_date"]),
        date.fromisoformat(args["to_date"]),
        get_default_temporal_store(),
    )
    payload = diff_statute_lineage(
        provision_id=args["provision_id"], from_date=from_d, to_date=to_d, store=store
    ).model_dump(mode="json")
    if args.get("contract_text"):
        delta_req = _d.ContractDeltaAuditRequest(
            document_id=args.get("document_id", "MCP-DELTA-001"),
            raw_text=args["contract_text"],
            from_date=from_d,
            to_date=to_d,
            regimes=args.get("regimes"),
            territorial_scope=_d.TerritorialScope(
                args.get("territorial_scope", _d.TerritorialScope.ALL_MALAYSIA.value)
            ),
            persona=_d.OutputPersona(
                args.get("persona", _d.OutputPersona.PRACTITIONER.value)
            ),
        )
        payload["contract_delta_audit"] = evaluate_contract_delta_impact(
            delta_req, store=store
        ).model_dump(mode="json")
    return payload


def _h_bilingual(args: dict[str, Any]) -> dict[str, Any]:
    return audit_bilingual_divergence(
        node_id=args.get("node_id"),
        as_of_date=_d_opt(args, "as_of_date"),
        store=get_default_temporal_store(),
        en_text=args.get("en_text"),
        bm_text=args.get("bm_text"),
        authoritative_language=args.get("authoritative_language"),
        act_name=args.get("act_name", ""),
        act_number=args.get("act_number", ""),
        section_code=args.get("section_code", ""),
    ).model_dump(mode="json")


def _h_sec_scan(args: dict[str, Any]) -> dict[str, Any]:
    doc_id, raw_text, filename = (
        args.get("document_id", "MCP-SEC-001"),
        args.get("raw_text"),
        args.get("filename"),
    )
    file_bytes: bytes | None = None
    for key, def_name in (("docx_base64", "upload.docx"), ("pdf_base64", "upload.pdf")):
        if args.get(key):
            file_bytes = base64.b64decode(args[key])
            filename = filename or def_name
            break
    if raw_text is None and file_bytes is None:
        raise ValueError(
            "scan_document_security requires 'raw_text', 'docx_base64', or 'pdf_base64'."
        )
    return scan_document_security(
        document_id=doc_id, raw_text=raw_text, file_bytes=file_bytes, filename=filename
    ).model_dump(mode="json")


def _h_portfolio(args: dict[str, Any]) -> dict[str, Any]:
    raw_contracts = args.get("contracts")
    if not isinstance(raw_contracts, list) or not raw_contracts:
        raise ValueError(
            "scan_portfolio_blast_radius requires a non-empty 'contracts' list (max 50)."
        )
    req = _d.PortfolioBlastRadiusRequest(
        from_date=date.fromisoformat(args["from_date"]),
        to_date=date.fromisoformat(args["to_date"]),
        contracts=[_d.PortfolioContractInput(**item) for item in raw_contracts],
        regimes=args.get("regimes"),
        default_territorial_scope=_d.TerritorialScope(
            args.get(
                "default_territorial_scope", _d.TerritorialScope.ALL_MALAYSIA.value
            )
        ),
        persona=_d.OutputPersona(
            args.get("persona", _d.OutputPersona.PRACTITIONER.value)
        ),
    )
    return scan_portfolio_blast_radius(
        req, store=get_default_temporal_store()
    ).model_dump(mode="json")


def _h_attest(args: dict[str, Any]) -> dict[str, Any]:
    m_arg = args.get("manifest")
    return default_attestation_ledger.verify(
        manifest_id=args.get("manifest_id"),
        raw_text=args.get("raw_text"),
        expected_doc_sha256=args.get("expected_doc_sha256"),
        manifest=_d.ComplianceAttestationManifest(**m_arg)
        if isinstance(m_arg, dict)
        else None,
    ).model_dump(mode="json")


def _h_neg_diff(args: dict[str, Any]) -> dict[str, Any]:
    raw_b64 = args.get("docx_base64")
    return analyze_counterparty_docx_redlines(
        document_id=args.get("document_id", "MCP-NEG-001"),
        docx_bytes=base64.b64decode(raw_b64, validate=True) if raw_b64 else None,
        filename=args.get("filename"),
        revisions=[
            _d.RedlineRevisionInput(**r) if isinstance(r, dict) else r
            for r in (args.get("revisions") or [])
        ]
        or None,
        baseline_text=args.get("baseline_text"),
        proposed_text=args.get("proposed_text"),
        comments=[
            _d.CommentAnnotation(**c) if isinstance(c, dict) else c
            for c in (args.get("comments") or [])
        ]
        or None,
        as_of_date=_d_opt(args, "as_of_date"),
        regimes=args.get("regimes"),
        territorial_scope=args.get("territorial_scope"),
        audit_session_id=args.get("audit_session_id"),
    ).model_dump(mode="json")


def _h_playbook(args: dict[str, Any]) -> dict[str, Any]:
    return compile_incident_playbook(
        _d.IncidentPlaybookRequest.model_validate(
            {k: v for k, v in args.items() if v is not None}
        )
    ).model_dump(mode="json")


def _h_hitl(args: dict[str, Any]) -> dict[str, Any]:
    return default_hitl_review_ledger.record_review(
        _d.HITLReviewRequest.model_validate(
            {k: v for k, v in args.items() if k != "tenant_id" and v is not None}
        ),
        tenant_id=str(args.get("tenant_id") or "default-tenant"),
    ).model_dump(mode="json")


def _h_counter_docx(args: dict[str, Any]) -> dict[str, Any]:
    req_m = _d.CounterRedlineCompileRequest.model_validate(
        {k: v for k, v in args.items() if k != "tenant_id" and v is not None}
    )
    _, res = compile_counter_redline_docx(
        document_id=req_m.document_id,
        docx_bytes=base64.b64decode(req_m.docx_base64, validate=True)
        if req_m.docx_base64
        else None,
        filename=req_m.filename,
        diff=req_m.diff,
        baseline_text=req_m.baseline_text,
        proposed_text=req_m.proposed_text,
        revisions=req_m.revisions,
        comments=req_m.comments,
        dispositions=req_m.dispositions,
        counsel_author=req_m.counsel_author,
        counsel_initials=req_m.counsel_initials,
        as_of_date=req_m.as_of_date,
        regimes=req_m.regimes,
        territorial_scope=req_m.territorial_scope,
        tenant_id=str(args.get("tenant_id") or "default-tenant"),
        audit_session_id=req_m.audit_session_id,
        rehydrate_pii=req_m.rehydrate_pii,
        use_tenant_playbook=req_m.use_tenant_playbook,
        preferred_playbook_tier=req_m.preferred_playbook_tier,
    )
    return res.model_dump(mode="json")


def _h_deal_room(args: dict[str, Any]) -> dict[str, Any]:
    deal_req = _d.DealRoomVerifyRequest.model_validate(
        {k: v for k, v in args.items() if k != "tenant_id" and v is not None}
    )
    tenant = resolve_mcp_tenant(args)
    eff_round, prev_pid = int(deal_req.round_number or 1), deal_req.previous_packet_id
    if prev_pid:
        parent = default_deal_room_store.get_packet(prev_pid, tenant_id=tenant)
        if parent is None:
            raise ValueError(
                f"Previous packet '{prev_pid}' not found for tenant '{tenant}'."
            )
        eff_round = max(eff_round, parent.round_number + 1)
        deal_req.audit_session_id = deal_req.audit_session_id or parent.audit_session_id
    analyzed: list[Any] = []
    rep = verify_deal_room_coherence(deal_req, tenant_id=tenant, out_analyzed=analyzed)
    default_deal_room_store.save_packet(
        tenant_id=tenant,
        request=deal_req,
        report=rep,
        round_number=eff_round,
        previous_packet_id=prev_pid,
        clause_snapshots=build_clause_snapshots(analyzed),
    )
    return rep.model_dump(mode="json")


def _h_omnibus(args: dict[str, Any]) -> dict[str, Any]:
    packet_id, tenant = (
        str(args["packet_id"]),
        str(args.get("tenant_id") or "default-tenant"),
    )
    rehydrate = bool(args.get("rehydrate_pii", False))
    rec = default_deal_room_store.get_packet(packet_id, tenant_id=tenant)
    if rec is None and args.get("documents"):
        deal_req = _d.DealRoomVerifyRequest.model_validate(
            {
                k: v
                for k, v in args.items()
                if k not in {"tenant_id", "rehydrate_pii"} and v is not None
            }
        )
        rec = default_deal_room_store.save_packet(
            tenant_id=tenant,
            request=deal_req,
            report=verify_deal_room_coherence(deal_req, tenant_id=tenant),
        )
    if rec is None:
        raise ValueError(
            f"Deal-Room packet '{packet_id}' not found for tenant '{tenant}'."
        )
    docx_bytes, meta = compile_omnibus_addendum(
        rec,
        tenant_id=tenant,
        rehydrate_pii=rehydrate,
        pii_store=default_pii_session_store,
        ledger=default_attestation_ledger,
    )
    return {
        "packet_id": packet_id,
        "filename": f"{packet_id}-omnibus-addendum.docx",
        "docx_base64": base64.b64encode(docx_bytes).decode("ascii"),
        "metadata": meta,
        "telemetry": {
            "total_tokens": 0,
            "estimated_cost_usd": 0.0,
            "estimated_cost_myr": 0.0,
        },
    }


def _h_reg_pack(args: dict[str, Any]) -> dict[str, Any]:
    tenant = str(args.get("tenant_id") or "default-tenant")
    pack_req = _d.RegulatoryPackRequest.model_validate(
        {k: v for k, v in args.items() if k != "tenant_id" and v is not None}
    )
    pack_resp, artifact = compile_regulatory_pack(
        pack_req,
        tenant_id=tenant,
        store=get_default_temporal_store(),
        ledger=default_attestation_ledger,
    )
    payload = pack_resp.model_dump(mode="json")
    if artifact is not None:
        payload["artifact_base64"] = base64.b64encode(artifact).decode("ascii")
    return payload


_SYNC_HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "lexgraph_pdpa_compliance_scan": _h_pdpa,
    "lexgraph_point_in_time_search": _h_search,
    "lexgraph_pii_scrub": lambda a: scrub_malaysian_pii(a["text"]).model_dump(
        mode="json"
    ),
    "resolve_deontic_envelope": _h_envelope,
    "detect_contract_shadow_overrides": _h_ast,
    "diff_statutory_versions": _h_diff,
    "audit_bilingual_crosswalk": _h_bilingual,
    "scan_document_security": _h_sec_scan,
    "scan_portfolio_blast_radius": _h_portfolio,
    "verify_compliance_attestation": _h_attest,
    "audit_counterparty_docx_redlines": _h_neg_diff,
    "compile_incident_playbook": _h_playbook,
    "record_hitl_review": _h_hitl,
    "compile_counter_redline_docx": _h_counter_docx,
    "verify_deal_room_coherence": _h_deal_room,
    "compile_deal_room_omnibus_addendum": _h_omnibus,
    "compile_regulatory_filing_pack": _h_reg_pack,
}


def _dispatch_sync_only(
    tool_name: str, arguments: dict[str, Any]
) -> dict[str, Any] | None:
    if handler := _SYNC_HANDLERS.get(tool_name):
        return handler(arguments)
    if (v2_res := dispatch_v2_mcp_tool(tool_name, arguments)) is not None:
        return v2_res
    if (v21_res := dispatch_v21_mcp_tool(tool_name, arguments)) is not None:
        return v21_res
    return dispatch_round_diff_mcp_tool(tool_name, arguments)


async def dispatch_mcp_tool_async(
    tool_name: str, arguments: dict[str, Any]
) -> dict[str, Any]:
    """Async MCP tool dispatcher compatible with FastAPI routes."""
    if (sync_result := _dispatch_sync_only(tool_name, arguments)) is not None:
        return sync_result
    if tool_name != "audit_and_redline_contract":
        raise ValueError(f"Unknown MCP tool: {tool_name}")

    as_of = _d_opt(arguments, "as_of_date") or today()
    regimes = laws_to_check(arguments["raw_text"], arguments.get("regimes"))
    initial_state: AgentState = {
        "document_id": arguments.get("document_id", "MCP-REDLINE-001"),
        "raw_text": arguments["raw_text"],
        "reference_date": as_of.isoformat(),
        "regimes": regimes,
        "territorial_scope": arguments.get(
            "territorial_scope", _d.TerritorialScope.ALL_MALAYSIA.value
        ),
        "persona": arguments.get("persona", _d.OutputPersona.PRACTITIONER.value),
        "language": arguments.get("language", "bilingual"),
        "extracted_clauses": [],
        "auditor_feedback": "",
        "is_grounded": False,
        "retry_count": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
    }
    final_state = await build_compliance_graph().ainvoke(initial_state)
    clauses = final_state.get("extracted_clauses", [])
    overall = (
        max(clauses, key=lambda c: _SEVERITY_RANK[c.severity]).severity
        if clauses
        else _d.RiskSeverity.LOW
    )
    manifest_payload = final_state.get("attestation_manifest")
    if isinstance(manifest_payload, dict):
        manifest_obj = _d.ComplianceAttestationManifest(**manifest_payload)
        default_attestation_ledger.record(manifest_obj)
        manifest_payload = manifest_obj.model_dump(mode="json")

    return {
        "document_id": initial_state["document_id"],
        "as_of_date": as_of.isoformat(),
        "regimes": regimes,
        "overall_risk": overall.value,
        "is_abstained": bool(final_state.get("is_abstained", False)),
        "is_grounded": bool(final_state.get("is_grounded", False)),
        "executive_summary": final_state.get("executive_summary", ""),
        "findings": [c.model_dump(mode="json") for c in clauses],
        "deontic_envelope": final_state.get("deontic_envelope"),
        "contract_ast": final_state.get("contract_ast"),
        "attestation_manifest": manifest_payload,
        "security_findings": final_state.get("security_findings", []),
        "security_report": final_state.get("security_report"),
        "selected_model": final_state.get("selected_model"),
        "counterfactual_log": final_state.get("counterfactual_log", []),
    }


def dispatch_mcp_tool(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Executes an MCP tool call synchronously and returns JSON-serializable structured output."""
    if (sync_result := _dispatch_sync_only(tool_name, arguments)) is not None:
        return sync_result
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(dispatch_mcp_tool_async(tool_name, arguments))
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(
            asyncio.run, dispatch_mcp_tool_async(tool_name, arguments)
        ).result()
