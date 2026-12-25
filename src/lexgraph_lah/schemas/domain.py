import hashlib
import re
from datetime import date, timedelta
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from lexgraph_lah.schemas.citation import full_citation, short_citation

DEFAULT_LEGAL_DISCLAIMER = (
    "LEGAL INFORMATION NOTICE (NOT LEGAL ADVICE): lexgraph-lah provides automated statutory "
    "information retrieval and compliance gap analysis for Malaysian legislation. Outputs do "
    "not constitute legal advice or establish an advocate and solicitor relationship under the "
    "Legal Profession Act 1976 [Act 166]. Consult a qualified Malaysian Advocate & Solicitor "
    "before relying on these findings for formal regulatory or contractual decisions."
)

_Modality = Literal[
    "OBLIGATION",
    "PROHIBITION",
    "PERMISSION",
    "VOLUNTARY_GUIDELINE",
    "PRE_COMMENCEMENT_ADVISORY",
]
_Op = Literal["<=", ">=", "==", "FORBIDDEN_CLAUSE"]
_RevType = Literal["INS", "DEL", "MOVE_FROM", "MOVE_TO", "REPLACE"]
_Fmt = Literal["docx", "pdf", "text", "xlsx"]
_LangMode = Literal["ms", "bm", "en", "bilingual"]

RedlineClassification = Literal[
    "COMPLIANT_ACCEPT", "DEONTIC_REGRESSION", "COMMENT_CONFLICT", "NEUTRAL_EDIT"
]
PartyRole = Literal[
    "DATA_USER_CONTROLLER",
    "NCII_ENTITY",
    "BNM_FINANCIAL_INSTITUTION",
    "PUBLIC_SECTOR_AGENCY_ACT_864",
]
HITLDecision = Literal[
    "ACCEPT_REDLINE", "MODIFY_REDLINE", "REJECT_FALSE_POSITIVE", "ESCALATE_TO_COUNSEL"
]
CounselDisposition = Literal[
    "ACCEPT_COUNTERPARTY",
    "COUNTER_PROPOSE_FALLBACK",
    "REJECT_REVERT_BASELINE",
    "ESCALATE_COMMENT_ONLY",
]
PlaybookTier = Literal["TIER_1_PREFERRED", "TIER_2_FALLBACK", "TIER_3_STATUTORY_FLOOR"]
DealRoomDocRole = Literal[
    "MSA",
    "DPA",
    "SLA_SCHEDULE",
    "SUBPROCESSOR_FLOWDOWN",
    "SOW_PRICING",
    "AMENDMENT_SIDE_LETTER",
    "CORPORATE_GUARANTEE",
    "UNKNOWN",
]
DealRoomConflictType = Literal[
    "PRECEDENCE_INVERSION",
    "CROSS_CONTRACT_FLOWDOWN_GAP",
    "DEFINED_TERM_DRIFT",
    "SPLIT_CONSIDERATION_FISCAL_TRAP",
    "TERRITORIAL_JURISDICTION_SPLIT",
]
DealRoomEdgeRelation = Literal[
    "TAKES_PRECEDENCE_OVER",
    "AMENDS_SUPERSEDES",
    "GUARANTEES",
    "FLOWS_DOWN_TO",
    "SCHEDULES_CONSIDERATION_FOR",
    "SHARES_DEFINITION_WITH",
    "TERRITORIAL_CONFLICT_WITH",
]


class RiskSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class StatutoryStatus(str, Enum):
    ACTIVE = "ACTIVE"
    AMENDED = "AMENDED"
    REPEALED = "REPEALED"
    GAZETTED_PENDING_COMMENCEMENT = "GAZETTED_PENDING_COMMENCEMENT"
    PASSED_PENDING_COMMENCEMENT = "PASSED_PENDING_COMMENCEMENT"


class TemporalEdgeType(str, Enum):
    VALID_FROM = "VALID_FROM"
    VALID_TO = "VALID_TO"
    AMENDED_BY = "AMENDED_BY"
    REPEALED_BY = "REPEALED_BY"
    REPEALS_UPON_COMMENCEMENT = "REPEALS_UPON_COMMENCEMENT"
    CITES = "CITES"
    AMENDS = "AMENDS"
    REPEALS = "REPEALS"
    SUPERSEDED_BY = "SUPERSEDED_BY"
    PART_OF = "PART_OF"
    HAS_PART = "HAS_PART"
    HAS_CHAPTER = "HAS_CHAPTER"
    HAS_SECTION = "HAS_SECTION"
    HAS_SUBSECTION = "HAS_SUBSECTION"
    HAS_PROVISO = "HAS_PROVISO"
    HAS_ILLUSTRATION = "HAS_ILLUSTRATION"
    HAS_SOURCE_SPAN = "HAS_SOURCE_SPAN"
    HAS_TRANSLATION = "HAS_TRANSLATION"
    BM_EN_EQUIVALENT = "BM_EN_EQUIVALENT"
    AUTHORITATIVE_TEXT = "AUTHORITATIVE_TEXT"
    INTERPRETS = "INTERPRETS"
    APPLIES = "APPLIES"
    DISTINGUISHES = "DISTINGUISHES"
    OVERRULES = "OVERRULES"


class HierarchyLevel(str, Enum):
    ACT = "Act"
    PART = "Part"
    CHAPTER = "Chapter"
    SECTION = "Section"
    SUBSECTION = "Subsection"
    PROVISO = "Proviso"
    ILLUSTRATION = "Illustration"
    CASE = "Case"
    SOURCE_SPAN = "SourceSpan"


class AuthorityTier(int, Enum):
    """Malaysian 7-tier statutory & judicial authority hierarchy."""

    TIER_1_FEDERAL_CONSTITUTION = 1
    TIER_2_ACT_OF_PARLIAMENT = 2
    TIER_2_PRINCIPAL_ACT = 2  # noqa: PIE796 - backward-compatible alias
    TIER_3_SUBSIDIARY_LEGISLATION = 3
    TIER_3_ORDINANCE = 3  # noqa: PIE796 - backward-compatible alias
    TIER_4_FEDERAL_COURT = 4
    TIER_4_SUBSIDIARY_LEGISLATION = 4  # noqa: PIE796 - backward-compatible alias
    TIER_5_COURT_OF_APPEAL = 5
    TIER_5_AGENCY_CIRCULAR = 5  # noqa: PIE796 - backward-compatible alias
    TIER_6_HIGH_COURT = 6
    TIER_7_SUBORDINATE_COURT = 7
    TIER_7_STATUTORY_TRIBUNAL = 7  # noqa: PIE796 - intentional 7-tier synonym


class TerritorialScope(str, Enum):
    PENINSULAR_MALAYSIA = "Peninsular Malaysia"
    SABAH = "Sabah"
    SARAWAK = "Sarawak"
    LABUAN = "Labuan"
    FEDERAL_TERRITORIES = "Federal Territories"
    ALL_MALAYSIA = "All Malaysia"


class OutputPersona(str, Enum):
    PRACTITIONER = "PRACTITIONER"
    RAKYAT = "RAKYAT"


class DeonticModality(str, Enum):
    OBLIGATION = "OBLIGATION"
    PROHIBITION = "PROHIBITION"
    PERMISSION = "PERMISSION"
    VOLUNTARY_GUIDELINE = "VOLUNTARY_GUIDELINE"
    PRE_COMMENCEMENT_ADVISORY = "PRE_COMMENCEMENT_ADVISORY"


class DeonticOperator(str, Enum):
    LTE = "<="
    GTE = ">="
    EQ = "=="
    FORBIDDEN_CLAUSE = "FORBIDDEN_CLAUSE"


class ContractEdgeType(str, Enum):
    DEFINES_TERM = "DEFINES_TERM"
    OVERRIDES_NOTWITHSTANDING = "OVERRIDES_NOTWITHSTANDING"
    CROSS_REFERENCES = "CROSS_REFERENCES"
    SUBJECT_TO = "SUBJECT_TO"
    INCORPORATES_SCHEDULE = "INCORPORATES_SCHEDULE"
    SURVIVES_TERMINATION = "SURVIVES_TERMINATION"


class TelemetrySummary(BaseModel):
    prompt_tokens: int = 0
    cached_prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int
    estimated_cost_usd: float
    estimated_cost_myr: float
    latency_ms: float
    retry_count: int
    is_verified_grounded: bool
    model_name: str | None = None
    trace_id: str | None = None
    cache_hit: bool = False


# --- Internal field mixins (zero JSON-schema drift) ---
class _Disc(BaseModel):
    disclaimer: str = DEFAULT_LEGAL_DISCLAIMER


class _Tel(BaseModel):
    telemetry: TelemetrySummary


class _TelDisc(_Tel, _Disc):
    pass


class _AsOf(BaseModel):
    as_of_date: date


class _AsOfOpt(BaseModel):
    as_of_date: date | None = None


class _Scope(BaseModel):
    territorial_scope: TerritorialScope = TerritorialScope.ALL_MALAYSIA


class _ScopeReq(BaseModel):
    territorial_scope: TerritorialScope


class _DocId(BaseModel):
    document_id: str


class _Regimes(BaseModel):
    regimes: list[str] = Field(default_factory=list)


class _RegimesOpt(BaseModel):
    regimes: list[str] | None = None


class _Dates(BaseModel):
    from_date: date
    to_date: date


class _ActRef(BaseModel):
    act_name: str
    act_number: str
    section_code: str

    @computed_field  # type: ignore[prop-decorator]
    @property
    def citation(self) -> str:
        """ "Act 709 s. 12B", for people; `section_code` is the corpus's own key."""
        return short_citation(self.act_number, self.section_code)


class _ProvRef(_ActRef):
    provision_id: str


class _Persona(BaseModel):
    persona: OutputPersona = OutputPersona.PRACTITIONER


class _SessOpt(BaseModel):
    audit_session_id: str | None = None


class _AttCore(_DocId, _AsOf, _Regimes):
    input_doc_sha256: str
    graph_state_hash: str
    territorial_scope: str = TerritorialScope.ALL_MALAYSIA.value
    is_verified_grounded: bool = True
    retry_count: int = 0
    estimated_cost_usd: float = 0.0
    estimated_cost_myr: float = 0.0
    total_tokens: int = 0
    model_used: str | None = None
    trace_id: str | None = None
    citation_span_ids: list[str] = Field(default_factory=list)
    signature_b64: str = ""
    signing_key_id: str = ""
    signature_algorithm: str = "Ed25519"


class _DRPacketBase(BaseModel):
    packet_id: str
    tenant_id: str
    audit_session_id: str
    as_of_date: date
    document_count: int
    conflict_count: int
    overall_risk: RiskSeverity
    is_coherent: bool
    round_number: int = Field(default=1, ge=1)
    previous_packet_id: str | None = None
    updated_at: str


class SourceSpan(BaseModel):
    """Where a statement comes from: a statute, a judgment, a guideline or a contract clause."""

    model_config = ConfigDict(frozen=True)
    span_id: str
    doc_id: str = ""
    source_uri: str = ""
    act_number: str = ""
    section_id: str = ""
    canonical_citation: str = ""
    language: str = "en"
    pdf_page: int = Field(default=1, ge=1)
    start_char: int = Field(default=0, ge=0)
    end_char: int = Field(default=1, ge=1)
    char_offset_start: int = Field(default=0, ge=0)
    char_offset_end: int = Field(default=1, ge=1)
    content_sha256: str = ""
    sha256_hash: str = ""
    text: str = ""
    # `text` quotes the source word for word at `pdf_page`; otherwise it is a summary.
    verbatim: bool = False

    @model_validator(mode="before")
    @classmethod
    def _sync_provenance_fields(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        d = dict(data)
        d["doc_id"] = doc_id = d.get("doc_id") or d.get("act_number") or "MY-STATUTE"
        d["act_number"] = act_no = d.get("act_number") or doc_id
        d["section_id"] = sec_id = (
            d.get("section_id") or d.get("canonical_citation") or "SEC-1"
        )
        if not d.get("canonical_citation"):
            d["canonical_citation"] = short_citation(act_no, sec_id)
        if not d.get("source_uri"):
            slug = (
                re.sub(r"[^a-z0-9]+", "-", str(doc_id).lower()).strip("-") or "statute"
            )
            d["source_uri"] = f"https://lom.agc.gov.my/ilims/{slug}"
        sv = (
            d["start_char"]
            if "start_char" in d and "char_offset_start" not in d
            else (
                d["char_offset_start"]
                if "char_offset_start" in d and "start_char" not in d
                else d.get("start_char", d.get("char_offset_start", 0))
            )
        )
        d["start_char"] = d["char_offset_start"] = sv
        txt = str(d.get("text", "")).strip()
        def_end = max(int(sv) + 1, int(sv) + len(txt))
        ev = (
            d["end_char"]
            if "end_char" in d and "char_offset_end" not in d
            else (
                d["char_offset_end"]
                if "char_offset_end" in d and "end_char" not in d
                else d.get("end_char", d.get("char_offset_end", def_end))
            )
        )
        d["end_char"] = d["char_offset_end"] = ev
        dig = d.get("content_sha256") or d.get("sha256_hash") or ""
        if not dig:
            basis = txt or (
                f"{act_no}:{sec_id}:{d.get('language', 'en')}:{d.get('pdf_page', 1)}:{sv}:{ev}"
            )
            dig = hashlib.sha256(basis.encode("utf-8")).hexdigest()
        d["content_sha256"] = d["sha256_hash"] = dig
        if not d.get("span_id"):
            d["span_id"] = f"SPAN-{dig[:12]}"
        return d

    @model_validator(mode="after")
    def _validate_offsets_and_hash(self) -> "SourceSpan":
        if (
            self.char_offset_end <= self.char_offset_start
            or self.end_char <= self.start_char
        ):
            raise ValueError(
                f"char_offset_end ({self.char_offset_end}) must be strictly greater than "
                f"char_offset_start ({self.char_offset_start})"
            )
        return self


class DeonticConstraint(BaseModel):
    """Structured statutory deontic constraint attached to a statute or P.U. gazette node."""

    constraint_id: str = ""
    regime_id: str = "ACT_709"
    modality: _Modality = "OBLIGATION"
    metric_key: str
    operator: _Op = "<="
    threshold_value: float | str | bool
    unit: str = ""
    territorial_scope: list[TerritorialScope] = Field(
        default_factory=lambda: [TerritorialScope.ALL_MALAYSIA]
    )
    recipient: str | None = None
    notice_stage: str | None = None
    description: str = ""


class StatutoryNode(_ActRef):
    node_id: str
    version: int = Field(default=1, ge=1)
    text: str
    valid_from: date
    valid_to: date | None = None
    status: StatutoryStatus = StatutoryStatus.ACTIVE
    is_in_force: bool = True
    amendment_act_ref: str | None = None
    content_hash: str = ""
    act_number: str = "Act 709"
    hierarchy_level: HierarchyLevel = HierarchyLevel.SECTION
    parent_node_id: str | None = None
    part_code: str | None = None
    chapter_code: str | None = None
    subsection_code: str | None = None
    language: str = "en"
    authoritative_language: bool = True
    translation_node_id: str | None = None
    effective_from: date | None = None
    effective_to: date | None = None
    gazette_ref: str | None = None
    gazette_date: date | None = None
    carve_out_metadata: dict[str, Any] | None = None
    authority_tier: AuthorityTier = AuthorityTier.TIER_2_ACT_OF_PARLIAMENT
    territorial_scope: list[TerritorialScope] = Field(
        default_factory=lambda: [TerritorialScope.ALL_MALAYSIA]
    )
    court_name: str | None = None
    case_citation: str | None = None
    is_overruled: bool = False
    source_spans: list[SourceSpan] = Field(default_factory=list)
    regime_code: str = "ACT_709"
    deontic_constraints: list[DeonticConstraint] = Field(default_factory=list)

    @property
    def reference(self) -> str:
        """The citation, with the gazette notification that goes with it."""
        if self.gazette_ref and self.gazette_ref not in self.citation:
            return f"{self.citation} [{self.gazette_ref}]"
        return self.citation

    @property
    def normalized_language(self) -> Literal["ms", "en"]:
        return "ms" if self.language.lower() in {"bm", "ms"} else "en"

    @model_validator(mode="before")
    @classmethod
    def _sync_temporal_inputs(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        d = dict(data)
        if not d.get("valid_from") and d.get("effective_from"):
            d["valid_from"] = d["effective_from"]
        if not d.get("effective_from") and d.get("valid_from"):
            d["effective_from"] = d["valid_from"]
        if d.get("valid_to") is None and d.get("effective_to") is not None:
            et = d["effective_to"]
            et = date.fromisoformat(et) if isinstance(et, str) else et
            d["valid_to"] = (
                None if et >= date.max - timedelta(days=1) else et + timedelta(days=1)
            )
        if not d.get("amendment_act_ref") and d.get("gazette_ref"):
            d["amendment_act_ref"] = d["gazette_ref"]
        if not d.get("gazette_ref") and d.get("amendment_act_ref"):
            d["gazette_ref"] = d["amendment_act_ref"]
        return d

    @model_validator(mode="after")
    def _populate_hash_and_validate_window(self) -> "StatutoryNode":
        self.effective_from = self.effective_from or self.valid_from
        if self.effective_to is None and self.valid_to is not None:
            cand = self.valid_to - timedelta(days=1)
            self.effective_to = cand if cand >= self.effective_from else self.valid_to
        elif self.valid_to is None and self.effective_to is not None:
            self.valid_to = (
                None
                if self.effective_to >= date.max - timedelta(days=1)
                else self.effective_to + timedelta(days=1)
            )
        if self.valid_to is not None and self.valid_to <= self.valid_from:
            raise ValueError(
                f"valid_to ({self.valid_to}) must be strictly after valid_from ({self.valid_from})"
            )
        if self.status != StatutoryStatus.ACTIVE:
            self.is_in_force = False
        self.amendment_act_ref = self.amendment_act_ref or self.gazette_ref
        self.gazette_ref = self.gazette_ref or self.amendment_act_ref
        if not self.content_hash:
            self.content_hash = hashlib.sha256(
                self.text.strip().encode("utf-8")
            ).hexdigest()
        if not self.source_spans:
            ln = max(1, len(self.text.strip()))
            self.source_spans = [
                SourceSpan(
                    span_id=f"SPAN-{self.node_id}",
                    doc_id=self.act_number,
                    act_number=self.act_number,
                    section_id=self.section_code,
                    canonical_citation=self.case_citation
                    or full_citation(
                        self.act_name,
                        self.act_number,
                        self.section_code,
                        malay=self.normalized_language == "ms",
                    ),
                    language=self.language,
                    end_char=ln,
                    char_offset_end=ln,
                    content_sha256=self.content_hash,
                    sha256_hash=self.content_hash,
                    text=self.text,
                )
            ]
        return self

    def is_active_on(self, as_of_date: date) -> bool:
        if as_of_date < (self.effective_from or self.valid_from):
            return False
        if self.effective_to is not None and as_of_date > self.effective_to:
            return False
        return self.valid_to is None or as_of_date < self.valid_to

    def is_gazetted_pending_on(self, as_of_date: date) -> bool:
        """True from the day the provision was gazetted until the day it comes into force."""
        return self.gazette_date is not None and self.gazette_date <= as_of_date < (
            self.effective_from or self.valid_from
        )


TemporalProvisionNode = StatutoryNode


class StatutoryEdge(BaseModel):
    source_id: str
    target_id: str
    edge_type: TemporalEdgeType
    effective_date: date
    gazette_ref: str | None = None


class ScoredSourceSpan(BaseModel):
    span: SourceSpan
    node_id: str
    act_name: str
    authority_tier: AuthorityTier
    authority_label: str
    territorial_scope: list[TerritorialScope]
    gazette_ref: str | None = None
    vector_score: float = Field(..., ge=0.0, le=1.0)
    authority_weight: float = Field(..., ge=0.0, le=1.0)
    final_score: float = Field(..., ge=0.0, le=1.0)
    bilingual_node_id: str | None = None


class BilingualDivergenceIssue(BaseModel):
    issue_id: str
    divergence_type: Literal[
        "DEONTIC_MODALITY_MISMATCH",
        "NUMERIC_DEADLINE_DISCREPANCY",
        "PENALTY_CEILING_DISCREPANCY",
        "MISSING_SUBCLAUSE",
    ]
    severity: RiskSeverity
    en_excerpt: str
    bm_excerpt: str
    en_span_id: str | None = None
    bm_span_id: str | None = None
    authoritative_resolution: str
    practitioner_note: str
    rakyat_note: str


class BilingualDivergenceReport(_ProvRef, _AsOf, _TelDisc):
    authoritative_language: Literal["ms", "en"]
    authoritative_node_id: str
    authority_basis: str
    alignment_status: Literal["ALIGNED", "DIVERGENCE_DETECTED", "SINGLE_LANGUAGE_ONLY"]
    has_divergence: bool
    en_node_id: str | None = None
    bm_node_id: str | None = None
    en_source_spans: list[SourceSpan] = Field(default_factory=list)
    bm_source_spans: list[SourceSpan] = Field(default_factory=list)
    detected_en_modalities: list[str] = Field(default_factory=list)
    detected_bm_modalities: list[str] = Field(default_factory=list)
    issues: list[BilingualDivergenceIssue] = Field(default_factory=list)
    summary_practitioner: str
    summary_rakyat: str


class BilingualDivergenceRequest(_AsOfOpt):
    node_id: str | None = None
    en_text: str | None = None
    bm_text: str | None = None
    authoritative_language: Literal["ms", "bm", "en"] | None = None
    act_name: str = ""
    act_number: str = ""
    section_code: str = ""


class BilingualClausePair(_ActRef):
    en_node: StatutoryNode | None = None
    bm_node: StatutoryNode | None = None
    authoritative_node_id: str
    gazette_ref: str | None = None
    source_spans: list[SourceSpan] = Field(default_factory=list)
    divergence_report: BilingualDivergenceReport | None = None


class RetrievalSearchResponse(_AsOf):
    query: str
    normalized_query: str
    detected_language: str
    territorial_scope: str | None = None
    abstention_threshold: float
    is_abstained: bool
    abstention_reason: str | None = None
    max_relevance_score: float
    results: list[ScoredSourceSpan] = Field(default_factory=list)
    bilingual_pairs: list[BilingualClausePair] = Field(default_factory=list)


class PIIScrubSummary(BaseModel):
    original_length: int
    masked_text: str
    redaction_count: int
    placeholders: dict[str, str] = Field(default_factory=dict)
    entity_counts: dict[str, int] = Field(default_factory=dict)
    scrub_latency_ms: float


class IRACAnalysis(BaseModel):
    issue: str
    rule: str
    application: str
    conclusion: str


class RakyatGuidance(BaseModel):
    plain_summary_en: str
    plain_summary_bm: str
    gov_my_checklist: list[str] = Field(default_factory=list)
    official_portals: list[str] = Field(default_factory=list)


class PDPAGapItem(BaseModel):
    rule_id: str
    principle_name: str
    section_ref: str
    status: str
    severity: RiskSeverity
    exact_quote: str
    gap_description: str
    remediation_action: str
    source_span_ids: list[str] = Field(default_factory=list)
    source_spans: list[SourceSpan] = Field(default_factory=list)
    authority_tier: AuthorityTier = AuthorityTier.TIER_2_PRINCIPAL_ACT
    gazette_ref: str | None = None
    irac: IRACAnalysis
    rakyat_guidance: RakyatGuidance


class RegimeConstraintCandidate(_ActRef):
    regime_id: str
    node_id: str
    gazette_ref: str | None = None
    authority_tier: AuthorityTier = AuthorityTier.TIER_2_ACT_OF_PARLIAMENT
    constraint: DeonticConstraint


class InterRegimeConflictDelta(BaseModel):
    metric_key: str
    winning_regime: str
    winning_node_id: str
    winning_bound: float | str | bool
    superseded_regime: str
    superseded_node_id: str
    superseded_bound: float | str | bool
    delta_summary: str


class ResolvedMetricBound(BaseModel):
    metric_key: str
    modality: _Modality
    operator: _Op
    strictest_value: float | str | bool
    unit: str = ""
    dominating_regime: str
    dominating_node_id: str
    dominating_citation: str
    provenance_chain: list[RegimeConstraintCandidate] = Field(default_factory=list)


class RecipientNoticeObligation(BaseModel):
    """Distinct recipient-specific statutory notification obligation resolved without conflation."""

    recipient: str
    notice_stage: str = "INITIAL_NOTICE"
    regime_id: str
    node_id: str
    citation: str
    metric_key: str
    operator: _Op = "<="
    threshold_value: float | str | bool
    unit: str = ""
    description: str = ""


class CompositeDeonticEnvelope(_AsOf, _Scope):
    regimes_evaluated: list[str] = Field(default_factory=list)
    active_node_ids: list[str] = Field(default_factory=list)
    pending_commencement_node_ids: list[str] = Field(default_factory=list)
    resolved_bounds: dict[str, ResolvedMetricBound] = Field(default_factory=dict)
    pre_commencement_advisories: dict[str, ResolvedMetricBound] = Field(
        default_factory=dict
    )
    recipient_obligations: dict[str, RecipientNoticeObligation] = Field(
        default_factory=dict
    )
    inter_regime_conflicts: list[InterRegimeConflictDelta] = Field(default_factory=list)
    envelope_hash: str = ""

    @property
    def bounds_in_force(self) -> dict[str, ResolvedMetricBound]:
        """The limits that bind on the day of the check.

        `resolved_bounds` also has those of laws that are published but have not started.
        """
        return {
            k: b
            for k, b in self.resolved_bounds.items()
            if b.modality != "PRE_COMMENCEMENT_ADVISORY"
        }


class ContractClauseNode(BaseModel):
    clause_id: str
    heading: str = ""
    section_type: Literal[
        "DEFINITION", "OPERATIVE", "PRIORITY_OVERRIDE", "SCHEDULE", "GENERAL"
    ] = "OPERATIVE"
    text: str
    context: str = ""  # the heading of the clause it is part of
    paragraph_idx: int = 0
    pdf_page: int = 1
    start_char: int = 0
    end_char: int = 1
    source_span: SourceSpan
    defined_terms: list[str] = Field(default_factory=list)
    referenced_clauses: list[str] = Field(default_factory=list)
    extracted_metrics: dict[str, float | str | bool] = Field(default_factory=dict)
    table_rows: list[list[str]] = Field(default_factory=list)


class ContractDependencyEdge(BaseModel):
    source_clause_id: str
    target_clause_id: str
    edge_type: ContractEdgeType
    trigger_phrase: str = ""
    term_name: str | None = None
    is_hostile_trap: bool = False
    rationale: str = ""


class NarrowDefinitionTrap(BaseModel):
    term_name: str
    definition_clause_id: str
    target_clause_ids: list[str] = Field(default_factory=list)
    contract_definition: str
    statutory_conflict: str
    severity: RiskSeverity = RiskSeverity.HIGH


class ShadowOverrideTrap(BaseModel):
    overriding_clause_id: str
    target_clause_id: str
    trigger_phrase: str
    overriding_quote: str
    target_quote: str
    trap_description: str
    severity: RiskSeverity = RiskSeverity.CRITICAL


class ContractASTGraph(_DocId):
    source_format: Literal["text", "docx", "pdf", "xlsx"] = "text"
    scrubbed_text: str
    raw_sha256: str = ""
    clauses: list[ContractClauseNode] = Field(default_factory=list)
    edges: list[ContractDependencyEdge] = Field(default_factory=list)
    narrow_definition_traps: list[NarrowDefinitionTrap] = Field(default_factory=list)
    shadow_override_traps: list[ShadowOverrideTrap] = Field(default_factory=list)
    ocr_metadata: dict[str, Any] | None = None
    requires_ocr_abstention: bool = False


class DocumentSecurityFinding(BaseModel):
    finding_id: str
    category: Literal[
        "HIDDEN_OOXML_TEXT",
        "HIDDEN_FONT_SIZE",
        "NEAR_WHITE_TEXT",
        "SUSPICIOUS_CUSTOM_XML",
        "MACRO_OR_EMBEDDED",
        "HIDDEN_PDF_LAYER",
        "INDIRECT_PROMPT_INJECTION",
        "STATUTORY_SPOOF_OVERRIDE",
        "ZIP_BOMB_OR_MALFORMED_ARCHIVE",
        "UNICODE_BIDI_OVERRIDE",
        "ZERO_WIDTH_STEGANOGRAPHY",
        "UNICODE_HOMOGLYPH_SPOOFING",
        "HIDDEN_XLSX_SHEET",
        "HIDDEN_XLSX_ROW_COL",
        "EXTERNAL_WORKBOOK_LINK",
        "FORMULA_INJECTION",
    ]
    severity: RiskSeverity
    source_format: _Fmt
    location: str
    excerpt: str
    rationale: str
    quarantined: bool = True


SecurityFinding = DocumentSecurityFinding


class DocumentSecurityReport(_DocId, _Tel):
    source_format: _Fmt
    passed: bool
    risk_level: RiskSeverity = RiskSeverity.LOW
    blocked_injection_count: int = 0
    quarantined_segments: list[str] = Field(default_factory=list)
    findings: list[DocumentSecurityFinding] = Field(default_factory=list)
    sanitized_text: str
    pii_scrub_applied: bool = True


class ComplianceAttestationManifest(_AttCore):
    manifest_id: str = ""
    manifest_sha256: str = ""
    prev_chain_hash: str = ""
    chain_hash: str = ""


class ClauseEdit(BaseModel):
    """One change to a clause: its characters from `start` to `end` become `new_text`.

    Nothing is taken out when `start` equals `end`. Wording that begins with a line break
    goes in a paragraph of its own.
    """

    start: int = Field(ge=0)
    end: int = Field(ge=0)
    new_text: str
    # The problems it puts right, each with the full sentence that does so.
    fixes: dict[str, str] = Field(default_factory=dict)


class TextPlace(BaseModel):
    """Where a finding stands in the text that was sent for checking, in characters."""

    start: int = Field(ge=0)
    end: int = Field(ge=0)
    # What it changes in that text. Empty when the finding only gives advice.
    edits: list[ClauseEdit] = Field(default_factory=list)


class ClauseAudit(BaseModel):
    clause_id: str
    category: str
    exact_quote: str
    severity: RiskSeverity
    rationale: str
    recommended_redline: str
    # The changes to `exact_quote` that the suggestion comes down to. An empty list means
    # that it is advice; None means that it replaces the whole quotation.
    edits: list[ClauseEdit] | None = None
    # None when the quotation is not in the text, or is there more than once.
    source: TextPlace | None = None
    violated_statute_ids: list[str] = Field(default_factory=list)
    source_span_ids: list[str] = Field(default_factory=list)
    overriding_clause_id: str | None = None
    overriding_clause_quote: str | None = None
    addresses_shadow_override: bool = False
    proposed_notice_hours: float | None = None
    proposed_report_days: float | None = None
    satisfies_deontic_envelope: bool = True
    deontic_modality: _Modality | None = None
    is_voluntary_guideline: bool = False
    is_pre_commencement_advisory: bool = False
    playbook_rule_id: str | None = None
    playbook_tier_applied: PlaybookTier | None = None
    concession_headroom: dict[str, Any] | None = None


class ClauseExtractionList(BaseModel):
    clauses: list[ClauseAudit]


class HorizonBreakpoint(BaseModel):
    """Exact statutory cutover date where a compliant clause flips into breach."""

    effective_date: date
    regime: str
    clause_id: str
    clause_excerpt: str = ""
    severity: RiskSeverity = RiskSeverity.HIGH
    category: str
    statutory_trigger_ids: list[str] = Field(default_factory=list)
    statutory_trigger_citations: list[str] = Field(default_factory=list)
    explanation: str


class HorizonSweepResult(_DocId, _Scope):
    """Stateless multi-year contract horizon sweep over discrete statutory cutovers."""

    start_date: date
    end_date: date
    regimes_evaluated: list[str] = Field(default_factory=list)
    evaluated_cutover_dates: list[date] = Field(default_factory=list)
    breakpoints: list[HorizonBreakpoint] = Field(default_factory=list)
    is_horizon_clean: bool = True
    latency_ms: float = 0.0
    token_count: int = 0


class ContractAuditResponse(_DocId, _Persona, _Scope, _SessOpt, _TelDisc):
    reference_date: date | None = None
    overall_risk: RiskSeverity
    findings: list[ClauseAudit]
    active_statutes: list[StatutoryNode] = Field(default_factory=list)
    is_abstained: bool = False
    abstention_reason: str | None = None
    regimes: list[str] = Field(default_factory=lambda: ["ACT_709"])
    language: str = "bilingual"
    executive_summary: str = ""
    pii_scrub: PIIScrubSummary | None = None
    bilingual_provisions: list[BilingualClausePair] = Field(default_factory=list)
    bilingual_divergence_warnings: list[BilingualDivergenceReport] = Field(
        default_factory=list
    )
    irac_summary: IRACAnalysis | None = None
    rakyat_summary: RakyatGuidance | None = None
    deontic_envelope: CompositeDeonticEnvelope | None = None
    contract_ast: ContractASTGraph | None = None
    attestation_manifest: ComplianceAttestationManifest | None = None
    security_findings: list[DocumentSecurityFinding] = Field(default_factory=list)
    security_report: DocumentSecurityReport | None = None
    horizon_sweep: HorizonSweepResult | None = None


class ComplianceCheckRequest(_AsOfOpt, _RegimesOpt, _Persona, _SessOpt):
    document_id: str = Field(..., min_length=1)
    raw_text: str = Field(..., min_length=1)
    reference_date: date | None = None
    act_filter: str | None = None
    territorial_scope: TerritorialScope | None = None
    language: Literal["bm", "ms", "en", "bilingual"] = "bilingual"
    abstention_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    cache_bypass: bool = False
    contract_end_date: date | None = None


class PDPAComplianceScanRequest(_AsOfOpt, _Scope, _Persona):
    document_id: str = Field(default="PDPA-SCAN-001", min_length=1)
    raw_text: str = Field(..., min_length=1)
    abstention_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    rule_pack: str = "ACT_709_PDPA"


class PDPAComplianceScanResponse(_DocId, _AsOf, _ScopeReq, _TelDisc):
    persona: OutputPersona
    is_abstained: bool = False
    abstention_reason: str | None = None
    max_relevance_score: float = 1.0
    overall_risk: RiskSeverity
    # Share of the applied rules that the text meets. None: no rule applied.
    compliance_score_pct: float | None = Field(..., ge=0.0, le=100.0)
    pii_scrub: PIIScrubSummary
    gaps: list[PDPAGapItem] = Field(default_factory=list)
    bilingual_provisions: list[BilingualClausePair] = Field(default_factory=list)
    bilingual_divergence_warnings: list[BilingualDivergenceReport] = Field(
        default_factory=list
    )
    irac_summary: IRACAnalysis | None = None
    rakyat_summary: RakyatGuidance | None = None


class GraphTopologyResponse(_AsOfOpt):
    nodes: list[StatutoryNode]
    edges: list[StatutoryEdge]
    cypher_query: str
    contract_nodes: list[dict[str, Any]] = Field(default_factory=list)
    contract_edges: list[dict[str, Any]] = Field(default_factory=list)
    deontic_envelope: CompositeDeonticEnvelope | None = None


class TelemetryMetricsResponse(BaseModel):
    total_runs: int
    total_tokens: int
    total_cost_usd: float
    total_cost_myr: float
    average_latency_ms: float
    grounded_rate: float
    spans: list[dict] = Field(default_factory=list)


class PointInTimeResearchRequest(_AsOfOpt):
    query: str = Field(..., min_length=1)
    language_mode: _LangMode = "bilingual"
    include_repealed_lineage: bool = True
    territorial_scope: TerritorialScope | None = None
    abstention_threshold: float | None = Field(default=None, ge=0.0, le=1.0)


class AmendmentTimelineEntry(_ActRef):
    node_id: str
    version: int
    language: str
    effective_from: date
    effective_to: date | None = None
    is_in_force: bool
    is_active_at_query_date: bool
    status: StatutoryStatus
    amendment_act_ref: str | None = None
    text: str
    source_spans: list[SourceSpan] = Field(default_factory=list)


class AuthorityBreakdownItem(BaseModel):
    node_id: str
    title: str
    canonical_citation: str
    hierarchy_level: HierarchyLevel
    authority_tier: AuthorityTier
    authority_label: str
    authority_weight: float = Field(..., ge=0.0, le=1.0)
    relevance_score: float = Field(..., ge=0.0, le=1.0)
    final_score: float
    language: str
    effective_from: date
    effective_to: date | None = None
    treatment_type: str | None = None
    is_overruled: bool = False
    overruled_by_node_id: str | None = None
    source_span_ids: list[str] = Field(default_factory=list)


class GroundedClaim(BaseModel):
    claim_id: str
    statement: str
    source_span_ids: list[str] = Field(..., min_length=1)
    node_ids: list[str] = Field(default_factory=list)
    authority_tier: AuthorityTier


class JudicialTreatmentItem(BaseModel):
    case_node_id: str
    case_title: str
    case_citation: str
    court_name: str
    authority_tier: AuthorityTier
    authority_label: str
    treatment_type: TemporalEdgeType
    target_node_id: str
    decision_date: date
    is_overruled: bool = False
    overruled_by_node_id: str | None = None
    extract_text: str
    source_spans: list[SourceSpan] = Field(default_factory=list)


class SubgraphVisualizationData(BaseModel):
    nodes: list[StatutoryNode] = Field(default_factory=list)
    edges: list[StatutoryEdge] = Field(default_factory=list)
    cypher_query: str = ""


class PointInTimeResearchResponse(_AsOf, _TelDisc):
    status: Literal["grounded", "insufficient_evidence"]
    query: str
    normalized_query: str
    detected_language: str
    language_mode: Literal["ms", "en", "bilingual"]
    include_repealed_lineage: bool
    is_abstained: bool = False
    refusal_reason: str | None = None
    answer: str
    claims: list[GroundedClaim] = Field(default_factory=list)
    citations: list[SourceSpan] = Field(default_factory=list)
    authority_breakdown: list[AuthorityBreakdownItem] = Field(default_factory=list)
    amendment_timeline: list[AmendmentTimelineEntry] = Field(default_factory=list)
    bilingual_crosswalk: list[BilingualClausePair] = Field(default_factory=list)
    bilingual_divergence_warnings: list[BilingualDivergenceReport] = Field(
        default_factory=list
    )
    judicial_treatments: list[JudicialTreatmentItem] = Field(default_factory=list)
    subgraph: SubgraphVisualizationData = Field(
        default_factory=SubgraphVisualizationData
    )


class ProvisionLineageResponse(_ProvRef, _AsOf):
    current_active_node_id: str | None = None
    amendment_timeline: list[AmendmentTimelineEntry] = Field(default_factory=list)
    bilingual_equivalent: BilingualClausePair | None = None
    judicial_treatments: list[JudicialTreatmentItem] = Field(default_factory=list)
    lineage_edges: list[StatutoryEdge] = Field(default_factory=list)


class ClauseDiffSegment(BaseModel):
    change_type: Literal["ADDED", "REMOVED", "MODIFIED", "UNCHANGED"]
    from_text: str = ""
    to_text: str = ""
    from_span_id: str | None = None
    to_span_id: str | None = None


class StatutoryTransitionStep(BaseModel):
    source_node_id: str
    target_node_id: str
    edge_type: TemporalEdgeType
    effective_date: date
    gazette_ref: str | None = None


class StatutoryVersionDiff(_ProvRef, _Dates, _TelDisc):
    language: str
    change_status: Literal[
        "UNCHANGED", "AMENDED", "NEWLY_ENACTED", "REPEALED", "NOT_IN_FORCE"
    ]
    from_node_id: str | None = None
    to_node_id: str | None = None
    from_status: StatutoryStatus | None = None
    to_status: StatutoryStatus | None = None
    from_text: str = ""
    to_text: str = ""
    from_source_spans: list[SourceSpan] = Field(default_factory=list)
    to_source_spans: list[SourceSpan] = Field(default_factory=list)
    transition_dates: list[date] = Field(default_factory=list)
    transitions: list[StatutoryTransitionStep] = Field(default_factory=list)
    added_clauses: list[str] = Field(default_factory=list)
    removed_clauses: list[str] = Field(default_factory=list)
    modified_clauses: list[ClauseDiffSegment] = Field(default_factory=list)
    unified_redline: list[ClauseDiffSegment] = Field(default_factory=list)
    related_gazettes: list[str] = Field(default_factory=list)


class StatutoryDiffRequest(_Dates):
    provision_id: str = Field(..., min_length=1)


class ContractDeltaAuditRequest(_Dates, _RegimesOpt, _Scope, _Persona):
    document_id: str = Field(default="DELTA-AUDIT-001", min_length=1)
    raw_text: str = Field(..., min_length=1)
    act_filter: str | None = None


class ContractDeltaFinding(BaseModel):
    rule_id: str
    section_ref: str
    impact_type: Literal[
        "NEWLY_NON_COMPLIANT",
        "SEVERITY_ESCALATED",
        "NEW_STATUTORY_MANDATE",
        "REMEDIATED_BY_REPEAL",
        "UNCHANGED",
    ]
    from_status: str
    to_status: str
    from_severity: RiskSeverity | None = None
    to_severity: RiskSeverity | None = None
    exact_quote: str
    triggering_statute_ids: list[str] = Field(default_factory=list)
    triggering_gazettes: list[str] = Field(default_factory=list)
    source_spans: list[SourceSpan] = Field(default_factory=list)
    explanation_practitioner: str
    explanation_rakyat: str


class ContractDeltaAuditResponse(_DocId, _Dates, _ScopeReq, _TelDisc):
    persona: OutputPersona
    from_overall_risk: RiskSeverity
    to_overall_risk: RiskSeverity
    became_non_compliant: bool
    compliance_regression_detected: bool
    pii_scrub: PIIScrubSummary
    intervening_statutory_diffs: list[StatutoryVersionDiff] = Field(
        default_factory=list
    )
    newly_commenced_gazettes: list[str] = Field(default_factory=list)
    delta_findings: list[ContractDeltaFinding] = Field(default_factory=list)
    summary_practitioner: str
    summary_rakyat: str


class SecurityScanRequest(BaseModel):
    document_id: str = Field(default="SEC-SCAN-001", min_length=1)
    raw_text: str = Field(..., min_length=1)


class PortfolioContractInput(_RegimesOpt):
    document_id: str = ""
    contract_id: str | None = None
    title: str | None = None
    raw_text: str = ""
    text: str | None = None
    territorial_scope: TerritorialScope | None = None
    metadata: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _sync_contract_aliases(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        d = dict(data)
        d["document_id"] = d["contract_id"] = (
            d.get("document_id") or d.get("contract_id") or ""
        )
        d["raw_text"] = d["text"] = d.get("raw_text") or d.get("text") or ""
        return d

    @model_validator(mode="after")
    def _validate_contract_fields(self) -> "PortfolioContractInput":
        self.document_id = self.document_id or self.contract_id or ""
        self.contract_id = self.contract_id or self.document_id
        self.raw_text = self.raw_text or self.text or ""
        self.text = self.text or self.raw_text
        if not self.document_id.strip():
            raise ValueError(
                "PortfolioContractInput requires non-empty document_id or contract_id."
            )
        if not self.raw_text.strip():
            raise ValueError(
                "PortfolioContractInput requires non-empty raw_text or text."
            )
        return self


class PortfolioBlastRadiusRequest(_Dates, _RegimesOpt, _Persona):
    contracts: list[PortfolioContractInput] = Field(..., min_length=1, max_length=50)
    default_territorial_scope: TerritorialScope = TerritorialScope.ALL_MALAYSIA


class PortfolioContractImpact(_DocId, _ScopeReq):
    contract_id: str | None = None
    title: str | None = None
    rank: int = 1
    impact_score: float = 0.0
    from_overall_risk: RiskSeverity
    to_overall_risk: RiskSeverity
    became_non_compliant: bool
    broken_clause_count: int = 0
    broken_rule_ids: list[str] = Field(default_factory=list)
    triggering_gazettes: list[str] = Field(default_factory=list)
    strictest_deontic_bounds: dict[str, Any] = Field(default_factory=dict)
    pii_scrub: PIIScrubSummary
    remediation_summary_practitioner: str
    remediation_summary_rakyat: str
    delta_findings: list[ContractDeltaFinding] = Field(default_factory=list)

    @model_validator(mode="after")
    def _sync_contract_id(self) -> "PortfolioContractImpact":
        self.contract_id = self.contract_id or self.document_id
        return self


class PortfolioBlastRadiusResponse(_Dates, _TelDisc):
    total_contracts_scanned: int
    impacted_contracts_count: int
    newly_non_compliant_count: int
    newly_commenced_gazettes: list[str] = Field(default_factory=list)
    affected_statute_ids: list[str] = Field(default_factory=list)
    ranked_impacts: list[PortfolioContractImpact] = Field(default_factory=list)
    executive_summary_practitioner: str
    executive_summary_rakyat: str


class PortfolioAsyncJobRequest(_Dates, _RegimesOpt, _Persona):
    contracts: list[PortfolioContractInput] = Field(..., min_length=1, max_length=2000)
    default_territorial_scope: TerritorialScope = TerritorialScope.ALL_MALAYSIA
    max_workers: int = Field(default=4, ge=1, le=16)
    webhook_url: str | None = None
    cache_bypass: bool = False


class WebhookDeliveryStatus(BaseModel):
    webhook_url: str
    status: Literal["PENDING", "DELIVERED", "FAILED", "BLOCKED_SSRF"] = "PENDING"
    attempts: int = 0
    last_http_status: int | None = None
    last_error: str | None = None
    delivered_at: str | None = None
    signature_hmac_256: str | None = None
    signature_ed25519: str | None = None


class PortfolioJobStatusResponse(BaseModel):
    job_id: str
    tenant_id: str = "default-tenant"
    status: Literal["QUEUED", "RUNNING", "COMPLETED", "FAILED", "DEAD_LETTER"]
    total_contracts: int = 0
    processed_contracts: int = 0
    max_workers: int = 4
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None
    error: str | None = None
    webhook_url: str | None = None
    webhook_delivery: WebhookDeliveryStatus | None = None
    cache_hits: int = 0
    cache_misses: int = 0
    result: PortfolioBlastRadiusResponse | None = None
    idempotency_key: str | None = None
    payload_fingerprint: str | None = None
    worker_id: str | None = None
    lease_expires_at: str | None = None
    heartbeat_at: str | None = None
    attempt_count: int = 0
    max_attempts: int = 3
    last_error_code: str | None = None
    requeued_at: str | None = None


class PortfolioDLQListResponse(BaseModel):
    tenant_id: str
    total: int = 0
    jobs: list[PortfolioJobStatusResponse] = Field(default_factory=list)


class AttestationLedgerRecord(_AttCore):
    manifest_id: str
    manifest_sha256: str
    prev_chain_hash: str
    chain_hash: str
    recorded_at: str
    telemetry_snapshot: dict[str, Any] = Field(default_factory=dict)


class AttestationVerifyRequest(BaseModel):
    manifest_id: str | None = None
    raw_text: str | None = None
    expected_doc_sha256: str | None = None
    manifest: ComplianceAttestationManifest | None = None


class AttestationVerifyResponse(_TelDisc):
    manifest_id: str
    verified: bool
    status: Literal["VERIFIED", "TAMPERED", "NOT_FOUND"]
    digest_matches: bool = False
    manifest_sha256_valid: bool = False
    chain_link_valid: bool = False
    ledger_chain_valid: bool = False
    signature_valid: bool = False
    signing_key_id: str | None = None
    signature_algorithm: str = "Ed25519"
    tamper_reasons: list[str] = Field(default_factory=list)
    record: AttestationLedgerRecord | None = None


class AttestationPublicKeyResponse(BaseModel):
    key_id: str
    algorithm: Literal["Ed25519"] = "Ed25519"
    public_key_pem: str
    public_key_b64: str
    fingerprint_sha256: str


class RedlineRevisionItem(BaseModel):
    revision_id: str = ""
    revision_type: _RevType
    author: str = "counterparty"
    date: str = ""
    text: str = ""


class CommentAnnotation(BaseModel):
    comment_id: str
    author: str = "counterparty"
    date: str = ""
    text: str
    para_id: str | None = None
    parent_comment_id: str | None = None
    parent_para_id: str | None = None
    resolved: bool = False
    has_conflict: bool = False
    conflict_reason: str | None = None


class RedlineRevisionInput(BaseModel):
    clause_id: str = "SEC-1.0"
    baseline_text: str = ""
    proposed_text: str = ""
    author: str = "counterparty"
    date: str = ""
    revision_id: str = ""
    revision_type: _RevType = "REPLACE"
    comments: list[CommentAnnotation] = Field(default_factory=list)


class CounterpartyRedlineJsonRequest(_AsOfOpt, _RegimesOpt, _Scope, _SessOpt):
    document_id: str = Field(default="NEG-REDLINE-001", min_length=1)
    docx_base64: str | None = None
    filename: str | None = None
    baseline_text: str | None = None
    proposed_text: str | None = None
    revisions: list[RedlineRevisionInput] = Field(default_factory=list)
    comments: list[CommentAnnotation] = Field(default_factory=list)


class ClauseRedlineDelta(BaseModel):
    clause_id: str
    classification: RedlineClassification
    severity: RiskSeverity = RiskSeverity.LOW
    baseline_text: str
    proposed_text: str
    revisions: list[RedlineRevisionItem] = Field(default_factory=list)
    comments: list[CommentAnnotation] = Field(default_factory=list)
    breached_bounds: list[str] = Field(default_factory=list)
    violated_statute_ids: list[str] = Field(default_factory=list)
    source_span_ids: list[str] = Field(default_factory=list)
    rationale: str = ""
    recommended_counter_redline: str = ""
    # The changes to `proposed_text` that put it right; None when they were not worked out.
    edits: list[ClauseEdit] | None = None
    # What to tell the counterparty, in the language of the clause.
    margin_note: str = ""
    suggested_disposition: CounselDisposition | None = None
    paragraph_index: int | None = None  # of its paragraph in the .docx file


class CounterpartyRedlineDiff(_DocId, _AsOf, _Scope, _Regimes, _SessOpt, _TelDisc):
    overall_risk: RiskSeverity = RiskSeverity.LOW
    baseline_clauses: list[ContractClauseNode] = Field(default_factory=list)
    proposed_clauses: list[ContractClauseNode] = Field(default_factory=list)
    clause_deltas: list[ClauseRedlineDelta] = Field(default_factory=list)
    regression_count: int = 0
    comment_conflict_count: int = 0
    compliant_accept_count: int = 0
    neutral_edit_count: int = 0
    deontic_envelope: CompositeDeonticEnvelope | None = None
    security_report: DocumentSecurityReport | None = None
    pii_scrub: PIIScrubSummary | None = None
    attestation_manifest: ComplianceAttestationManifest | None = None


class SLACascadeCheckItem(BaseModel):
    recipient: str
    notice_stage: str
    regime_id: str
    citation: str
    node_id: str
    vendor_notice_hours: float
    regulator_deadline_hours: float
    slack_hours: float
    deficit_hours: float
    triage_buffer_ratio: float
    min_required_buffer_hours: float
    recommended_max_vendor_hours: float
    status: Literal["COMPLIANT", "SLA_CASCADE_BREACH"]
    breach_reason: Literal["NONE", "IMPOSSIBLE_TIMELINE", "INSUFFICIENT_TRIAGE_BUFFER"]
    severity: RiskSeverity
    clause_id: str = "SEC-1.0"
    clause_excerpt: str = ""


class SLACascadeReport(_DocId, _AsOf, _Scope, _Regimes, _TelDisc):
    party_role: PartyRole
    extracted_vendor_notice_hours: float | None = None
    is_business_days_window: bool = False
    cascade_breach_detected: bool = False
    overall_risk: RiskSeverity = RiskSeverity.LOW
    checks: list[SLACascadeCheckItem] = Field(default_factory=list)
    recommended_redline_en: str = ""
    recommended_redline_bm: str = ""
    pii_scrub: PIIScrubSummary | None = None


class IncidentTimelineMilestone(BaseModel):
    milestone_order: int
    recipient: str
    notice_stage: str
    regime_id: str
    node_id: str
    citation: str
    statutory_window_value: float
    statutory_window_unit: str
    deadline_utc: str
    deadline_myt: str
    hours_from_discovery: float
    act_388_s54_applied: bool = False
    act_388_s54_metadata: dict[str, Any] | None = None
    description: str = ""
    source_span_ids: list[str] = Field(default_factory=list)


class IncidentPlaybookRequest(_Scope, _AsOfOpt):
    document_id: str = Field(default="INCIDENT-PLAYBOOK-001", min_length=1)
    discovery_timestamp: str = Field(..., min_length=10)
    party_role: PartyRole = "DATA_USER_CONTROLLER"
    # Empty means the laws that bind the party's role.
    triggered_regimes: list[str] = Field(default_factory=list)
    contract_text: str | None = None
    clauses: list[str] | None = None

    @model_validator(mode="before")
    @classmethod
    def _accept_regimes_alias(cls, data: Any) -> Any:
        if (
            isinstance(data, dict)
            and "triggered_regimes" not in data
            and "regimes" in data
        ):
            return {**data, "triggered_regimes": data["regimes"]}
        return data


class IncidentPlaybookResponse(_DocId, _AsOf, _ScopeReq, _TelDisc):
    party_role: PartyRole
    discovery_timestamp_utc: str
    discovery_timestamp_myt: str
    triggered_regimes: list[str] = Field(default_factory=list)
    milestones: list[IncidentTimelineMilestone] = Field(default_factory=list)
    sla_cascade_report: SLACascadeReport | None = None
    sla_cascade_warnings: list[SLACascadeCheckItem] = Field(default_factory=list)
    recommended_redline_en: str = ""
    recommended_redline_bm: str = ""
    attestation_manifest: ComplianceAttestationManifest | None = None
    attestation_record: AttestationLedgerRecord | None = None


class TenantFinOpsUsageResponse(BaseModel):
    tenant_id: str
    billing_month: str
    total_runs: int = 0
    cache_hit_runs: int = 0
    deterministic_fallback_runs: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cumulative_cost_usd: float = 0.0
    cumulative_cost_myr: float = 0.0
    monthly_budget_myr: float = 0.0
    remaining_budget_myr: float | None = None
    budget_exceeded: bool = False
    budget_policy: Literal["deterministic_fallback", "reject_429"] = (
        "deterministic_fallback"
    )
    fx_rate_used: float = 4.40
    fx_rate_source: str = "fallback"


class RetrievalExplainRequest(_AsOfOpt, _RegimesOpt):
    query: str = Field(..., min_length=1)
    territorial_scope: str | None = None
    top_k: int = Field(default=5, ge=1, le=25)
    abstention_threshold: float | None = Field(default=None, ge=0.0, le=1.0)


class RetrievalExplainCandidate(_ActRef):
    node_id: str
    language: str
    bm25_score: float
    vector_score: float
    graph_boost_score: float = 0.0
    rrf_score: float
    calibrated_score: float
    temporal_valid: bool = True
    territorial_tier: Literal["Sabah", "Sarawak", "Labuan", "Peninsular", "Federal"]
    authority_tier: int
    matched_fields: list[str] = Field(default_factory=list)
    source_span_ids: list[str] = Field(default_factory=list)


class RetrievalExplainResponse(_AsOf):
    query: str
    detected_language: str
    territorial_scope: str | None = None
    abstention_threshold: float
    is_abstained: bool
    abstention_reason: str | None = None
    max_score: float
    embedding_provider: str
    rrf_k: int = 60
    candidates: list[RetrievalExplainCandidate] = Field(default_factory=list)


class HITLReviewRequest(_SessOpt, _AsOfOpt):
    manifest_id: str | None = None
    document_id: str = Field(default="HITL-DOC-001", min_length=1)
    clause_id: str = Field(..., min_length=1)
    decision: HITLDecision
    original_clause_text: str = Field(..., min_length=1)
    recommended_redline: str | None = None
    counsel_modified_text: str | None = None
    rationale: str = Field(..., min_length=1)
    statutory_node_ids: list[str] = Field(default_factory=list)
    regimes: list[str] = Field(default_factory=lambda: ["ACT_709"])
    territorial_scope: str = TerritorialScope.ALL_MALAYSIA.value
    expected_overall_risk: RiskSeverity | None = None
    reviewer_id: str | None = None


class HITLReviewRecord(_SessOpt, _DocId, _Regimes, _AsOf):
    review_id: str
    tenant_id: str = "default-tenant"
    manifest_id: str | None = None
    clause_id: str
    decision: HITLDecision
    scrubbed_clause_text: str
    scrubbed_recommended_redline: str | None = None
    scrubbed_counsel_modified_text: str | None = None
    scrubbed_rationale: str
    pii_redaction_count: int = 0
    statutory_node_ids: list[str] = Field(default_factory=list)
    territorial_scope: str
    expected_overall_risk: RiskSeverity
    reviewer_id: str
    attestation_manifest_id: str
    attestation_signature_b64: str
    attestation_chain_hash: str
    signing_key_id: str
    recorded_at: str


class ClauseDispositionOverride(BaseModel):
    clause_id: str
    disposition: CounselDisposition
    custom_text: str | None = None
    custom_comment: str | None = None
    playbook_tier: PlaybookTier = "TIER_2_FALLBACK"


class CounterRedlineCompileRequest(_SessOpt, _AsOfOpt, _RegimesOpt, _Scope):
    document_id: str = Field(default="COUNTER-REDLINE-001", min_length=1)
    docx_base64: str | None = None
    filename: str | None = None
    diff: CounterpartyRedlineDiff | None = None
    baseline_text: str | None = None
    proposed_text: str | None = None
    revisions: list[RedlineRevisionInput] = Field(default_factory=list)
    comments: list[CommentAnnotation] = Field(default_factory=list)
    dispositions: dict[str, CounselDisposition | ClauseDispositionOverride] = Field(
        default_factory=dict
    )
    counsel_author: str = "LexGraph Counsel"
    counsel_initials: str = "LGC"
    rehydrate_pii: bool = True
    use_tenant_playbook: bool = True
    preferred_playbook_tier: PlaybookTier = "TIER_2_FALLBACK"


class CompiledClauseAction(BaseModel):
    clause_id: str
    classification: RedlineClassification
    disposition: CounselDisposition
    counter_text_source: Literal[
        "COUNTERPARTY_ACCEPTED",
        "COUNSEL_OVERRIDE",
        "TENANT_PLAYBOOK",
        "STATUTORY_REMEDIATION",
        "BASELINE_REVERT",
        "COMMENT_ONLY",
    ]
    playbook_rule_id: str | None = None
    playbook_tier: PlaybookTier | None = None
    comment_id: str | None = None
    cited_provisions: list[str] = Field(default_factory=list)
    emitted_del: bool = False
    emitted_ins: bool = False


class DocxRoundTripVerification(BaseModel):
    post_remediation_verified: bool
    firewall_passed: bool
    ooxml_package_valid: bool
    rpr_preserved: bool = True
    residual_breach_count: int = 0
    residual_breaches: list[str] = Field(default_factory=list)
    residual_mus_conflicts: int = 0
    broken_cross_references: list[str] = Field(default_factory=list)
    accepted_paragraph_count: int = 0
    accepted_table_count: int = 0
    residual_diagnostics: dict[str, Any] = Field(default_factory=dict)


class CounterRedlineCompileResult(_DocId, _AsOf, _Regimes, _Scope, _TelDisc):
    filename: str
    audit_session_id: str
    counsel_author: str
    in_place_ooxml_mutation: bool = False
    accepted_count: int = 0
    counter_proposed_count: int = 0
    reverted_count: int = 0
    escalated_count: int = 0
    comments_appended: int = 0
    rehydrated_pii_count: int = 0
    output_docx_sha256: str
    docx_base64: str
    clause_actions: list[CompiledClauseAction] = Field(default_factory=list)
    attestation_manifest: ComplianceAttestationManifest | None = None
    post_remediation_verified: bool = True
    roundtrip_verification: DocxRoundTripVerification | None = None
    roundtrip_diagnostics: dict[str, Any] = Field(default_factory=dict)


class PrecedentPlaybookRule(_Regimes, _AsOf):
    rule_id: str
    tenant_id: str
    clause_archetype: str
    ast_fingerprint: str
    territorial_scope: str = TerritorialScope.ALL_MALAYSIA.value
    tier_1_preferred: str
    tier_2_fallback: str | None = None
    tier_3_statutory_floor: str
    # The problems of the clause it was written for: rule ids of `compliance.clause_rules`.
    settles: list[str] = Field(default_factory=list)
    statutory_floor_bounds: dict[str, Any] = Field(default_factory=dict)
    source_review_id: str | None = None
    source_decision: HITLDecision | None = None
    rationale: str = ""
    statutory_risk_waiver: bool = False
    waiver_rationale: str | None = None
    waiver_approved_by: str | None = None
    waiver_attestation_manifest_id: str | None = None
    attestation_manifest_id: str
    attestation_signature_b64: str = ""
    attestation_chain_hash: str = ""
    signing_key_id: str = ""
    created_by: str = "counsel"
    created_at: str
    updated_at: str


class PlaybookPromoteRequest(_RegimesOpt, _AsOfOpt):
    review_id: str | None = None
    clause_archetype: str | None = None
    original_clause_text: str | None = None
    tier_1_preferred: str | None = None
    tier_2_fallback: str | None = None
    territorial_scope: str | None = None
    rationale: str = ""
    statutory_risk_waiver: bool = False
    waiver_rationale: str | None = None


class PlaybookListResponse(BaseModel):
    tenant_id: str
    playbook_digest: str
    total: int = 0
    rules: list[PrecedentPlaybookRule] = Field(default_factory=list)


class DefinedTermEntry(BaseModel):
    """Structured EN/BM glossary definition extracted from a Deal-Room instrument."""

    term: str
    normalized_term: str
    definition_text: str
    language: Literal["en", "ms"] = "en"
    doc_id: str
    doc_role: DealRoomDocRole = "UNKNOWN"
    clause_id: str = "SEC-1.0"
    span_id: str | None = None
    exclusions: list[str] = Field(default_factory=list)


class ConflictWitnessStep(BaseModel):
    """Single hop in a minimal multi-hop conflict witness path."""

    step_index: int
    doc_id: str
    doc_role: DealRoomDocRole
    clause_id: str = "SEC-1.0"
    span_id: str | None = None
    excerpt: str = ""
    relation_to_next: str | None = None


class ConflictWitness(BaseModel):
    """Minimal unsatisfiable conflict witness path across linked deal documents."""

    witness_id: str
    conflict_type: DealRoomConflictType
    violated_invariant: str
    statutory_node_ids: list[str] = Field(default_factory=list)
    minimal_unsat_core_doc_ids: list[str] = Field(default_factory=list)
    hop_count: int = 1
    steps: list[ConflictWitnessStep] = Field(default_factory=list)


class DealRoomDocumentInput(BaseModel):
    doc_id: str = Field(..., min_length=1)
    title: str = ""
    doc_role: DealRoomDocRole | None = None
    raw_text: str | None = None
    docx_base64: str | None = None
    pdf_base64: str | None = None
    xlsx_base64: str | None = None
    filename: str | None = None
    table_rows: list[list[str]] = Field(default_factory=list)


class DealRoomDocumentSummary(BaseModel):
    doc_id: str
    title: str
    detected_role: DealRoomDocRole
    clause_count: int = 0
    extracted_notice_hours: float | None = None
    territorial_hints: list[str] = Field(default_factory=list)
    foreign_seats: list[str] = Field(default_factory=list)
    liability_cap_myr: float | None = None
    table_amounts_myr: list[float] = Field(default_factory=list)
    defined_terms_count: int = 0
    pii_redactions: int = 0
    security_findings_count: int = 0


class DealRoomPrecedenceEdge(BaseModel):
    source_doc_id: str
    source_role: DealRoomDocRole
    target_doc_id: str
    target_role: DealRoomDocRole
    relation: DealRoomEdgeRelation
    is_conflict: bool = False
    summary: str
    source_clause_ref: str = ""


class DealRoomConflict(BaseModel):
    conflict_id: str
    conflict_type: DealRoomConflictType
    severity: RiskSeverity
    source_doc_id: str
    target_doc_id: str
    source_clause_ref: str = ""
    target_clause_ref: str = ""
    document_chain: list[str] = Field(default_factory=list)
    statutory_node_ids: list[str] = Field(default_factory=list)
    source_span_ids: list[str] = Field(default_factory=list)
    description: str
    remediation_en: str
    remediation_bm: str
    witness: ConflictWitness | None = None


class DealRoomVerifyRequest(_AsOfOpt, _RegimesOpt, _Scope, _SessOpt):
    packet_id: str = Field(default="DEAL-ROOM-001", min_length=1)
    documents: list[DealRoomDocumentInput] = Field(..., min_length=2, max_length=15)
    round_number: int | None = Field(default=None, ge=1)
    previous_packet_id: str | None = None


class DealRoomCoherenceReport(_AsOf, _Scope, _TelDisc):
    packet_id: str
    regimes_evaluated: list[str] = Field(default_factory=list)
    overall_risk: RiskSeverity
    is_coherent: bool
    documents: list[DealRoomDocumentSummary] = Field(default_factory=list)
    precedence_order: list[str] = Field(default_factory=list)
    precedence_edges: list[DealRoomPrecedenceEdge] = Field(default_factory=list)
    defined_terms_index: list[DefinedTermEntry] = Field(default_factory=list)
    conflicts: list[DealRoomConflict] = Field(default_factory=list)
    conflict_witnesses: list[ConflictWitness] = Field(default_factory=list)
    remediation_en: str
    remediation_bm: str
    pii_scrub_summary: PIIScrubSummary
    security_findings: list[DocumentSecurityFinding] = Field(default_factory=list)
    audit_session_id: str
    attestation_manifest: ComplianceAttestationManifest
    attestation_record: AttestationLedgerRecord


class DealRoomPacketRecord(_DRPacketBase):
    """Persisted Deal-Room packet verification snapshot scoped by tenant_id."""

    territorial_scope: TerritorialScope
    regimes_evaluated: list[str] = Field(default_factory=list)
    created_at: str
    documents: list[DealRoomDocumentInput] = Field(default_factory=list)
    clause_snapshots: list[dict[str, Any]] = Field(default_factory=list)
    report: DealRoomCoherenceReport


class DealRoomPacketSummary(_DRPacketBase):
    """Lightweight summary returned by paginated tenant Deal-Room list endpoints."""


class DealRoomPacketListResponse(BaseModel):
    """Paginated list of verified Deal-Room packets for a single tenant."""

    tenant_id: str
    total: int = 0
    limit: int = 20
    offset: int = 0
    items: list[DealRoomPacketSummary] = Field(default_factory=list)


class RegulatoryPackRequest(_Scope, _AsOfOpt, _SessOpt):
    document_id: str = Field(default="REG-PACK-MY-001", min_length=1)
    discovery_timestamp: str = Field(..., min_length=1)
    execution_date: date | None = None
    party_role: PartyRole = "DATA_USER_CONTROLLER"
    # Empty means the laws that bind the party's role.
    triggered_regimes: list[str] = Field(default_factory=list)
    # What is not given stays a marked blank in the drafts.
    incident_summary: str = ""
    contract_text: str | None = None
    organization_name: str = ""
    dpo_contact: str = ""
    transaction_value_myr: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    rehydrate_pii: bool = False
    format: Literal["json", "docx", "lexpack"] = "json"


class RegulatoryArtifactSection(BaseModel):
    artifact_id: str
    regulator: str
    statutory_basis: str
    deadline_myt: str | None = None
    deadline_utc: str | None = None
    act_388_s54_metadata: dict[str, Any] | None = None
    title_en: str
    title_bm: str
    applies_en: str = ""  # when the item is needed, and from when its deadline runs
    applies_bm: str = ""
    body_en: str
    body_bm: str
    missing_en: str = ""  # what the organisation still has to add
    missing_bm: str = ""
    structured_fields: dict[str, Any] = Field(default_factory=dict)


class RegulatoryPackResponse(_DocId, _AsOf, _TelDisc):
    pack_id: str
    discovery_timestamp_utc: str
    discovery_timestamp_myt: str
    party_role: PartyRole
    triggered_regimes: list[str] = Field(default_factory=list)
    pdpd_pack: list[RegulatoryArtifactSection] = Field(default_factory=list)
    nacsa_bnm_pack: list[RegulatoryArtifactSection] = Field(default_factory=list)
    closing_tax_stamp_sheet: list[RegulatoryArtifactSection] = Field(
        default_factory=list
    )
    playbook_snapshot: IncidentPlaybookResponse
    pii_rehydrated_count: int = 0
    audit_session_id: str
    output_sha256: str
    attestation_manifest: ComplianceAttestationManifest
    attestation_record: AttestationLedgerRecord
