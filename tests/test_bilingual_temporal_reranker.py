from datetime import date

from lexgraph_lah.config import settings
from lexgraph_lah.graph.bilingual_router import normalize_and_expand_query
from lexgraph_lah.graph.reranker import rerank_statutes_and_spans
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.schemas.domain import (
    AuthorityTier,
    HierarchyLevel,
    SourceSpan,
    StatutoryNode,
    TemporalEdgeType,
    TerritorialScope,
)


def test_structural_hierarchy_and_strict_source_span_provenance():
    """
    Verifies Act -> Part -> Section -> Subsection -> SourceSpan hierarchy edges
    and strict SourceSpan metadata fields.
    """
    store = get_default_temporal_store()
    chain = store.get_hierarchy_chain("PDPA-2010-SEC-9-V2-SUB-1A")
    levels = [n.hierarchy_level for n in chain]
    assert levels == [
        HierarchyLevel.ACT,
        HierarchyLevel.PART,
        HierarchyLevel.SECTION,
        HierarchyLevel.SUBSECTION,
    ]

    sub_node = store.nodes["PDPA-2010-SEC-9-V2-SUB-1A"]
    assert len(sub_node.source_spans) >= 1
    span = sub_node.source_spans[0]
    assert span.act_number == "Act 709"
    assert span.section_id == "SEC-5(1A)"
    assert span.language == "en"
    assert span.pdf_page == 18 and span.verbatim
    assert "shall comply with the Security Principle" in span.text
    assert span.char_offset_end - span.char_offset_start == len(span.text)
    assert len(span.sha256_hash) == 64

    edge_types = {e.edge_type for e in store.edges}
    assert {
        TemporalEdgeType.HAS_PART,
        TemporalEdgeType.HAS_SECTION,
        TemporalEdgeType.HAS_SUBSECTION,
    } <= edge_types


def test_abstention_gate_triggers_below_078_threshold():
    """
    Verifies the deterministic 0.78 Abstention Gate:
    - Out-of-domain queries return is_abstained=True with 0 spans.
    - Statutory queries above threshold return verified SourceSpans.
    """
    assert settings.abstention_threshold == 0.78
    store = get_default_temporal_store()

    abstained = store.search_with_abstention(
        query="What is the weather forecast for Tokyo tomorrow?",
        as_of_date=date(2026, 3, 15),
    )
    assert abstained.is_abstained is True
    assert abstained.results == []
    assert abstained.max_relevance_score < 0.78
    assert abstained.abstention_reason is not None
    assert "0.78" in abstained.abstention_reason

    grounded = store.search_with_abstention(
        query="72 hours personal data breach notification",
        as_of_date=date(2026, 3, 15),
    )
    assert grounded.is_abstained is False
    assert len(grounded.results) > 0
    assert grounded.max_relevance_score >= 0.78


def test_bilingual_has_translation_and_code_switched_routing():
    """
    Verifies HAS_TRANSLATION / AUTHORITATIVE_TEXT linking and synchronized
    retrieval across English, Bahasa Melayu, and code-switched queries.
    """
    store = get_default_temporal_store()

    pair = store.get_bilingual_pair("PDPA-2010-SEC-9-V2")
    assert pair is not None
    assert pair.en_node is not None and pair.bm_node is not None
    assert pair.en_node.node_id == "PDPA-2010-SEC-9-V2"
    assert pair.bm_node.node_id == "PDPA-2010-SEC-9-V2-BM"
    assert pair.authoritative_node_id == "PDPA-2010-SEC-9-V2-BM"

    assert any(
        e.edge_type == TemporalEdgeType.HAS_TRANSLATION
        and e.source_id == "PDPA-2010-SEC-9-V2"
        and e.target_id == "PDPA-2010-SEC-9-V2-BM"
        for e in store.edges
    )
    assert any(
        e.edge_type == TemporalEdgeType.AUTHORITATIVE_TEXT
        and e.source_id == "PDPA-2010-SEC-9-V2"
        and e.target_id == "PDPA-2010-SEC-9-V2-BM"
        for e in store.edges
    )

    _, bm_lang, _ = normalize_and_expand_query(
        "notis kebocoran data peribadi dalam tempoh 72 jam pemproses data"
    )
    assert bm_lang == "bm"

    _, cs_lang, _ = normalize_and_expand_query(
        "Boleh ke data processor waive liability kalau kena data breach?"
    )
    assert cs_lang == "code_switched"

    bm_search = store.search_with_abstention(
        query="pelantikan pegawai perlindungan data PPD di bawah Seksyen 12A",
        as_of_date=date(2026, 3, 15),
    )
    assert bm_search.is_abstained is False
    returned_ids = {r.node_id for r in bm_search.results}
    assert "PDPA-2010-SEC-12A-V1-BM" in returned_ids
    assert "PDPA-2010-SEC-12A-V1" in returned_ids
    assert len(bm_search.bilingual_pairs) >= 1


def test_bitemporal_gazette_pu_a_b_and_amends_repeals_filtering():
    """
    Verifies as_of_date filtering for Principal Acts, Amendment Acts, and
    P.U. (A) / P.U. (B) Subsidiary Legislation plus AMENDS/REPEALS edges.
    """
    store = get_default_temporal_store()

    def active_on(as_of: date) -> set[str]:
        return {n.node_id for n in store.query_point_in_time(as_of_date=as_of)}

    # Before 2025 only the original Act applies: no gazette phase, s. 12A or s. 12B.
    before = active_on(date(2024, 6, 15))
    assert "PDPA-2010-SEC-9-V1" in before
    assert before.isdisjoint(
        {
            "PDPA-2010-SEC-9-V2",
            "PDPA-2010-SEC-12A-V1",
            "PDPA-2010-SEC-12B-V1",
            "PUB-522-2024-P1",
        }
    )

    # P.U. (B) 522/2024 Phase 2 replaces s. 9 on 2025-04-01, not a day earlier.
    assert "PDPA-2010-SEC-9-V1" in active_on(date(2025, 3, 31))
    phase_2 = active_on(date(2025, 4, 1))
    assert {"PDPA-2010-SEC-9-V2", "PUB-522-2024-P2"} <= phase_2
    assert phase_2.isdisjoint({"PDPA-2010-SEC-9-V1", "PDPA-2010-SEC-12B-V1"})

    # Phase 3 adds the breach notification duty and its guideline on 2025-06-01.
    assert {
        "PDPA-2010-SEC-12A-V1",
        "PDPA-2010-SEC-12B-V1",
        "PDPD-DBN-2025-02",
        "PUB-522-2024-P3",
    } <= active_on(date(2025, 6, 1))

    # Verify AMENDS edge recorded alongside AMENDED_BY
    assert any(
        e.edge_type == TemporalEdgeType.AMENDS
        and e.source_id == "PDPA-2010-SEC-9-V2"
        and e.target_id == "PDPA-2010-SEC-9-V1"
        for e in store.edges
    )

    # Verify REPEALS edge blocks repealed P.U. (A) instrument on repeal date
    custom = TemporalGraphStore()
    old_reg = StatutoryNode(
        node_id="PUA-100-2020",
        act_name="Legacy Regulations 2020",
        act_number="P.U. (A) 100/2020",
        section_code="REG-1",
        text="Legacy regulation text.",
        valid_from=date(2020, 1, 1),
        effective_from=date(2020, 1, 1),
        gazette_ref="P.U. (A) 100/2020",
        authority_tier=AuthorityTier.TIER_4_SUBSIDIARY_LEGISLATION,
    )
    new_reg = StatutoryNode(
        node_id="PUA-200-2025",
        act_name="New Regulations 2025",
        act_number="P.U. (A) 200/2025",
        section_code="REG-1",
        text="New regulation repealing legacy regulation.",
        valid_from=date(2025, 6, 1),
        effective_from=date(2025, 6, 1),
        gazette_ref="P.U. (A) 200/2025",
        authority_tier=AuthorityTier.TIER_4_SUBSIDIARY_LEGISLATION,
    )
    custom.upsert_node(old_reg)
    custom.upsert_node(new_reg)
    custom.repeal_node(
        "PUA-100-2020",
        "PUA-200-2025",
        effective_date=date(2025, 6, 1),
        gazette_ref="P.U. (A) 200/2025",
    )
    assert any(e.edge_type == TemporalEdgeType.REPEALS for e in custom.edges)
    assert [n.node_id for n in custom.query_point_in_time(date(2025, 5, 31))] == [
        "PUA-100-2020"
    ]
    assert [n.node_id for n in custom.query_point_in_time(date(2025, 6, 1))] == [
        "PUA-200-2025"
    ]


def test_five_tier_authority_reranker_and_territorial_isolation():
    """
    Verifies:
    1. 5-tier authority ranking strictly orders Tier 1 > Tier 2 > Tier 3 > Tier 4 > Tier 5
       when provisions have equivalent textual relevance.
    2. Territorial scope filtering prevents Peninsular/Sabah/Sarawak leakage.
    """
    common_text = "Statutory personal data breach compliance framework for Malaysia."
    nodes = [
        StatutoryNode(
            node_id="T5-CIRC",
            act_name="Circular",
            act_number="Circular 1/2025",
            section_code="C-1",
            text=common_text,
            valid_from=date(2025, 1, 1),
            authority_tier=AuthorityTier.TIER_5_AGENCY_CIRCULAR,
            source_spans=[
                SourceSpan(
                    span_id="S5",
                    act_number="Circular 1/2025",
                    section_id="C-1",
                    text=common_text,
                    char_offset_end=len(common_text),
                )
            ],
        ),
        StatutoryNode(
            node_id="T4-PUA",
            act_name="Regulations",
            act_number="P.U. (A) 1/2025",
            section_code="R-1",
            text=common_text,
            valid_from=date(2025, 1, 1),
            authority_tier=AuthorityTier.TIER_4_SUBSIDIARY_LEGISLATION,
            source_spans=[
                SourceSpan(
                    span_id="S4",
                    act_number="P.U. (A) 1/2025",
                    section_id="R-1",
                    text=common_text,
                    char_offset_end=len(common_text),
                )
            ],
        ),
        StatutoryNode(
            node_id="T3-ORD",
            act_name="Ordinance",
            act_number="Cap. 67",
            section_code="O-1",
            text=common_text,
            valid_from=date(2025, 1, 1),
            authority_tier=AuthorityTier.TIER_3_ORDINANCE,
            source_spans=[
                SourceSpan(
                    span_id="S3",
                    act_number="Cap. 67",
                    section_id="O-1",
                    text=common_text,
                    char_offset_end=len(common_text),
                )
            ],
        ),
        StatutoryNode(
            node_id="T2-ACT",
            act_name="Principal Act",
            act_number="Act 709",
            section_code="A-1",
            text=common_text,
            valid_from=date(2025, 1, 1),
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            source_spans=[
                SourceSpan(
                    span_id="S2",
                    act_number="Act 709",
                    section_id="A-1",
                    text=common_text,
                    char_offset_end=len(common_text),
                )
            ],
        ),
        StatutoryNode(
            node_id="T1-CONST",
            act_name="Federal Constitution",
            act_number="Federal Constitution",
            section_code="ART-1",
            text=common_text,
            valid_from=date(1957, 8, 31),
            authority_tier=AuthorityTier.TIER_1_FEDERAL_CONSTITUTION,
            source_spans=[
                SourceSpan(
                    span_id="S1",
                    act_number="Federal Constitution",
                    section_id="ART-1",
                    text=common_text,
                    char_offset_end=len(common_text),
                )
            ],
        ),
    ]

    abstained, _, _, _, ranked = rerank_statutes_and_spans(
        query="personal data breach compliance framework",
        nodes=nodes,
        abstention_threshold=0.78,
    )
    assert abstained is False
    assert [r.node_id for r in ranked] == [
        "T1-CONST",
        "T2-ACT",
        "T3-ORD",
        "T4-PUA",
        "T5-CIRC",
    ]

    # Territorial isolation check
    store = get_default_temporal_store()
    sabah_res = store.search_with_abstention(
        query="working hours and overtime rates for employees",
        as_of_date=date(2026, 3, 15),
        territorial_scope=TerritorialScope.SABAH,
    )
    sabah_ids = {r.node_id for r in sabah_res.results}
    assert "SABAH-CAP67-SEC-104-V1" in sabah_ids
    assert "EA-1955-SEC-60A-V1" not in sabah_ids
    assert "SARAWAK-CAP76-SEC-105-V1" not in sabah_ids

    sarawak_res = store.search_with_abstention(
        query="working hours and overtime rates for employees",
        as_of_date=date(2026, 3, 15),
        territorial_scope=TerritorialScope.SARAWAK,
    )
    sarawak_ids = {r.node_id for r in sarawak_res.results}
    assert "SARAWAK-CAP76-SEC-105-V1" in sarawak_ids
    assert "SABAH-CAP67-SEC-104-V1" not in sarawak_ids
    assert "EA-1955-SEC-60A-V1" not in sarawak_ids
