"""
Comprehensive Malaysian Commercial Statutory Graph Expansion (Epic 2):
  1. Cross-Border Insolvency Act 2026 [Act 877] (P.U. (B) 311/2026 & P.U. (A) 299/2026) expansion
  2. Malaysian Anti-Corruption Commission Act 2009 [Act 694] s. 17A & PMD T.R.U.S.T. Guidelines
  3. Competition Act 2010 [Act 712] s. 4 Horizontal/Vertical Prohibitions & s. 10 Dominance + Act 882 links
  4. Financial Services Act 2013 [Act 758] s. 133 Banking Secrecy & Schedule 14 Permitted Disclosures
  5. Consumer Protection Act 1999 [Act 599] Part IIIA (s. 24A-24I) Unfair Contract Terms

All provisions include bilingual (EN & BM) statutory text, pinpoint SourceSpan citations,
P.U. (A)/(B) commencement/enabling edges, and full InMemory/Neo4j Cypher parity via
TemporalGraphStore mutations.
"""

from __future__ import annotations

from datetime import date
from typing import TYPE_CHECKING

from lexgraph_lah.schemas.domain import (
    AuthorityTier,
    DeonticConstraint,
    HierarchyLevel,
    SourceSpan,
    StatutoryEdge,
    StatutoryNode,
    StatutoryStatus,
    TemporalEdgeType,
    TerritorialScope,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore


def _span(
    span_id: str,
    act_number: str,
    section_id: str,
    citation: str,
    language: str,
    text: str,
) -> SourceSpan:
    return SourceSpan(
        span_id=span_id,
        act_number=act_number,
        section_id=section_id,
        canonical_citation=citation,
        language="ms" if language in {"bm", "ms"} else "en",
        start_char=0,
        end_char=max(1, len(text)),
        text=text,
    )


def _add_pair(
    store: TemporalGraphStore,
    en_node: StatutoryNode,
    bm_node: StatutoryNode,
    *,
    authoritative: str = "bm",
) -> None:
    store.upsert_node(en_node)
    store.upsert_node(bm_node)
    auth_id = bm_node.node_id if authoritative == "bm" else en_node.node_id
    store.link_translation(
        en_node_id=en_node.node_id,
        bm_node_id=bm_node.node_id,
        authoritative_node_id=auth_id,
        effective_date=en_node.valid_from,
        gazette_ref=en_node.gazette_ref,
    )


def seed_commercial_statutes(store: TemporalGraphStore) -> None:
    """Seeds bilingual EN/BM provisions and edges for 7 commercial/cyber statutes into `store`."""
    from lexgraph_lah.graph.bo_statutes import seed_act777_bo
    from lexgraph_lah.graph.cybercrimes_statutes import seed_cybercrimes_bill_2026

    _seed_act877_expansion(store)
    _seed_act694_macc(store)
    _seed_act712_competition(store)
    _seed_act758_fsa(store)
    _seed_act599_cpa_part_iiia(store)
    seed_act777_bo(store)
    seed_cybercrimes_bill_2026(store)


# ---------------------------------------------------------------------------
# 1. Cross-Border Insolvency Act 2026 [Act 877] Expansion
# ---------------------------------------------------------------------------
def _seed_act877_expansion(store: TemporalGraphStore) -> None:
    gazette = date(2026, 1, 30)
    commence = date(2026, 8, 28)

    for part_id, part_code, title in (
        (
            "ACT-877-PART-I",
            "PART-I",
            "Part I — Preliminary & Section 3 Carve-Outs (Act 877)",
        ),
        (
            "ACT-877-PART-III",
            "PART-III",
            "Part III — Recognition of Foreign Proceeding & Relief (Act 877)",
        ),
    ):
        store.upsert_node(
            StatutoryNode(
                node_id=part_id,
                act_name="Cross-Border Insolvency Act 2026",
                act_number="Act 877",
                section_code=part_code,
                parent_node_id="ACT-877-ACT",
                hierarchy_level=HierarchyLevel.PART,
                language="en",
                text=f"{title}: Governs statutory scope, exclusions, COMI recognition, and local creditor safeguards.",
                valid_from=commence,
                gazette_date=gazette,
                status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
                authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
                territorial_scope=[TerritorialScope.ALL_MALAYSIA],
                gazette_ref="Act 877 / P.U. (B) 311/2026",
                regime_code="ACT_877",
            )
        )

    s3_ind_constraints = [
        DeonticConstraint(
            constraint_id="DC-ACT877-S3-INDIVIDUAL-CARVEOUT",
            regime_id="ACT_877",
            modality="PROHIBITION",
            metric_key="insolvency_individual_carveout_preserved",
            operator="==",
            threshold_value=True,
            description=(
                "Section 3 excludes natural-person individuals alongside BNM-regulated "
                "financial institutions from Act 877 cross-border insolvency recognition and stays."
            ),
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-877-SEC-3-INDIVIDUAL-V1",
            act_name="Cross-Border Insolvency Act 2026",
            act_number="Act 877",
            section_code="SEC-3(b)",
            parent_node_id="ACT-877-PART-I",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="en",
            text=(
                "Section 3(b) (Statutory Carve-Out for Natural Persons / Individuals - Act 877): "
                "This Act does not apply to an individual or natural-person debtor whose insolvency "
                "remains governed exclusively by domestic Malaysian bankruptcy law [Act 360], nor "
                "to BNM-regulated licensed financial institutions."
            ),
            valid_from=commence,
            gazette_date=gazette,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 877 s. 3(b) (P.U. (B) 311/2026)",
            regime_code="ACT_877",
            carve_out_metadata={
                "excluded_entities": [
                    "NATURAL_PERSON",
                    "INDIVIDUAL",
                    "BNM_FINANCIAL_INSTITUTION",
                ],
                "commencement_date": "2026-08-28",
            },
            source_spans=[
                _span(
                    "SPAN-ACT877-SEC-3B-EN",
                    "Act 877",
                    "SEC-3(b)",
                    "Cross-Border Insolvency Act 2026 [Act 877] s. 3(b)",
                    "en",
                    "Act 877 s. 3 excludes natural-person individuals and BNM financial institutions.",
                )
            ],
            deontic_constraints=s3_ind_constraints,
        ),
        StatutoryNode(
            node_id="ACT-877-SEC-3-INDIVIDUAL-V1-BM",
            act_name="Akta Insolvensi Rentas Sempadan 2026",
            act_number="Act 877",
            section_code="SEC-3(b)",
            parent_node_id="ACT-877-PART-I",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="bm",
            text=(
                "Seksyen 3(b) (Pengecualian Statutori Individu Orang Asli - Akta 877): "
                "Akta ini tidak terpakai kepada individu atau orang asli serta institusi kewangan "
                "berlesen yang dikawal selia oleh Bank Negara Malaysia."
            ),
            valid_from=commence,
            gazette_date=gazette,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 877 s. 3(b) (P.U. (B) 311/2026)",
            regime_code="ACT_877",
            carve_out_metadata={
                "excluded_entities": [
                    "NATURAL_PERSON",
                    "INDIVIDUAL",
                    "BNM_FINANCIAL_INSTITUTION",
                ],
                "commencement_date": "2026-08-28",
            },
            source_spans=[
                _span(
                    "SPAN-ACT877-SEC-3B-BM",
                    "Act 877",
                    "SEC-3(b)",
                    "Akta Insolvensi Rentas Sempadan 2026 [Akta 877] s. 3(b) (BM)",
                    "bm",
                    "Seksyen 3(b) Akta 877 mengecualikan individu dan institusi kewangan BNM.",
                )
            ],
            deontic_constraints=s3_ind_constraints,
        ),
    )

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-877-SEC-15-V1",
            act_name="Cross-Border Insolvency Act 2026",
            act_number="Act 877",
            section_code="SEC-15",
            parent_node_id="ACT-877-PART-III",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 15 (Application for Recognition of Foreign Proceeding - Act 877): "
                "A foreign representative may apply to the High Court for recognition of the "
                "foreign proceeding accompanied by a certified decision commencing the proceeding, "
                "appointment certificate, and full disclosure of all known foreign proceedings."
            ),
            valid_from=commence,
            gazette_date=gazette,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 877 s. 15 (P.U. (B) 311/2026)",
            regime_code="ACT_877",
            source_spans=[
                _span(
                    "SPAN-ACT877-SEC-15-EN",
                    "Act 877",
                    "SEC-15",
                    "Cross-Border Insolvency Act 2026 [Act 877] s. 15",
                    "en",
                    "Section 15 requires formal High Court application and certified foreign order.",
                )
            ],
        ),
        StatutoryNode(
            node_id="ACT-877-SEC-15-V1-BM",
            act_name="Akta Insolvensi Rentas Sempadan 2026",
            act_number="Act 877",
            section_code="SEC-15",
            parent_node_id="ACT-877-PART-III",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 15 (Permohonan Pengiktirafan Prosiding Asing - Akta 877): "
                "Wakil asing boleh memohon kepada Mahkamah Tinggi bagi pengiktirafan prosiding asing "
                "dengan melampirkan salinan diperakui perintah pembukaan prosiding dan perakuan pelantikan."
            ),
            valid_from=commence,
            gazette_date=gazette,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 877 s. 15 (P.U. (B) 311/2026)",
            regime_code="ACT_877",
            source_spans=[
                _span(
                    "SPAN-ACT877-SEC-15-BM",
                    "Act 877",
                    "SEC-15",
                    "Akta Insolvensi Rentas Sempadan 2026 [Akta 877] s. 15 (BM)",
                    "bm",
                    "Seksyen 15 menghendaki permohonan pengiktirafan berserta perintah diperakui.",
                )
            ],
        ),
    )

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-877-SEC-20-V1",
            act_name="Cross-Border Insolvency Act 2026",
            act_number="Act 877",
            section_code="SEC-20",
            parent_node_id="ACT-877-PART-III",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 20 (Effects of Recognition of Foreign Main Proceeding - Act 877): "
                "Upon recognition of a foreign main COMI proceeding, commencement or continuation "
                "of individual actions and execution against debtor assets are stayed, strictly "
                "subject to Section 3 statutory exclusions (BNM FIs & individuals) and Section 21."
            ),
            valid_from=commence,
            gazette_date=gazette,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 877 s. 20 (P.U. (B) 311/2026)",
            regime_code="ACT_877",
            source_spans=[
                _span(
                    "SPAN-ACT877-SEC-20-EN",
                    "Act 877",
                    "SEC-20",
                    "Cross-Border Insolvency Act 2026 [Act 877] s. 20",
                    "en",
                    "Section 20 automatic stay upon COMI recognition remains subject to s. 3 carve-outs.",
                )
            ],
        ),
        StatutoryNode(
            node_id="ACT-877-SEC-20-V1-BM",
            act_name="Akta Insolvensi Rentas Sempadan 2026",
            act_number="Act 877",
            section_code="SEC-20",
            parent_node_id="ACT-877-PART-III",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 20 (Kesan Pengiktirafan Prosiding Utama Asing - Akta 877): "
                "Setelah pengiktirafan prosiding utama COMI, tindakan dan pelaksanaan terhadap aset "
                "penghutang digantung tertakluk kepada pengecualian Seksyen 3 dan perlindungan Seksyen 21."
            ),
            valid_from=commence,
            gazette_date=gazette,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 877 s. 20 (P.U. (B) 311/2026)",
            regime_code="ACT_877",
            source_spans=[
                _span(
                    "SPAN-ACT877-SEC-20-BM",
                    "Act 877",
                    "SEC-20",
                    "Akta Insolvensi Rentas Sempadan 2026 [Akta 877] s. 20 (BM)",
                    "bm",
                    "Seksyen 20 penggantungan automatik tertakluk kepada Seksyen 3 dan Seksyen 21.",
                )
            ],
        ),
    )

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-877-SEC-22-V1",
            act_name="Cross-Border Insolvency Act 2026",
            act_number="Act 877",
            section_code="SEC-22",
            parent_node_id="ACT-877-PART-III",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 22 (Protection of Creditors and Other Interested Persons - Act 877): "
                "In granting, modifying, or terminating relief under sections 19 or 21, the Court "
                "shall be satisfied that the interests of Malaysian creditors and other interested "
                "persons are adequately protected."
            ),
            valid_from=commence,
            gazette_date=gazette,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 877 s. 22 (P.U. (B) 311/2026)",
            regime_code="ACT_877",
            source_spans=[
                _span(
                    "SPAN-ACT877-SEC-22-EN",
                    "Act 877",
                    "SEC-22",
                    "Cross-Border Insolvency Act 2026 [Act 877] s. 22",
                    "en",
                    "Section 22 requires adequate protection of Malaysian creditors when modifying relief.",
                )
            ],
        ),
        StatutoryNode(
            node_id="ACT-877-SEC-22-V1-BM",
            act_name="Akta Insolvensi Rentas Sempadan 2026",
            act_number="Act 877",
            section_code="SEC-22",
            parent_node_id="ACT-877-PART-III",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 22 (Perlindungan Pemiutang dan Orang Berkepentingan - Akta 877): "
                "Sebelum memberikan atau mengubah relif di bawah seksyen 19 atau 21, Mahkamah "
                "hendaklah berpuas hati bahawa kepentingan pemiutang Malaysia dilindungi secukupnya."
            ),
            valid_from=commence,
            gazette_date=gazette,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 877 s. 22 (P.U. (B) 311/2026)",
            regime_code="ACT_877",
            source_spans=[
                _span(
                    "SPAN-ACT877-SEC-22-BM",
                    "Act 877",
                    "SEC-22",
                    "Akta Insolvensi Rentas Sempadan 2026 [Akta 877] s. 22 (BM)",
                    "bm",
                    "Seksyen 22 memastikan perlindungan mencukupi bagi pemiutang Malaysia.",
                )
            ],
        ),
    )

    for target_id in (
        "ACT-877-SEC-3-INDIVIDUAL-V1",
        "ACT-877-SEC-15-V1",
        "ACT-877-SEC-20-V1",
        "ACT-877-SEC-22-V1",
    ):
        store.add_citation(
            "PUB-311-2026-COMMENCEMENT",
            target_id,
            effective_date=commence,
            gazette_ref="P.U. (B) 311/2026 Commencement",
        )
    store.add_citation(
        "ACT-877-ACT",
        "PUA-299-2026-REG-2",
        effective_date=commence,
        gazette_ref="Act 877 enables P.U. (A) 299/2026",
    )
    store.add_citation(
        "ACT-877-SEC-20-V1",
        "ACT-877-SEC-3-V1",
        effective_date=commence,
        gazette_ref="Act 877 s. 20 subject to s. 3 carve-out",
    )
    store.add_citation(
        "ACT-877-SEC-22-V1",
        "ACT-877-SEC-21-V1",
        effective_date=commence,
        gazette_ref="Act 877 s. 22 <-> s. 21(3) RM200k floor",
    )


# ---------------------------------------------------------------------------
# 2. Malaysian Anti-Corruption Commission Act 2009 [Act 694] s. 17A & T.R.U.S.T.
# ---------------------------------------------------------------------------
def _seed_act694_macc(store: TemporalGraphStore) -> None:
    act_start = date(2009, 1, 1)
    s17a_start = date(2020, 6, 1)
    trust_date = date(2018, 12, 10)

    store.upsert_node(
        StatutoryNode(
            node_id="ACT-694-ACT",
            act_name="Malaysian Anti-Corruption Commission Act 2009",
            act_number="Act 694",
            section_code="ACT-694",
            hierarchy_level=HierarchyLevel.ACT,
            language="en",
            text=(
                "Malaysian Anti-Corruption Commission Act 2009 [Act 694]: Establishes corruption "
                "offences, investigation powers, and strict corporate liability (s. 17A, eff. 2020-06-01)."
            ),
            valid_from=act_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 694",
            regime_code="ACT_694",
        )
    )
    store.upsert_node(
        StatutoryNode(
            node_id="ACT-694-PART-IV",
            act_name="Malaysian Anti-Corruption Commission Act 2009",
            act_number="Act 694",
            section_code="PART-IV",
            parent_node_id="ACT-694-ACT",
            hierarchy_level=HierarchyLevel.PART,
            language="en",
            text="Part IV — Offences (including Section 17A Offence by Commercial Organization).",
            valid_from=act_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 694 Part IV",
            regime_code="ACT_694",
        )
    )
    store.upsert_node(
        StatutoryNode(
            node_id="PUB-247-2020-COMMENCEMENT",
            act_name="P.U. (B) 247/2020 Notification of Commencement (Act A1567 / s. 17A)",
            act_number="P.U. (B) 247/2020",
            section_code="COMMENCEMENT",
            parent_node_id="ACT-694-ACT",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="en",
            text=(
                "P.U. (B) 247/2020: Appoints 1 June 2020 as commencement date for Section 17A "
                "corporate liability of commercial organizations under Act 694 [Act A1567]."
            ),
            valid_from=s17a_start,
            gazette_date=date(2020, 5, 29),
            authority_tier=AuthorityTier.TIER_3_SUBSIDIARY_LEGISLATION,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="P.U. (B) 247/2020",
            regime_code="ACT_694",
            source_spans=[
                _span(
                    "SPAN-PUB-247-2020",
                    "P.U. (B) 247/2020",
                    "COMMENCEMENT",
                    "P.U. (B) 247/2020 (Act 694 s. 17A Commencement 2020-06-01)",
                    "en",
                    "P.U. (B) 247/2020 appoints 1 June 2020 for Act 694 s. 17A commencement.",
                )
            ],
        )
    )
    store.upsert_node(
        StatutoryNode(
            node_id="PMD-TRUST-GUIDELINES-2018",
            act_name="PMD Guidelines on Adequate Procedures (T.R.U.S.T. Principles)",
            act_number="Act 694 s. 17A(5)",
            section_code="T.R.U.S.T.",
            parent_node_id="ACT-694-ACT",
            hierarchy_level=HierarchyLevel.PROVISO,
            language="en",
            text=(
                "Prime Minister's Department Guidelines on Adequate Procedures (T.R.U.S.T.): "
                "(T)op-level commitment, (R)isk assessment, (U)ndertake control measures, "
                "(S)ystematic review, monitoring and enforcement, and (T)raining and communication."
            ),
            valid_from=trust_date,
            authority_tier=AuthorityTier.TIER_5_AGENCY_CIRCULAR,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="PMD Adequate Procedures Guidelines (s. 17A(5))",
            regime_code="ACT_694",
            source_spans=[
                _span(
                    "SPAN-PMD-TRUST-2018",
                    "Act 694 s. 17A(5)",
                    "T.R.U.S.T.",
                    "PMD Guidelines on Adequate Procedures (T.R.U.S.T.)",
                    "en",
                    "T.R.U.S.T. adequate procedures: Top-level commitment, Risk assessment, Control measures, Systematic audit, Training.",
                )
            ],
        )
    )

    s17a1_c = [
        DeonticConstraint(
            constraint_id="DC-ACT694-S17A-ASSOC-WARRANTY",
            regime_id="ACT_694",
            modality="OBLIGATION",
            metric_key="macc_s17a_associated_persons_warranty",
            operator="==",
            threshold_value=True,
            description=(
                "Commercial agreements require anti-bribery warranties expressly covering all "
                "'associated persons' under Act 694 s. 17A(1) & s. 17A(6)."
            ),
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-694-SEC-17A-1-V1",
            act_name="Malaysian Anti-Corruption Commission Act 2009",
            act_number="Act 694",
            section_code="SEC-17A(1)",
            parent_node_id="ACT-694-PART-IV",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 17A(1) (Offence by Commercial Organization - Act 694): A commercial "
                "organization commits an offence if a person associated with it corruptly gives, "
                "agrees to give, promises or offers any gratification to obtain or retain business "
                "or a business advantage."
            ),
            valid_from=s17a_start,
            gazette_date=date(2020, 5, 29),
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 694 s. 17A(1) [Act A1567]",
            regime_code="ACT_694",
            source_spans=[
                _span(
                    "SPAN-ACT694-S17A-1-EN",
                    "Act 694",
                    "SEC-17A(1)",
                    "MACC Act 2009 [Act 694] s. 17A(1)",
                    "en",
                    "Strict corporate liability when an associated person corruptly offers gratification to retain business.",
                )
            ],
            deontic_constraints=s17a1_c,
        ),
        StatutoryNode(
            node_id="ACT-694-SEC-17A-1-V1-BM",
            act_name="Akta Suruhanjaya Pencegahan Rasuah Malaysia 2009",
            act_number="Act 694",
            section_code="SEC-17A(1)",
            parent_node_id="ACT-694-PART-IV",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 17A(1) (Kesalahan oleh Organisasi Komersial - Akta 694): "
                "Sesuatu organisasi komersial melakukan suatu kesalahan jika seseorang yang bersekutu "
                "dengannya secara rasuah memberikan atau menawarkan suapan bagi memperoleh perniagaan."
            ),
            valid_from=s17a_start,
            gazette_date=date(2020, 5, 29),
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 694 s. 17A(1) [Akta A1567]",
            regime_code="ACT_694",
            source_spans=[
                _span(
                    "SPAN-ACT694-S17A-1-BM",
                    "Act 694",
                    "SEC-17A(1)",
                    "Akta SPRM 2009 [Akta 694] s. 17A(1) (BM)",
                    "bm",
                    "Liabiliti korporat ketat apabila orang yang bersekutu menawarkan suapan.",
                )
            ],
            deontic_constraints=s17a1_c,
        ),
    )

    s17a2_c = [
        DeonticConstraint(
            constraint_id="DC-ACT694-S17A-FINE",
            regime_id="ACT_694",
            modality="PROHIBITION",
            metric_key="macc_s17a_min_fine_myr",
            operator=">=",
            threshold_value=1000000.0,
            unit="MYR",
            description="Act 694 s. 17A(2) minimum fine floor: higher of 10x gratification value or RM1,000,000.",
        ),
        DeonticConstraint(
            constraint_id="DC-ACT694-S17A-IMPRISONMENT",
            regime_id="ACT_694",
            modality="PROHIBITION",
            metric_key="macc_s17a_max_imprisonment_years",
            operator=">=",
            threshold_value=20.0,
            unit="years",
            description="Act 694 s. 17A(2) maximum imprisonment term up to 20 years.",
        ),
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-694-SEC-17A-2-V1",
            act_name="Malaysian Anti-Corruption Commission Act 2009",
            act_number="Act 694",
            section_code="SEC-17A(2)",
            parent_node_id="ACT-694-PART-IV",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="en",
            text=(
                "Section 17A(2) (Corporate Liability Penalty Floor - Act 694): Liable on conviction "
                "to a fine of not less than 10 times the sum or value of the gratification or "
                "RM1,000,000, whichever is higher, or to imprisonment not exceeding 20 years, or both."
            ),
            valid_from=s17a_start,
            gazette_date=date(2020, 5, 29),
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 694 s. 17A(2)",
            regime_code="ACT_694",
            source_spans=[
                _span(
                    "SPAN-ACT694-S17A-2-EN",
                    "Act 694",
                    "SEC-17A(2)",
                    "MACC Act 2009 [Act 694] s. 17A(2)",
                    "en",
                    "Minimum fine >= 10x gratification or RM1,000,000 (whichever higher) and/or 20 years jail.",
                )
            ],
            deontic_constraints=s17a2_c,
        ),
        StatutoryNode(
            node_id="ACT-694-SEC-17A-2-V1-BM",
            act_name="Akta Suruhanjaya Pencegahan Rasuah Malaysia 2009",
            act_number="Act 694",
            section_code="SEC-17A(2)",
            parent_node_id="ACT-694-PART-IV",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="bm",
            text=(
                "Seksyen 17A(2) (Penalti Liabiliti Korporat - Akta 694): Denda tidak kurang daripada "
                "10 kali ganda nilai suapan atau RM1,000,000 mengikut mana-mana yang lebih tinggi, "
                "atau penjara sehingga 20 tahun, atau kedua-duanya."
            ),
            valid_from=s17a_start,
            gazette_date=date(2020, 5, 29),
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 694 s. 17A(2)",
            regime_code="ACT_694",
            source_spans=[
                _span(
                    "SPAN-ACT694-S17A-2-BM",
                    "Act 694",
                    "SEC-17A(2)",
                    "Akta SPRM 2009 [Akta 694] s. 17A(2) (BM)",
                    "bm",
                    "Denda minimum 10x suapan atau RM1,000,000 dan penjara sehingga 20 tahun.",
                )
            ],
            deontic_constraints=s17a2_c,
        ),
    )

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-694-SEC-17A-3-V1",
            act_name="Malaysian Anti-Corruption Commission Act 2009",
            act_number="Act 694",
            section_code="SEC-17A(3)",
            parent_node_id="ACT-694-PART-IV",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="en",
            text=(
                "Section 17A(3) (Deemed Personal Liability of Directors & Controllers - Act 694): "
                "Directors, controllers, officers, partners or management are deemed personally liable "
                "unless they prove lack of consent/connivance and exercise of due diligence."
            ),
            valid_from=s17a_start,
            gazette_date=date(2020, 5, 29),
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 694 s. 17A(3)",
            regime_code="ACT_694",
            source_spans=[
                _span(
                    "SPAN-ACT694-S17A-3-EN",
                    "Act 694",
                    "SEC-17A(3)",
                    "MACC Act 2009 [Act 694] s. 17A(3)",
                    "en",
                    "Directors and officers are deemed personally liable absent due diligence proof.",
                )
            ],
        ),
        StatutoryNode(
            node_id="ACT-694-SEC-17A-3-V1-BM",
            act_name="Akta Suruhanjaya Pencegahan Rasuah Malaysia 2009",
            act_number="Act 694",
            section_code="SEC-17A(3)",
            parent_node_id="ACT-694-PART-IV",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="bm",
            text=(
                "Seksyen 17A(3) (Liabiliti Peribadi Pengarah & Pengawal - Akta 694): "
                "Pengarah, pengawal, pegawai atau pekongsi disifatkan turut melakukan kesalahan kecuali "
                "dibuktikan tiada persetujuan dan usaha wajar telah dijalankan."
            ),
            valid_from=s17a_start,
            gazette_date=date(2020, 5, 29),
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 694 s. 17A(3)",
            regime_code="ACT_694",
            source_spans=[
                _span(
                    "SPAN-ACT694-S17A-3-BM",
                    "Act 694",
                    "SEC-17A(3)",
                    "Akta SPRM 2009 [Akta 694] s. 17A(3) (BM)",
                    "bm",
                    "Pengarah disifatkan bertanggungan melainkan usaha wajar dibuktikan.",
                )
            ],
        ),
    )

    s17a4_c = [
        DeonticConstraint(
            constraint_id="DC-ACT694-S17A-TRUST-AUDIT",
            regime_id="ACT_694",
            modality="OBLIGATION",
            metric_key="macc_trust_audit_covenant_required",
            operator="==",
            threshold_value=True,
            description=(
                "Section 17A(4) & PMD T.R.U.S.T. Guidelines require audit rights, compliance "
                "certification covenants, and immediate corruption termination triggers."
            ),
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-694-SEC-17A-4-V1",
            act_name="Malaysian Anti-Corruption Commission Act 2009",
            act_number="Act 694",
            section_code="SEC-17A(4)",
            parent_node_id="ACT-694-PART-IV",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="en",
            text=(
                "Section 17A(4) (Adequate Procedures Defence / T.R.U.S.T. - Act 694): It is a "
                "defence for the commercial organization to prove it had adequate procedures in place "
                "under PMD T.R.U.S.T. Guidelines (systematic audit, compliance certification, and "
                "immediate termination triggers) to prevent associated persons from committing corruption."
            ),
            valid_from=s17a_start,
            gazette_date=date(2020, 5, 29),
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 694 s. 17A(4) & PMD T.R.U.S.T.",
            regime_code="ACT_694",
            source_spans=[
                _span(
                    "SPAN-ACT694-S17A-4-EN",
                    "Act 694",
                    "SEC-17A(4)",
                    "MACC Act 2009 [Act 694] s. 17A(4)",
                    "en",
                    "Adequate procedures defence requires T.R.U.S.T. controls, audit, certification, and termination triggers.",
                )
            ],
            deontic_constraints=s17a4_c,
        ),
        StatutoryNode(
            node_id="ACT-694-SEC-17A-4-V1-BM",
            act_name="Akta Suruhanjaya Pencegahan Rasuah Malaysia 2009",
            act_number="Act 694",
            section_code="SEC-17A(4)",
            parent_node_id="ACT-694-PART-IV",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="bm",
            text=(
                "Seksyen 17A(4) (Pembelaan Tatacara Mencukupi / T.R.U.S.T. - Akta 694): Organisasi "
                "komersial perlu membuktikan kewujudan tatacara mencukupi termasuk audit berkala, "
                "pensijilan pematuhan dan penamatan serta-merta jika berlaku pelanggaran rasuah."
            ),
            valid_from=s17a_start,
            gazette_date=date(2020, 5, 29),
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 694 s. 17A(4)",
            regime_code="ACT_694",
            source_spans=[
                _span(
                    "SPAN-ACT694-S17A-4-BM",
                    "Act 694",
                    "SEC-17A(4)",
                    "Akta SPRM 2009 [Akta 694] s. 17A(4) (BM)",
                    "bm",
                    "Tatacara mencukupi merangkumi hak audit, pensijilan pematuhan dan penamatan serta-merta.",
                )
            ],
            deontic_constraints=s17a4_c,
        ),
    )

    s17a6_c = [
        DeonticConstraint(
            constraint_id="DC-ACT694-S17A-FLOWDOWN",
            regime_id="ACT_694",
            modality="OBLIGATION",
            metric_key="macc_subcontractor_flowdown_required",
            operator="==",
            threshold_value=True,
            description="Section 17A(6) requires anti-bribery flow-down to all sub-contractors, agents, and representatives.",
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-694-SEC-17A-6-V1",
            act_name="Malaysian Anti-Corruption Commission Act 2009",
            act_number="Act 694",
            section_code="SEC-17A(6)",
            parent_node_id="ACT-694-PART-IV",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="en",
            text=(
                "Section 17A(6) (Definition of Associated Person & Flow-Down - Act 694): A person "
                "is associated with a commercial organization if that person is a director, partner, "
                "employee, or sub-contractor / agent performing services for or on behalf of the "
                "organization, mandating contractual anti-bribery flow-down."
            ),
            valid_from=s17a_start,
            gazette_date=date(2020, 5, 29),
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 694 s. 17A(6)",
            regime_code="ACT_694",
            source_spans=[
                _span(
                    "SPAN-ACT694-S17A-6-EN",
                    "Act 694",
                    "SEC-17A(6)",
                    "MACC Act 2009 [Act 694] s. 17A(6)",
                    "en",
                    "Associated person includes sub-contractors, agents, and service performers requiring flow-down.",
                )
            ],
            deontic_constraints=s17a6_c,
        ),
        StatutoryNode(
            node_id="ACT-694-SEC-17A-6-V1-BM",
            act_name="Akta Suruhanjaya Pencegahan Rasuah Malaysia 2009",
            act_number="Act 694",
            section_code="SEC-17A(6)",
            parent_node_id="ACT-694-PART-IV",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="bm",
            text=(
                "Seksyen 17A(6) (Tafsiran Orang yang Bersekutu & Aliran Terma - Akta 694): "
                "Orang yang bersekutu merangkumi pengarah, pekerja, ejen dan subkontraktor yang "
                "melaksanakan perkhidmatan bagi pihak organisasi komersial."
            ),
            valid_from=s17a_start,
            gazette_date=date(2020, 5, 29),
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 694 s. 17A(6)",
            regime_code="ACT_694",
            source_spans=[
                _span(
                    "SPAN-ACT694-S17A-6-BM",
                    "Act 694",
                    "SEC-17A(6)",
                    "Akta SPRM 2009 [Akta 694] s. 17A(6) (BM)",
                    "bm",
                    "Orang bersekutu meliputi subkontraktor dan ejen yang memerlukan aliran terma anti-rasuah.",
                )
            ],
            deontic_constraints=s17a6_c,
        ),
    )

    for target_id in (
        "ACT-694-SEC-17A-1-V1",
        "ACT-694-SEC-17A-2-V1",
        "ACT-694-SEC-17A-3-V1",
        "ACT-694-SEC-17A-4-V1",
        "ACT-694-SEC-17A-6-V1",
    ):
        store.add_citation(
            "PUB-247-2020-COMMENCEMENT",
            target_id,
            effective_date=s17a_start,
            gazette_ref="P.U. (B) 247/2020 Commencement",
        )
    store.add_citation(
        "PMD-TRUST-GUIDELINES-2018",
        "ACT-694-SEC-17A-4-V1",
        effective_date=s17a_start,
        gazette_ref="Act 694 s. 17A(5) T.R.U.S.T.",
    )
    store.add_citation(
        "ACT-694-SEC-17A-6-V1",
        "ACT-882-SEC-28-V1",
        effective_date=s17a_start,
        gazette_ref="Act 694 s. 17A(6) <-> Act 882 Procurement Sub-Contract Integrity",
    )


# ---------------------------------------------------------------------------
# 3. Competition Act 2010 [Act 712]
# ---------------------------------------------------------------------------
def _seed_act712_competition(store: TemporalGraphStore) -> None:
    eff = date(2012, 1, 1)
    ch1_eff = date(2012, 5, 2)
    ch2_eff = date(2012, 7, 26)

    store.upsert_node(
        StatutoryNode(
            node_id="ACT-712-ACT",
            act_name="Competition Act 2010",
            act_number="Act 712",
            section_code="ACT-712",
            hierarchy_level=HierarchyLevel.ACT,
            language="en",
            text=(
                "Competition Act 2010 [Act 712]: Prohibits anti-competitive agreements (Part II Chapter 1) "
                "and abuse of dominant position (Part II Chapter 2), enforced by MyCC."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 712 / P.U. (B) 384/2010",
            regime_code="ACT_712",
        )
    )
    store.upsert_node(
        StatutoryNode(
            node_id="ACT-712-PART-II",
            act_name="Competition Act 2010",
            act_number="Act 712",
            section_code="PART-II",
            parent_node_id="ACT-712-ACT",
            hierarchy_level=HierarchyLevel.PART,
            language="en",
            text="Part II — Anti-Competitive Practices (Chapter 1 Agreements s. 4; Chapter 2 Dominance s. 10).",
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 712 Part II",
            regime_code="ACT_712",
        )
    )
    store.upsert_node(
        StatutoryNode(
            node_id="PUB-384-2010-COMMENCEMENT",
            act_name="P.U. (B) 384/2010 Commencement (Competition Act 2010)",
            act_number="P.U. (B) 384/2010",
            section_code="COMMENCEMENT",
            parent_node_id="ACT-712-ACT",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="en",
            text="P.U. (B) 384/2010: Appoints 1 January 2012 as commencement date for Act 712.",
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_3_SUBSIDIARY_LEGISLATION,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="P.U. (B) 384/2010",
            regime_code="ACT_712",
        )
    )
    store.upsert_node(
        StatutoryNode(
            node_id="MYCC-GUIDELINE-CH1-2012",
            act_name="MyCC Guidelines on Chapter 1 Prohibition (Anti-Competitive Agreements)",
            act_number="MyCC Ch.1 Guidelines",
            section_code="CH-1",
            parent_node_id="ACT-712-ACT",
            hierarchy_level=HierarchyLevel.PROVISO,
            language="en",
            text=(
                "MyCC Chapter 1 Guidelines: Treats hardcore Resale Price Maintenance (RPM), horizontal "
                "price fixing, market/territorial allocation, non-poaching, and tender bid-rigging "
                "as serious infringements under Act 712 s. 4."
            ),
            valid_from=ch1_eff,
            authority_tier=AuthorityTier.TIER_5_AGENCY_CIRCULAR,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="MyCC Ch.1 Guidelines (2012)",
            regime_code="ACT_712",
        )
    )
    store.upsert_node(
        StatutoryNode(
            node_id="MYCC-GUIDELINE-CH2-2012",
            act_name="MyCC Guidelines on Chapter 2 Prohibition (Abuse of Dominant Position)",
            act_number="MyCC Ch.2 Guidelines",
            section_code="CH-2",
            parent_node_id="ACT-712-ACT",
            hierarchy_level=HierarchyLevel.PROVISO,
            language="en",
            text=(
                "MyCC Chapter 2 Guidelines: Prohibits coercive tying, exclusivity rebates, predatory "
                "pricing, and discriminatory lock-in conditions by dominant undertakings under Act 712 s. 10."
            ),
            valid_from=ch2_eff,
            authority_tier=AuthorityTier.TIER_5_AGENCY_CIRCULAR,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="MyCC Ch.2 Guidelines (2012)",
            regime_code="ACT_712",
        )
    )

    s4_1_c = [
        DeonticConstraint(
            constraint_id="DC-ACT712-S4-1-NO-RPM",
            regime_id="ACT_712",
            modality="PROHIBITION",
            metric_key="competition_no_rpm",
            operator="==",
            threshold_value=True,
            description="Section 4(1) prohibits Resale Price Maintenance (RPM) & vertical price-fixing.",
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-712-SEC-4-1-V1",
            act_name="Competition Act 2010",
            act_number="Act 712",
            section_code="SEC-4(1)",
            parent_node_id="ACT-712-PART-II",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 4(1) (Prohibited Horizontal & Vertical Agreements / RPM - Act 712): "
                "A horizontal or vertical agreement between enterprises is prohibited insofar as it "
                "has the object or effect of significantly preventing, restricting or distorting "
                "competition, including hardcoded minimum Resale Price Maintenance (RPM)."
            ),
            valid_from=eff,
            valid_to=date(2026, 12, 1),
            effective_to=date(2026, 11, 30),
            status=StatutoryStatus.AMENDED,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 712 s. 4(1)",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACT712-S4-1-EN",
                    "Act 712",
                    "SEC-4(1)",
                    "Competition Act 2010 [Act 712] s. 4(1)",
                    "en",
                    "Prohibits anti-competitive vertical/horizontal agreements including minimum RPM.",
                )
            ],
            deontic_constraints=s4_1_c,
        ),
        StatutoryNode(
            node_id="ACT-712-SEC-4-1-V1-BM",
            act_name="Akta Persaingan 2010",
            act_number="Act 712",
            section_code="SEC-4(1)",
            parent_node_id="ACT-712-PART-II",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 4(1) (Perjanjian Anti-Persaingan & Penetapan Harga Jualan Semula - Akta 712): "
                "Suatu perjanjian mendatar atau menegak adalah dilarang jika bertujuan atau berkesan "
                "menghalang atau menyekat persaingan termasuk penentuan harga jualan semula minimum (RPM)."
            ),
            valid_from=eff,
            valid_to=date(2026, 12, 1),
            effective_to=date(2026, 11, 30),
            status=StatutoryStatus.AMENDED,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 712 s. 4(1)",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACT712-S4-1-BM",
                    "Act 712",
                    "SEC-4(1)",
                    "Akta Persaingan 2010 [Akta 712] s. 4(1) (BM)",
                    "bm",
                    "Melarang perjanjian anti-persaingan termasuk penetapan harga jualan semula minimum.",
                )
            ],
            deontic_constraints=s4_1_c,
        ),
    )

    # Competition (Amendment) Act 2026 [Act A1800] & Competition Commission (Amendment) Act 2026 [Act A1801]
    # Royal Assent 2026-10-08, Gazetted 2026-10-23, Commenced 2026-12-01 (No merger control).
    act_a1800_gazette = date(2026, 10, 23)
    act_a1800_eff = date(2026, 12, 1)

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-712-SEC-4-1-V2",
            act_name="Competition Act 2010 (as amended by Act A1800)",
            act_number="Act 712",
            section_code="SEC-4(1)",
            version=2,
            parent_node_id="ACT-712-PART-II",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 4(1) (Amended by Act A1800, eff. 2026-12-01): Any commercial or economic "
                "agreement between enterprises is prohibited insofar as it has the object or effect "
                "of significantly preventing, restricting or distorting competition in any market for "
                "goods or services, irrespective of horizontal or vertical classification (including RPM)."
            ),
            gazette_date=act_a1800_gazette,
            valid_from=act_a1800_eff,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act A1800 / Act 712 s. 4(1)",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACTA1800-S4-1-EN",
                    "Act 712",
                    "SEC-4(1)",
                    "Competition (Amendment) Act 2026 [Act A1800] s. 4(1)",
                    "en",
                    "Broadens s. 4(1) across commercial/economic agreements without horizontal/vertical dichotomy.",
                )
            ],
            deontic_constraints=s4_1_c,
        ),
        StatutoryNode(
            node_id="ACT-712-SEC-4-1-V2-BM",
            act_name="Akta Persaingan 2010 (dipinda oleh Akta A1800)",
            act_number="Act 712",
            section_code="SEC-4(1)",
            version=2,
            parent_node_id="ACT-712-PART-II",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 4(1) (Dipinda oleh Akta A1800, berkuat kuasa 2026-12-01): Mana-mana perjanjian "
                "komersial atau ekonomi antara perusahaan adalah dilarang sekiranya bertujuan atau berkesan "
                "menghalang, menyekat atau memesongkan persaingan secara ketara termasuk RPM."
            ),
            gazette_date=act_a1800_gazette,
            valid_from=act_a1800_eff,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta A1800 / Akta 712 s. 4(1)",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACTA1800-S4-1-BM",
                    "Act 712",
                    "SEC-4(1)",
                    "Akta Persaingan (Pindaan) 2026 [Akta A1800] s. 4(1) (BM)",
                    "bm",
                    "Meluaskan larangan s. 4(1) merangkumi perjanjian komersial dan ekonomi tanpa dikotomi mendatar/menegak.",
                )
            ],
            deontic_constraints=s4_1_c,
        ),
    )
    store.add_edge(
        StatutoryEdge(
            source_id="ACT-712-SEC-4-1-V1",
            target_id="ACT-712-SEC-4-1-V2",
            edge_type=TemporalEdgeType.AMENDED_BY,
            effective_date=act_a1800_eff,
            gazette_ref="Act A1800",
        )
    )
    store.add_edge(
        StatutoryEdge(
            source_id="ACT-712-SEC-4-1-V1-BM",
            target_id="ACT-712-SEC-4-1-V2-BM",
            edge_type=TemporalEdgeType.AMENDED_BY,
            effective_date=act_a1800_eff,
            gazette_ref="Act A1800",
        )
    )

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-712-SEC-11A-V1",
            act_name="Competition Act 2010 [Act A1800]",
            act_number="Act 712",
            section_code="SEC-11A",
            parent_node_id="ACT-712-ACT",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 11A (Compulsory Market Review Information Supply - Act A1800, eff. 2026-12-01): "
                "MyCC may compel any enterprise or person to furnish documents or information for market "
                "reviews under s. 11; contractual clauses obstructing compliance or non-cooperation constitute an offence."
            ),
            gazette_date=act_a1800_gazette,
            valid_from=act_a1800_eff,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act A1800 / Act 712 s. 11A",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACTA1800-S11A-EN",
                    "Act 712",
                    "SEC-11A",
                    "Competition Act 2010 [Act 712] s. 11A (Act A1800)",
                    "en",
                    "Section 11A compels market review information supply to MyCC and penalizes non-cooperation.",
                )
            ],
        ),
        StatutoryNode(
            node_id="ACT-712-SEC-11A-V1-BM",
            act_name="Akta Persaingan 2010 [Akta A1800]",
            act_number="Act 712",
            section_code="SEC-11A",
            parent_node_id="ACT-712-ACT",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 11A (Bekalan Maklumat Kajian Pasaran Wajib - Akta A1800, berkuat kuasa 2026-12-01): "
                "MyCC boleh mewajibkan mana-mana perusahaan membekalkan dokumen atau maklumat bagi kajian "
                "pasaran; klausa kontrak yang menghalang kerjasama adalah dilarang dan merupakan suatu kesalahan."
            ),
            gazette_date=act_a1800_gazette,
            valid_from=act_a1800_eff,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta A1800 / Akta 712 s. 11A",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACTA1800-S11A-BM",
                    "Act 712",
                    "SEC-11A",
                    "Akta Persaingan 2010 [Akta 712] s. 11A (BM)",
                    "bm",
                    "Seksyen 11A mewajibkan penyediaan maklumat kajian pasaran kepada MyCC tanpa halangan kontrak.",
                )
            ],
        ),
    )

    s64a_c = [
        DeonticConstraint(
            constraint_id="DC-ACT712-S64A-NO-GAG",
            regime_id="ACT_712",
            modality="PROHIBITION",
            metric_key="competition_no_mycc_gag",
            operator="==",
            threshold_value=True,
            description=(
                "Section 64A-64B (Act A1800, eff. 2026-12-01) protects competition whistleblowers and prohibits "
                "NDA/gag restrictions or retaliation against MyCC disclosures."
            ),
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-712-SEC-64A-V1",
            act_name="Competition Act 2010 [Act A1800]",
            act_number="Act 712",
            section_code="SEC-64A",
            parent_node_id="ACT-712-ACT",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Sections 64A-64B (Whistleblower Protection & Anti-Gag Mandate - Act A1800, eff. 2026-12-01): "
                "Contractual confidentiality, NDA, or non-disparagement terms shall not prohibit or penalize "
                "protected whistleblower disclosures or reward eligibility under MyCC enforcement."
            ),
            gazette_date=act_a1800_gazette,
            valid_from=act_a1800_eff,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act A1800 / Act 712 s. 64A-64B",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACTA1800-S64A-EN",
                    "Act 712",
                    "SEC-64A",
                    "Competition (Amendment) Act 2026 [Act A1800] s. 64A-64B",
                    "en",
                    "Protects MyCC whistleblowers and prohibits NDA gag clauses or retaliatory detrimental action.",
                )
            ],
            deontic_constraints=s64a_c,
        ),
        StatutoryNode(
            node_id="ACT-712-SEC-64A-V1-BM",
            act_name="Akta Persaingan 2010 [Akta A1800]",
            act_number="Act 712",
            section_code="SEC-64A",
            parent_node_id="ACT-712-ACT",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 64A-64B (Perlindungan Pemberi Maklumat MyCC - Akta A1800, berkuat kuasa 2026-12-01): "
                "Klausa kerahsiaan atau NDA tidak boleh menghalang atau menghukum pendedahan pemberi maklumat "
                "atau kelayakan ganjaran kepada Suruhanjaya Persaingan Malaysia (MyCC)."
            ),
            gazette_date=act_a1800_gazette,
            valid_from=act_a1800_eff,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta A1800 / Akta 712 s. 64A-64B",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACTA1800-S64A-BM",
                    "Act 712",
                    "SEC-64A",
                    "Akta Persaingan (Pindaan) 2026 [Akta A1800] s. 64A-64B (BM)",
                    "bm",
                    "Melindungi pemberi maklumat MyCC daripada klausa larangan pendedahan atau tindakan balas.",
                )
            ],
            deontic_constraints=s64a_c,
        ),
    )

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-713-SEC-16-V2",
            act_name="Competition Commission Act 2010 [Act A1801]",
            act_number="Act 713",
            section_code="SEC-16",
            version=2,
            parent_node_id="ACT-712-ACT",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 16 (Companion MyCC Institutional & Market-Review Powers - Act A1801, eff. 2026-12-01): "
                "Enhances Competition Commission Act 2010 [Act 713] investigatory, enforcement, and committee "
                "powers aligned with Act A1800."
            ),
            gazette_date=act_a1800_gazette,
            valid_from=act_a1800_eff,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act A1801 / Act 713 s. 16",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACTA1801-S16-EN",
                    "Act 713",
                    "SEC-16",
                    "Competition Commission (Amendment) Act 2026 [Act A1801]",
                    "en",
                    "Companion Act 713 institutional powers supporting Act A1800 market reviews and enforcement.",
                )
            ],
        ),
        StatutoryNode(
            node_id="ACT-713-SEC-16-V2-BM",
            act_name="Akta Suruhanjaya Persaingan 2010 [Akta A1801]",
            act_number="Act 713",
            section_code="SEC-16",
            version=2,
            parent_node_id="ACT-712-ACT",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 16 (Kuasa Penguatkuasaan MyCC - Akta A1801, berkuat kuasa 2026-12-01): Memperkukuh "
                "kuasa penyiasatan dan penguatkuasaan Akta Suruhanjaya Persaingan 2010 [Akta 713] selaras dengan Akta A1800."
            ),
            gazette_date=act_a1800_gazette,
            valid_from=act_a1800_eff,
            status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta A1801 / Akta 713 s. 16",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACTA1801-S16-BM",
                    "Act 713",
                    "SEC-16",
                    "Akta Suruhanjaya Persaingan (Pindaan) 2026 [Akta A1801] (BM)",
                    "bm",
                    "Memperkukuh kuasa penyiasatan dan penguatkuasaan MyCC di bawah Akta 713.",
                )
            ],
        ),
    )

    s4_2_c = [
        DeonticConstraint(
            constraint_id="DC-ACT712-S4-2-CARTEL",
            regime_id="ACT_712",
            modality="PROHIBITION",
            metric_key="competition_no_horizontal_cartel",
            operator="==",
            threshold_value=True,
            description=(
                "Section 4(2) deems per-se unlawful: price fixing, territorial/market sharing, "
                "no-poach agreements, output caps, and bid-rigging in public/private tenders."
            ),
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-712-SEC-4-2-V1",
            act_name="Competition Act 2010",
            act_number="Act 712",
            section_code="SEC-4(2)",
            parent_node_id="ACT-712-PART-II",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="en",
            text=(
                "Section 4(2) (Deemed Hardcore Cartels & Bid-Rigging - Act 712): A horizontal "
                "agreement is deemed to have the object of significantly distorting competition if "
                "it fixes purchase/selling prices, shares markets or territorial/non-poach allocations, "
                "limits output, or performs bid rigging (cross-linked with Act 882 Government Procurement)."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 712 s. 4(2)",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACT712-S4-2-EN",
                    "Act 712",
                    "SEC-4(2)",
                    "Competition Act 2010 [Act 712] s. 4(2)",
                    "en",
                    "Deems per-se unlawful: market sharing, non-poaching, price fixing, and bid rigging.",
                )
            ],
            deontic_constraints=s4_2_c,
        ),
        StatutoryNode(
            node_id="ACT-712-SEC-4-2-V1-BM",
            act_name="Akta Persaingan 2010",
            act_number="Act 712",
            section_code="SEC-4(2)",
            parent_node_id="ACT-712-PART-II",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="bm",
            text=(
                "Seksyen 4(2) (Kartel Tegar & Tipuan Bida - Akta 712): Perjanjian mendatar disifatkan "
                "menyekat persaingan apabila menetapkan harga, membahagi pasaran/wilayah atau larangan "
                "memancing pelanggan, mengehadkan pengeluaran, atau melakukan tipuan bida tender."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 712 s. 4(2)",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACT712-S4-2-BM",
                    "Act 712",
                    "SEC-4(2)",
                    "Akta Persaingan 2010 [Akta 712] s. 4(2) (BM)",
                    "bm",
                    "Melarang pembahagian pasaran/wilayah, penetapan harga dan tipuan bida secara per-se.",
                )
            ],
            deontic_constraints=s4_2_c,
        ),
    )

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-712-SEC-10-1-V1",
            act_name="Competition Act 2010",
            act_number="Act 712",
            section_code="SEC-10(1)",
            parent_node_id="ACT-712-PART-II",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 10(1) (Abuse of Dominant Position - Act 712): An enterprise is prohibited "
                "from engaging, whether independently or collectively, in any conduct which amounts "
                "to an abuse of a dominant position in any market for goods or services."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 712 s. 10(1)",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACT712-S10-1-EN",
                    "Act 712",
                    "SEC-10(1)",
                    "Competition Act 2010 [Act 712] s. 10(1)",
                    "en",
                    "Prohibits any independent or collective abuse of dominant market position.",
                )
            ],
        ),
        StatutoryNode(
            node_id="ACT-712-SEC-10-1-V1-BM",
            act_name="Akta Persaingan 2010",
            act_number="Act 712",
            section_code="SEC-10(1)",
            parent_node_id="ACT-712-PART-II",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 10(1) (Penyalahgunaan Kedudukan Dominan - Akta 712): Sesuatu perusahaan "
                "adalah dilarang terlibat secara bersendirian atau kolektif dalam kelakuan yang "
                "merupakan penyalahgunaan kedudukan dominan dalam mana-mana pasaran."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 712 s. 10(1)",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACT712-S10-1-BM",
                    "Act 712",
                    "SEC-10(1)",
                    "Akta Persaingan 2010 [Akta 712] s. 10(1) (BM)",
                    "bm",
                    "Melarang penyalahgunaan kedudukan dominan dalam pasaran barangan atau perkhidmatan.",
                )
            ],
        ),
    )

    s10_2_c = [
        DeonticConstraint(
            constraint_id="DC-ACT712-S10-2-NO-TYING",
            regime_id="ACT_712",
            modality="PROHIBITION",
            metric_key="competition_no_unlawful_tying",
            operator="==",
            threshold_value=True,
            description="Section 10(2) prohibits unlawful tying, bundling, and exclusionary lock-in.",
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-712-SEC-10-2-V1",
            act_name="Competition Act 2010",
            act_number="Act 712",
            section_code="SEC-10(2)",
            parent_node_id="ACT-712-PART-II",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="en",
            text=(
                "Section 10(2) (Unlawful Tying, Exclusivity & Predatory Conduct - Act 712): "
                "Abuse includes making conclusion of contracts subject to acceptance of supplementary "
                "obligations having no commercial connection (tying/bundling), exclusivity lock-in, "
                "and predatory pricing."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 712 s. 10(2)",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACT712-S10-2-EN",
                    "Act 712",
                    "SEC-10(2)",
                    "Competition Act 2010 [Act 712] s. 10(2)",
                    "en",
                    "Section 10(2) prohibits coercive tying, unrelated bundling, and exclusionary lock-in.",
                )
            ],
            deontic_constraints=s10_2_c,
        ),
        StatutoryNode(
            node_id="ACT-712-SEC-10-2-V1-BM",
            act_name="Akta Persaingan 2010",
            act_number="Act 712",
            section_code="SEC-10(2)",
            parent_node_id="ACT-712-PART-II",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="bm",
            text=(
                "Seksyen 10(2) (Pengikatan Tidak Sah & Eksklusiviti - Akta 712): Penyalahgunaan "
                "merangkumi mensyaratkan penerimaan obligasi tambahan yang tiada kaitan komersial "
                "(pengikatan/pakej paksa) atau syarat eksklusiviti yang menyekat persaingan."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 712 s. 10(2)",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACT712-S10-2-BM",
                    "Act 712",
                    "SEC-10(2)",
                    "Akta Persaingan 2010 [Akta 712] s. 10(2) (BM)",
                    "bm",
                    "Seksyen 10(2) melarang pengikatan paksa dan eksklusiviti yang memudaratkan.",
                )
            ],
            deontic_constraints=s10_2_c,
        ),
    )

    s40_c = [
        DeonticConstraint(
            constraint_id="DC-ACT712-S40-PENALTY",
            regime_id="ACT_712",
            modality="PROHIBITION",
            metric_key="mycc_max_turnover_penalty_pct",
            operator=">=",
            threshold_value=10.0,
            unit="%",
            description="MyCC financial penalty up to 10% of worldwide turnover (Act 712 s. 40(4)).",
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-712-SEC-40-V1",
            act_name="Competition Act 2010",
            act_number="Act 712",
            section_code="SEC-40",
            parent_node_id="ACT-712-PART-II",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 40(4) (MyCC Financial Penalty Ceiling - Act 712): A financial penalty "
                "imposed by MyCC shall not exceed 10 percent of the worldwide turnover of an "
                "enterprise over the period during which an infringement occurred."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 712 s. 40(4)",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACT712-S40-EN",
                    "Act 712",
                    "SEC-40(4)",
                    "Competition Act 2010 [Act 712] s. 40(4)",
                    "en",
                    "Financial penalty up to 10% of worldwide turnover over the infringement period.",
                )
            ],
            deontic_constraints=s40_c,
        ),
        StatutoryNode(
            node_id="ACT-712-SEC-40-V1-BM",
            act_name="Akta Persaingan 2010",
            act_number="Act 712",
            section_code="SEC-40",
            parent_node_id="ACT-712-PART-II",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 40(4) (Penalti Kewangan MyCC - Akta 712): Penalti kewangan yang dikenakan "
                "oleh MyCC tidak boleh melebihi 10 peratus daripada pusing ganti seluruh dunia "
                "perusahaan sepanjang tempoh pelanggaran berlaku."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 712 s. 40(4)",
            regime_code="ACT_712",
            source_spans=[
                _span(
                    "SPAN-ACT712-S40-BM",
                    "Act 712",
                    "SEC-40(4)",
                    "Akta Persaingan 2010 [Akta 712] s. 40(4) (BM)",
                    "bm",
                    "Penalti kewangan sehingga 10 peratus daripada pusing ganti seluruh dunia.",
                )
            ],
            deontic_constraints=s40_c,
        ),
    )

    for target_id in (
        "ACT-712-SEC-4-1-V1",
        "ACT-712-SEC-4-2-V1",
        "ACT-712-SEC-10-1-V1",
        "ACT-712-SEC-10-2-V1",
        "ACT-712-SEC-40-V1",
    ):
        store.add_citation(
            "PUB-384-2010-COMMENCEMENT",
            target_id,
            effective_date=eff,
            gazette_ref="P.U. (B) 384/2010",
        )
    store.add_citation(
        "MYCC-GUIDELINE-CH1-2012",
        "ACT-712-SEC-4-1-V1",
        effective_date=ch1_eff,
        gazette_ref="MyCC Ch.1 Guidance",
    )
    store.add_citation(
        "MYCC-GUIDELINE-CH1-2012",
        "ACT-712-SEC-4-2-V1",
        effective_date=ch1_eff,
        gazette_ref="MyCC Ch.1 Guidance",
    )
    store.add_citation(
        "MYCC-GUIDELINE-CH2-2012",
        "ACT-712-SEC-10-2-V1",
        effective_date=ch2_eff,
        gazette_ref="MyCC Ch.2 Guidance",
    )
    store.add_citation(
        "ACT-712-SEC-4-2-V1",
        "ACT-882-ACT",
        effective_date=eff,
        gazette_ref="Act 712 s. 4(2) Bid-Rigging <-> Act 882 Government Procurement",
    )


# ---------------------------------------------------------------------------
# 4. Financial Services Act 2013 [Act 758] s. 133 & Schedule 14
# ---------------------------------------------------------------------------
def _seed_act758_fsa(store: TemporalGraphStore) -> None:
    eff = date(2013, 6, 30)

    store.upsert_node(
        StatutoryNode(
            node_id="ACT-758-ACT",
            act_name="Financial Services Act 2013",
            act_number="Act 758",
            section_code="ACT-758",
            hierarchy_level=HierarchyLevel.ACT,
            language="en",
            text=(
                "Financial Services Act 2013 [Act 758]: Prudent regulation and supervision of "
                "conventional financial institutions, payment systems, and banking secrecy (Part IX)."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 758 / P.U. (B) 276/2013",
            regime_code="ACT_758",
        )
    )
    store.upsert_node(
        StatutoryNode(
            node_id="ACT-758-PART-IX",
            act_name="Financial Services Act 2013",
            act_number="Act 758",
            section_code="PART-IX",
            parent_node_id="ACT-758-ACT",
            hierarchy_level=HierarchyLevel.PART,
            language="en",
            text="Part IX — Secrecy & Permitted Disclosures (s. 133, s. 134, Schedule 14).",
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 758 Part IX",
            regime_code="ACT_758",
        )
    )
    store.upsert_node(
        StatutoryNode(
            node_id="PUB-276-2013-COMMENCEMENT",
            act_name="P.U. (B) 276/2013 Commencement (Financial Services Act 2013)",
            act_number="P.U. (B) 276/2013",
            section_code="COMMENCEMENT",
            parent_node_id="ACT-758-ACT",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="en",
            text="P.U. (B) 276/2013: Appoints 30 June 2013 as commencement date of Act 758.",
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_3_SUBSIDIARY_LEGISLATION,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="P.U. (B) 276/2013",
            regime_code="ACT_758",
        )
    )

    s133_1_c = [
        DeonticConstraint(
            constraint_id="DC-ACT758-S133-SECRECY",
            regime_id="ACT_758",
            modality="PROHIBITION",
            metric_key="fsa_banking_secrecy_enforced",
            operator="==",
            threshold_value=True,
            description=(
                "Section 133(1) prohibits disclosing any customer document or information relating "
                "to customer affairs/accounts except as expressly permitted by Schedule 14 or BNM."
            ),
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-758-SEC-133-1-V1",
            act_name="Financial Services Act 2013",
            act_number="Act 758",
            section_code="SEC-133(1)",
            parent_node_id="ACT-758-PART-IX",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 133(1) (Statutory Banking Secrecy - Act 758): No person who has access to "
                "any document or information relating to the affairs or account of any customer of a "
                "financial institution shall disclose such document or information to any third party "
                "outside Schedule 14 or written Bank Negara Malaysia authorization."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 758 s. 133(1)",
            regime_code="ACT_758",
            source_spans=[
                _span(
                    "SPAN-ACT758-S133-1-EN",
                    "Act 758",
                    "SEC-133(1)",
                    "Financial Services Act 2013 [Act 758] s. 133(1)",
                    "en",
                    "Strict secrecy prohibiting disclosure of customer documents/accounts outside Schedule 14.",
                )
            ],
            deontic_constraints=s133_1_c,
        ),
        StatutoryNode(
            node_id="ACT-758-SEC-133-1-V1-BM",
            act_name="Akta Perkhidmatan Kewangan 2013",
            act_number="Act 758",
            section_code="SEC-133(1)",
            parent_node_id="ACT-758-PART-IX",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 133(1) (Kerahsiaan Perbankan Statutori - Akta 758): Tiada seorang pun yang "
                "mempunyai akses kepada dokumen atau maklumat hal ehwal atau akaun pelanggan institusi "
                "kewangan boleh mendedahkannya melainkan dibenarkan di bawah Jadual 14 atau BNM."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 758 s. 133(1)",
            regime_code="ACT_758",
            source_spans=[
                _span(
                    "SPAN-ACT758-S133-1-BM",
                    "Act 758",
                    "SEC-133(1)",
                    "Akta Perkhidmatan Kewangan 2013 [Akta 758] s. 133(1) (BM)",
                    "bm",
                    "Melarang pendedahan dokumen atau maklumat pelanggan tanpa kuasa Jadual 14 atau BNM.",
                )
            ],
            deontic_constraints=s133_1_c,
        ),
    )

    s133_4_c = [
        DeonticConstraint(
            constraint_id="DC-ACT758-S133-4-FINE",
            regime_id="ACT_758",
            modality="PROHIBITION",
            metric_key="fsa_s133_max_fine_myr",
            operator=">=",
            threshold_value=10000000.0,
            unit="MYR",
            description="Section 133(4) criminal liability ceiling: RM10,000,000 fine.",
        ),
        DeonticConstraint(
            constraint_id="DC-ACT758-S133-4-JAIL",
            regime_id="ACT_758",
            modality="PROHIBITION",
            metric_key="fsa_s133_max_imprisonment_years",
            operator=">=",
            threshold_value=5.0,
            unit="years",
            description="Section 133(4) criminal liability ceiling: 5 years imprisonment.",
        ),
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-758-SEC-133-4-V1",
            act_name="Financial Services Act 2013",
            act_number="Act 758",
            section_code="SEC-133(4)",
            parent_node_id="ACT-758-PART-IX",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="en",
            text=(
                "Section 133(4) (Criminal Secrecy Penalty Floor - Act 758): Any person who contravenes "
                "subsection (1) commits an offence and is liable on conviction to imprisonment for a "
                "term not exceeding 5 years or to a fine not exceeding RM10,000,000 or both."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 758 s. 133(4)",
            regime_code="ACT_758",
            source_spans=[
                _span(
                    "SPAN-ACT758-S133-4-EN",
                    "Act 758",
                    "SEC-133(4)",
                    "Financial Services Act 2013 [Act 758] s. 133(4)",
                    "en",
                    "Contravention carries up to 5 years imprisonment and/or RM10,000,000 fine.",
                )
            ],
            deontic_constraints=s133_4_c,
        ),
        StatutoryNode(
            node_id="ACT-758-SEC-133-4-V1-BM",
            act_name="Akta Perkhidmatan Kewangan 2013",
            act_number="Act 758",
            section_code="SEC-133(4)",
            parent_node_id="ACT-758-PART-IX",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="bm",
            text=(
                "Seksyen 133(4) (Penalti Jenayah Kerahsiaan - Akta 758): Mana-mana orang yang melanggar "
                "subseksyen (1) melakukan suatu kesalahan yang boleh dihukum penjara sehingga 5 tahun "
                "atau denda sehingga RM10,000,000 atau kedua-duanya."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 758 s. 133(4)",
            regime_code="ACT_758",
            source_spans=[
                _span(
                    "SPAN-ACT758-S133-4-BM",
                    "Act 758",
                    "SEC-133(4)",
                    "Akta Perkhidmatan Kewangan 2013 [Akta 758] s. 133(4) (BM)",
                    "bm",
                    "Pelanggaran membawa hukuman penjara sehingga 5 tahun atau denda RM10,000,000.",
                )
            ],
            deontic_constraints=s133_4_c,
        ),
    )

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-758-SEC-134-V1",
            act_name="Financial Services Act 2013",
            act_number="Act 758",
            section_code="SEC-134",
            parent_node_id="ACT-758-PART-IX",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 134 (Permitted Disclosures & Conditions - Act 758): Permitted disclosures under "
                "Schedule 14 remain subject to written Bank Negara Malaysia conditions, purpose limitation, "
                "and binding recipient secrecy covenants; onward sub-processor disclosure requires compliance."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 758 s. 134",
            regime_code="ACT_758",
            source_spans=[
                _span(
                    "SPAN-ACT758-S134-EN",
                    "Act 758",
                    "SEC-134",
                    "Financial Services Act 2013 [Act 758] s. 134",
                    "en",
                    "Schedule 14 disclosures remain bound by BNM conditions and onward secrecy obligations.",
                )
            ],
        ),
        StatutoryNode(
            node_id="ACT-758-SEC-134-V1-BM",
            act_name="Akta Perkhidmatan Kewangan 2013",
            act_number="Act 758",
            section_code="SEC-134",
            parent_node_id="ACT-758-PART-IX",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 134 (Pendedahan Dibenarkan & Syarat - Akta 758): Pendedahan di bawah Jadual 14 "
                "tertakluk kepada syarat bertulis BNM, had tujuan dan aku janji kerahsiaan penerima."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 758 s. 134",
            regime_code="ACT_758",
            source_spans=[
                _span(
                    "SPAN-ACT758-S134-BM",
                    "Act 758",
                    "SEC-134",
                    "Akta Perkhidmatan Kewangan 2013 [Akta 758] s. 134 (BM)",
                    "bm",
                    "Pendedahan Jadual 14 terikat dengan syarat BNM dan aku janji kerahsiaan.",
                )
            ],
        ),
    )

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-758-SCH-14-V1",
            act_name="Financial Services Act 2013",
            act_number="Act 758",
            section_code="SCH-14",
            parent_node_id="ACT-758-PART-IX",
            hierarchy_level=HierarchyLevel.PROVISO,
            language="en",
            text=(
                "Schedule 14 (Permitted Disclosures Exhaustive List - Act 758): Outsourcing and cloud "
                "vendors may receive customer records solely under Item 9/outsourcing permitted purpose, "
                "with written customer consent or BNM-compliant outsourcing agreement and written "
                "statutory secrecy undertaking barring secondary/commercial reuse."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 758 Schedule 14",
            regime_code="ACT_758",
            source_spans=[
                _span(
                    "SPAN-ACT758-SCH14-EN",
                    "Act 758",
                    "SCH-14",
                    "Financial Services Act 2013 [Act 758] Schedule 14",
                    "en",
                    "Schedule 14 restricts outsourced disclosure to BNM-compliant outsourcing with written secrecy undertaking.",
                )
            ],
        ),
        StatutoryNode(
            node_id="ACT-758-SCH-14-V1-BM",
            act_name="Akta Perkhidmatan Kewangan 2013",
            act_number="Act 758",
            section_code="SCH-14",
            parent_node_id="ACT-758-PART-IX",
            hierarchy_level=HierarchyLevel.PROVISO,
            language="bm",
            text=(
                "Jadual 14 (Senarai Pendedahan Dibenarkan - Akta 758): Penyedia awan dan penyumberan "
                "luar hanya boleh menerima rekod pelanggan di bawah perjanjian penyumberan luar patuh BNM "
                "dengan aku janji kerahsiaan bertulis serta larangan guna semula komersial."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 758 Jadual 14",
            regime_code="ACT_758",
            source_spans=[
                _span(
                    "SPAN-ACT758-SCH14-BM",
                    "Act 758",
                    "SCH-14",
                    "Akta Perkhidmatan Kewangan 2013 [Akta 758] Jadual 14 (BM)",
                    "bm",
                    "Jadual 14 mengehadkan pendedahan penyumberan luar dengan aku janji kerahsiaan bertulis.",
                )
            ],
        ),
    )

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-758-SEC-136-V1",
            act_name="Financial Services Act 2013",
            act_number="Act 758",
            section_code="SEC-136",
            parent_node_id="ACT-758-PART-IX",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 136 (Secrecy Continuity Across Third-Party Agents - Act 758): Any recipient, "
                "agent, or sub-processor obtaining customer information under Schedule 14 is directly "
                "bound not to further disclose except as independently authorized under Act 758."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 758 s. 136",
            regime_code="ACT_758",
            source_spans=[
                _span(
                    "SPAN-ACT758-S136-EN",
                    "Act 758",
                    "SEC-136",
                    "Financial Services Act 2013 [Act 758] s. 136",
                    "en",
                    "Binds Schedule 14 third-party recipients and sub-processors against unauthorized onward disclosure.",
                )
            ],
        ),
        StatutoryNode(
            node_id="ACT-758-SEC-136-V1-BM",
            act_name="Akta Perkhidmatan Kewangan 2013",
            act_number="Act 758",
            section_code="SEC-136",
            parent_node_id="ACT-758-PART-IX",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 136 (Kesinambungan Kerahsiaan Pihak Ketiga - Akta 758): Mana-mana ejen atau "
                "subpemproses yang menerima maklumat pelanggan di bawah Jadual 14 terikat secara "
                "langsung untuk tidak mendedahkannya selanjutnya tanpa kebenaran statutori."
            ),
            valid_from=eff,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 758 s. 136",
            regime_code="ACT_758",
            source_spans=[
                _span(
                    "SPAN-ACT758-S136-BM",
                    "Act 758",
                    "SEC-136",
                    "Akta Perkhidmatan Kewangan 2013 [Akta 758] s. 136 (BM)",
                    "bm",
                    "Mengikat ejen dan subpemproses daripada pendedahan lanjut tanpa kebenaran.",
                )
            ],
        ),
    )

    for target_id in (
        "ACT-758-SEC-133-1-V1",
        "ACT-758-SEC-133-4-V1",
        "ACT-758-SEC-134-V1",
        "ACT-758-SCH-14-V1",
        "ACT-758-SEC-136-V1",
    ):
        store.add_citation(
            "PUB-276-2013-COMMENCEMENT",
            target_id,
            effective_date=eff,
            gazette_ref="P.U. (B) 276/2013",
        )
    store.add_citation(
        "ACT-758-SEC-133-1-V1",
        "ACT-758-SCH-14-V1",
        effective_date=eff,
        gazette_ref="Act 758 s. 133(1) -> Schedule 14",
    )
    store.add_citation(
        "ACT-758-SCH-14-V1",
        "BNM-RMIT-SEC-10-32-V1",
        effective_date=date(2020, 7, 19),
        gazette_ref="FSA Sch. 14 <-> BNM RMiT Outsourcing",
    )
    store.add_citation(
        "ACT-877-SEC-3-V1",
        "ACT-758-ACT",
        effective_date=date(2026, 8, 28),
        gazette_ref="Act 877 s. 3 Carve-Out <-> FSA Act 758 Licensed FIs",
    )


# ---------------------------------------------------------------------------
# 5. Consumer Protection Act 1999 [Act 599] Part IIIA Unfair Contract Terms
# ---------------------------------------------------------------------------
def _seed_act599_cpa_part_iiia(store: TemporalGraphStore) -> None:
    act_start = date(1999, 11, 15)
    part_iiia_start = date(2011, 2, 1)

    store.upsert_node(
        StatutoryNode(
            node_id="ACT-599-ACT",
            act_name="Consumer Protection Act 1999",
            act_number="Act 599",
            section_code="ACT-599",
            hierarchy_level=HierarchyLevel.ACT,
            language="en",
            text=(
                "Consumer Protection Act 1999 [Act 599]: Statutory consumer guarantees, product "
                "safety, and Part IIIA Unfair Contract Terms protection (s. 24A-24I, eff. 2011-02-01)."
            ),
            valid_from=act_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 599",
            regime_code="ACT_599",
        )
    )
    store.upsert_node(
        StatutoryNode(
            node_id="ACT-599-PART-IIIA",
            act_name="Consumer Protection Act 1999",
            act_number="Act 599",
            section_code="PART-IIIA",
            parent_node_id="ACT-599-ACT",
            hierarchy_level=HierarchyLevel.PART,
            language="en",
            text=(
                "Part IIIA — Unfair Contract Terms (introduced by Act A1381; eff. 2011-02-01 via "
                "P.U. (B) 32/2011): Prohibits general procedural unfairness (s. 24C) and general "
                "substantive unfairness (s. 24D) in standard form contracts."
            ),
            valid_from=part_iiia_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 599 Part IIIA [Act A1381]",
            regime_code="ACT_599",
        )
    )
    store.upsert_node(
        StatutoryNode(
            node_id="PUB-32-2011-COMMENCEMENT",
            act_name="P.U. (B) 32/2011 Commencement (Act A1381 / CPA Part IIIA)",
            act_number="P.U. (B) 32/2011",
            section_code="COMMENCEMENT",
            parent_node_id="ACT-599-ACT",
            hierarchy_level=HierarchyLevel.SUBSECTION,
            language="en",
            text="P.U. (B) 32/2011: Appoints 1 February 2011 for Part IIIA Unfair Contract Terms [Act A1381].",
            valid_from=part_iiia_start,
            authority_tier=AuthorityTier.TIER_3_SUBSIDIARY_LEGISLATION,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="P.U. (B) 32/2011",
            regime_code="ACT_599",
        )
    )

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-599-SEC-24A-V1",
            act_name="Consumer Protection Act 1999",
            act_number="Act 599",
            section_code="SEC-24A",
            parent_node_id="ACT-599-PART-IIIA",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 24A (Standard Form Contract Definition - Act 599 Part IIIA): Defines a "
                "'standard form contract' as a consumer/standard contract prepared by one party whose "
                "terms are not negotiated between the parties except price or payment schedule."
            ),
            valid_from=part_iiia_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 599 s. 24A [Act A1381]",
            regime_code="ACT_599",
            source_spans=[
                _span(
                    "SPAN-ACT599-S24A-EN",
                    "Act 599",
                    "SEC-24A",
                    "Consumer Protection Act 1999 [Act 599] s. 24A",
                    "en",
                    "Applies Part IIIA to standard form non-negotiated consumer/adhesion contracts.",
                )
            ],
        ),
        StatutoryNode(
            node_id="ACT-599-SEC-24A-V1-BM",
            act_name="Akta Perlindungan Pengguna 1999",
            act_number="Act 599",
            section_code="SEC-24A",
            parent_node_id="ACT-599-PART-IIIA",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 24A (Tafsiran Kontrak Bentuk Standard - Akta 599 Bahagian IIIA): "
                "Kontrak bentuk standard bermaksud kontrak pengguna yang disediakan oleh satu pihak "
                "tanpa rundingan substantif ke atas terma oleh pihak yang satu lagi."
            ),
            valid_from=part_iiia_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 599 s. 24A [Akta A1381]",
            regime_code="ACT_599",
            source_spans=[
                _span(
                    "SPAN-ACT599-S24A-BM",
                    "Act 599",
                    "SEC-24A",
                    "Akta Perlindungan Pengguna 1999 [Akta 599] s. 24A (BM)",
                    "bm",
                    "Terpakai kepada kontrak bentuk standard tanpa rundingan terma.",
                )
            ],
        ),
    )

    s24c_c = [
        DeonticConstraint(
            constraint_id="DC-ACT599-S24C-PROCEDURAL",
            regime_id="ACT_599",
            modality="PROHIBITION",
            metric_key="cpa_no_unilateral_variation",
            operator="==",
            threshold_value=True,
            description=(
                "Section 24C bars procedural unfairness including unilateral price or term variation "
                "without adequate prior notice and a penalty-free right to terminate."
            ),
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-599-SEC-24C-V1",
            act_name="Consumer Protection Act 1999",
            act_number="Act 599",
            section_code="SEC-24C",
            parent_node_id="ACT-599-PART-IIIA",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 24C (General Procedural Unfairness - Act 599): A contract or term is "
                "procedurally unfair if it resulted in an unjust advantage or unjust disadvantage "
                "considering bargaining inequality, fine print, lack of transparency, or unilateral "
                "variation of price or core terms without reasonable notice and penalty-free exit."
            ),
            valid_from=part_iiia_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 599 s. 24C [Act A1381]",
            regime_code="ACT_599",
            source_spans=[
                _span(
                    "SPAN-ACT599-S24C-EN",
                    "Act 599",
                    "SEC-24C",
                    "Consumer Protection Act 1999 [Act 599] s. 24C",
                    "en",
                    "Unilateral price/term variation without meaningful notice and penalty-free exit is procedurally unfair.",
                )
            ],
            deontic_constraints=s24c_c,
        ),
        StatutoryNode(
            node_id="ACT-599-SEC-24C-V1-BM",
            act_name="Akta Perlindungan Pengguna 1999",
            act_number="Act 599",
            section_code="SEC-24C",
            parent_node_id="ACT-599-PART-IIIA",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 24C (Ketidakadilan Prosedur Am - Akta 599): Terma tidak adil dari segi "
                "prosedur apabila menyebabkan kelebihan tidak adil termasuk pindaan harga atau terma "
                "secara sepihak tanpa notis munasabah dan hak penamatan tanpa penalti."
            ),
            valid_from=part_iiia_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 599 s. 24C",
            regime_code="ACT_599",
            source_spans=[
                _span(
                    "SPAN-ACT599-S24C-BM",
                    "Act 599",
                    "SEC-24C",
                    "Akta Perlindungan Pengguna 1999 [Akta 599] s. 24C (BM)",
                    "bm",
                    "Pindaan harga atau terma secara sepihak tanpa hak keluar tanpa penalti adalah tidak adil.",
                )
            ],
            deontic_constraints=s24c_c,
        ),
    )

    s24d_c = [
        DeonticConstraint(
            constraint_id="DC-ACT599-S24D-SUBSTANTIVE",
            regime_id="ACT_599",
            modality="PROHIBITION",
            metric_key="cpa_no_substantive_unfairness",
            operator="==",
            threshold_value=True,
            description=(
                "Section 24D voids harsh/oppressive terms, blanket negligence or statutory "
                "liability exclusions, and disproportionate termination forfeitures."
            ),
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-599-SEC-24D-V1",
            act_name="Consumer Protection Act 1999",
            act_number="Act 599",
            section_code="SEC-24D",
            parent_node_id="ACT-599-PART-IIIA",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 24D (General Substantive Unfairness - Act 599): A term is substantively "
                "unfair if it is harsh, oppressive, unconscionable, excludes or restricts liability "
                "for negligence or breach of express/implied statutory terms without adequate "
                "justification, or imposes disproportionate termination penalties/forfeitures."
            ),
            valid_from=part_iiia_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 599 s. 24D [Act A1381]",
            regime_code="ACT_599",
            source_spans=[
                _span(
                    "SPAN-ACT599-S24D-EN",
                    "Act 599",
                    "SEC-24D",
                    "Consumer Protection Act 1999 [Act 599] s. 24D",
                    "en",
                    "Bars blanket negligence/statutory exclusions and disproportionate termination forfeitures.",
                )
            ],
            deontic_constraints=s24d_c,
        ),
        StatutoryNode(
            node_id="ACT-599-SEC-24D-V1-BM",
            act_name="Akta Perlindungan Pengguna 1999",
            act_number="Act 599",
            section_code="SEC-24D",
            parent_node_id="ACT-599-PART-IIIA",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 24D (Ketidakadilan Substantif Am - Akta 599): Terma tidak adil secara "
                "substantif jika menindas, mengecualikan liabiliti kecuaian atau terma statutori, "
                "atau mengenakan pelucuthakan bayaran/penamatan yang tidak seimbang."
            ),
            valid_from=part_iiia_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 599 s. 24D",
            regime_code="ACT_599",
            source_spans=[
                _span(
                    "SPAN-ACT599-S24D-BM",
                    "Act 599",
                    "SEC-24D",
                    "Akta Perlindungan Pengguna 1999 [Akta 599] s. 24D (BM)",
                    "bm",
                    "Melarang pengecualian liabiliti kecuaian menyeluruh dan pelucuthakan tidak seimbang.",
                )
            ],
            deontic_constraints=s24d_c,
        ),
    )

    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-599-SEC-24G-V1",
            act_name="Consumer Protection Act 1999",
            act_number="Act 599",
            section_code="SEC-24G",
            parent_node_id="ACT-599-PART-IIIA",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 24G (Effect of Unfair Contract Terms - Act 599): Where a court or the "
                "Tribunal for Consumer Claims determines a term is procedurally or substantively "
                "unfair under s. 24C or s. 24D, it may declare the contract or term void and unenforceable."
            ),
            valid_from=part_iiia_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 599 s. 24G",
            regime_code="ACT_599",
            source_spans=[
                _span(
                    "SPAN-ACT599-S24G-EN",
                    "Act 599",
                    "SEC-24G",
                    "Consumer Protection Act 1999 [Act 599] s. 24G",
                    "en",
                    "Court or Tribunal may declare unfair Part IIIA terms void and unenforceable.",
                )
            ],
        ),
        StatutoryNode(
            node_id="ACT-599-SEC-24G-V1-BM",
            act_name="Akta Perlindungan Pengguna 1999",
            act_number="Act 599",
            section_code="SEC-24G",
            parent_node_id="ACT-599-PART-IIIA",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 24G (Kesan Terma Tidak Adil - Akta 599): Mahkamah atau Tribunal Tuntutan "
                "Pengguna boleh mengisytiharkan terma yang tidak adil di bawah s. 24C atau s. 24D "
                "sebagai terbatal dan tidak boleh dikuatkuasakan."
            ),
            valid_from=part_iiia_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 599 s. 24G",
            regime_code="ACT_599",
            source_spans=[
                _span(
                    "SPAN-ACT599-S24G-BM",
                    "Act 599",
                    "SEC-24G",
                    "Akta Perlindungan Pengguna 1999 [Akta 599] s. 24G (BM)",
                    "bm",
                    "Mahkamah atau Tribunal boleh membatalkan terma kontrak yang tidak adil.",
                )
            ],
        ),
    )

    s24i_c = [
        DeonticConstraint(
            constraint_id="DC-ACT599-S24I-CORP-FINE",
            regime_id="ACT_599",
            modality="PROHIBITION",
            metric_key="cpa_part_iiia_corp_fine_myr",
            operator=">=",
            threshold_value=250000.0,
            unit="MYR",
            description="Section 24I corporate fine ceiling for Part IIIA unfair terms: RM250,000.",
        )
    ]
    _add_pair(
        store,
        StatutoryNode(
            node_id="ACT-599-SEC-24I-V1",
            act_name="Consumer Protection Act 1999",
            act_number="Act 599",
            section_code="SEC-24I",
            parent_node_id="ACT-599-PART-IIIA",
            hierarchy_level=HierarchyLevel.SECTION,
            language="en",
            text=(
                "Section 24I (Offence & Penalty under Part IIIA - Act 599): Contravention of Part "
                "IIIA is a criminal offence punishable by a fine up to RM250,000 for a body corporate "
                "(RM500,000 subsequent) and up to RM100,000 or 3 years imprisonment for an individual."
            ),
            valid_from=part_iiia_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Act 599 s. 24I",
            regime_code="ACT_599",
            source_spans=[
                _span(
                    "SPAN-ACT599-S24I-EN",
                    "Act 599",
                    "SEC-24I",
                    "Consumer Protection Act 1999 [Act 599] s. 24I",
                    "en",
                    "Part IIIA breach triggers corporate fine up to RM250,000 (RM100,000 / 3y individual).",
                )
            ],
            deontic_constraints=s24i_c,
        ),
        StatutoryNode(
            node_id="ACT-599-SEC-24I-V1-BM",
            act_name="Akta Perlindungan Pengguna 1999",
            act_number="Act 599",
            section_code="SEC-24I",
            parent_node_id="ACT-599-PART-IIIA",
            hierarchy_level=HierarchyLevel.SECTION,
            language="bm",
            text=(
                "Seksyen 24I (Kesalahan & Penalti Bahagian IIIA - Akta 599): Pelanggaran Bahagian IIIA "
                "adalah kesalahan jenayah dengan denda sehingga RM250,000 bagi pertubuhan perbadanan "
                "dan denda RM100,000 atau penjara 3 tahun bagi individu."
            ),
            valid_from=part_iiia_start,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            gazette_ref="Akta 599 s. 24I",
            regime_code="ACT_599",
            source_spans=[
                _span(
                    "SPAN-ACT599-S24I-BM",
                    "Act 599",
                    "SEC-24I",
                    "Akta Perlindungan Pengguna 1999 [Akta 599] s. 24I (BM)",
                    "bm",
                    "Denda sehingga RM250,000 bagi syarikat atau RM100,000 / 3 tahun penjara bagi individu.",
                )
            ],
            deontic_constraints=s24i_c,
        ),
    )

    for target_id in (
        "ACT-599-PART-IIIA",
        "ACT-599-SEC-24A-V1",
        "ACT-599-SEC-24C-V1",
        "ACT-599-SEC-24D-V1",
        "ACT-599-SEC-24G-V1",
        "ACT-599-SEC-24I-V1",
    ):
        store.add_citation(
            "PUB-32-2011-COMMENCEMENT",
            target_id,
            effective_date=part_iiia_start,
            gazette_ref="P.U. (B) 32/2011",
        )
    # Cross-statute commercial contract links (Act 599 <-> Act 136 / Act 873 / Act 709)
    store.add_citation(
        "ACT-599-SEC-24D-V1",
        "ACT-136-SEC-24-V1",
        effective_date=part_iiia_start,
        gazette_ref="CPA Part IIIA s. 24D <-> Contracts Act s. 24/Public Policy",
    )
    store.add_citation(
        "ACT-599-SEC-24G-V1",
        "ACT-599-SEC-24C-V1",
        effective_date=part_iiia_start,
        gazette_ref="CPA s. 24G remedies procedural unfairness under s. 24C",
    )
    store.add_citation(
        "ACT-599-SEC-24G-V1",
        "ACT-599-SEC-24D-V1",
        effective_date=part_iiia_start,
        gazette_ref="CPA s. 24G remedies substantive unfairness under s. 24D",
    )
    # APPLIES cross-links across commercial statutes for dense Neo4j traversal
    for src_id, dst_id, eff_d, ref in (
        (
            "ACT-694-ACT",
            "ACT-882-ACT",
            date(2026, 5, 1),
            "MACC Act 694 applies to Act 882 Procurement",
        ),
        (
            "ACT-712-ACT",
            "ACT-882-ACT",
            date(2026, 5, 1),
            "Competition Act 712 governs tender bid rigging",
        ),
        (
            "ACT-758-ACT",
            "ACT-709-ACT",
            date(2013, 6, 30),
            "FSA Act 758 s. 133 complements PDPA Act 709",
        ),
        (
            "ACT-599-ACT",
            "ACT-873-ACT",
            date(2025, 12, 1),
            "CPA Part IIIA unfair terms apply alongside CCA Act 873",
        ),
    ):
        if src_id in store.nodes and dst_id in store.nodes:
            store.add_edge(
                StatutoryEdge(
                    source_id=src_id,
                    target_id=dst_id,
                    edge_type=TemporalEdgeType.APPLIES,
                    effective_date=eff_d,
                    gazette_ref=ref,
                )
            )
