"""Every law the code names exists in the corpus, and is called by its real name."""

import re
from datetime import date
from pathlib import Path

import pytest

from lexgraph_lah.drafting.clause_library import CLAUSE_LIBRARY, find_clauses
from lexgraph_lah.exposure.penalty_lattice import evaluate_penalty_lattice
from lexgraph_lah.graph.bilingual_critic import audit_bilingual_pair
from lexgraph_lah.graph.deontic_solver import (
    ALL_SUPPORTED_REGIMES,
    normalize_regimes,
)
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.retrieval.hybrid_retriever import _CONCEPT_CLUSTERS
from lexgraph_lah.runtime.catalog import OBLIGATION_CATALOG
from lexgraph_lah.schemas.citation import full_citation, short_citation

SOURCE = Path(__file__).resolve().parents[1] / "src" / "lexgraph_lah"
STORE = get_default_temporal_store()
NODES = set(STORE.nodes)
SPANS = {span.span_id for node in STORE.nodes.values() for span in node.source_spans}
_PREFIXES = "|".join(sorted({re.escape(n.split("-")[0]) for n in NODES}))
_NODE_ID_RE = re.compile(rf"\b(?:{_PREFIXES})-[A-Z0-9][A-Za-z0-9-]*-V\d+\b")
_SPAN_ID_RE = re.compile(r"\bSPAN-[A-Z0-9][A-Za-z0-9-]+")
# Stands for text that a user pasted, not for a provision.
_PLACEHOLDERS = {"SPAN-INLINE-EN", "SPAN-INLINE-BM"}


def test_every_provision_named_in_the_code_exists() -> None:
    unknown = set()
    for path in SOURCE.rglob("*"):
        if path.suffix not in {".py", ".js", ".html"}:
            continue
        text = path.read_text(encoding="utf-8")
        for span_id in _SPAN_ID_RE.findall(text):
            # The corpus files write most spans as "SPAN-" and the provision.
            if span_id not in SPANS | _PLACEHOLDERS and span_id[5:] not in NODES:
                unknown.add((path.name, span_id))
        for node_id in _NODE_ID_RE.findall(_SPAN_ID_RE.sub("", text)):
            if node_id not in NODES:
                unknown.add((path.name, node_id))
    assert unknown == set()


def test_links_between_provisions_have_both_ends() -> None:
    loose = {
        (e.source_id, e.target_id)
        for e in STORE.edges
        if not {e.source_id, e.target_id} <= NODES
    }
    assert loose == set()


def test_duties_search_concepts_and_clauses_refer_to_the_corpus() -> None:
    for duty in OBLIGATION_CATALOG:
        assert set(duty["nodes"]) <= NODES, duty["kind"]
        assert duty["regime"] in ALL_SUPPORTED_REGIMES
    for concept, prefixes, *_ in _CONCEPT_CLUSTERS:
        for prefix in prefixes:
            assert any(n.startswith(prefix) for n in NODES), (concept, prefix)
    assert len({c["clause_id"] for c in CLAUSE_LIBRARY}) == len(CLAUSE_LIBRARY)
    for clause in CLAUSE_LIBRARY:
        named = set(normalize_regimes(clause["regime_ids"]))
        assert named <= set(ALL_SUPPORTED_REGIMES)
        assert clause["note"]
        assert clause["clause_en"] != clause["clause_bm"]


def test_clauses_are_found_by_law_and_by_word() -> None:
    assert [c["clause_id"] for c in find_clauses("ACT_758")] == ["SH-FSA-S133-SECRECY"]
    assert all("BNM_RMIT" in c["regime_ids"] for c in find_clauses("BNM_RMIT"))
    assert find_clauses("BNM_RMIT")
    assert find_clauses(None, "Pesuruhjaya")
    assert not find_clauses("ACT_758", "stamp duty")
    assert find_clauses() == list(CLAUSE_LIBRARY)


@pytest.mark.parametrize(
    ("law", "day", "fine"),
    [
        ("ACT_709", date(2013, 11, 14), 0),
        ("ACT_709", date(2025, 3, 31), 300_000),
        ("ACT_709", date(2025, 4, 1), 1_000_000),
        ("ACT_854", date(2024, 8, 25), 0),
        ("ACT_854", date(2024, 8, 26), 500_000),
        ("ACT_758", date(2026, 3, 15), 10_000_000),
        ("ACT_866", date(2025, 12, 31), 0),
        ("ACT_866", date(2026, 1, 1), 10_000_000),
    ],
)
def test_highest_fines_follow_the_law_in_force(law: str, day: date, fine: int) -> None:
    (entry,) = evaluate_penalty_lattice(regimes=[law], as_of_date=day)
    assert entry.active_fine_ceiling_myr == fine
    assert entry.span_ids
    assert set(entry.span_ids) <= SPANS


@pytest.mark.parametrize(
    ("number", "code", "english", "malay"),
    [
        ("Act 709", "SEC-12B(1)", "Act 709 s. 12B(1)", "Akta 709 s. 12B(1)"),
        (
            "Commissioner's Circular No. 2/2025",
            "PARA-4(4)",
            "Commissioner's Circular No. 2/2025 para. 4(4)",
            "Pekeliling Pesuruhjaya Bil. 2/2025 perenggan 4(4)",
        ),
        (
            "P.U. (A) 220/2024",
            "REG-2",
            "P.U. (A) 220/2024 reg. 2",
            "P.U. (A) 220/2024 peraturan 2",
        ),
        # A code that stands for a whole document adds nothing.
        ("Act 864", "COMMENCEMENT", "Act 864", "Akta 864"),
    ],
)
def test_citations_read_like_citations(
    number: str, code: str, english: str, malay: str
) -> None:
    assert short_citation(number, code) == english
    assert short_citation(number, code, malay=True) == malay


def test_the_full_citation_names_the_act_once() -> None:
    name = "Personal Data Protection Act 2010"
    assert full_citation(name, "Act 709", "SEC-9") == f"{name} [Act 709] s. 9"
    assert (
        STORE.nodes["PDPD-DBN-2025-02"]
        .source_spans[0]
        .canonical_citation.startswith("Commissioner's Circular No. 2/2025")
    )


# Summaries that still differ between the languages. Remove each one as it is corrected.
_KNOWN_TO_DIFFER = {
    "ACT-574-SEC-420-V1",
    "ACT-599-SEC-24I-V1",
    "ACT-866-CODE-2026-V1",
    "ACT-877-SEC-21-V1",
    "EA-1955-SEC-60A-V1",
    "FC-ART-8-V1",
}


def test_english_and_malay_summaries_say_the_same() -> None:
    differ = {
        node_id
        for node_id, node in STORE.nodes.items()
        if not node_id.endswith("-BM")
        and node.translation_node_id
        and audit_bilingual_pair(node, STORE.nodes[node.translation_node_id]).issues
    }
    assert differ == _KNOWN_TO_DIFFER
