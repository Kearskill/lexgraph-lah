"""A question that names a law is answered from that law, on that date, or not at all."""

from datetime import date

import httpx
import pytest

from lexgraph_lah.graph.bilingual_router import normalize_and_expand_query
from lexgraph_lah.graph.citations import QuestionCitation, cited_acts, cited_sections
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.retrieval.hybrid_retriever import (
    HybridStatutoryRetriever,
    LiveHTTPEmbeddingAdapter,
)
from lexgraph_lah.schemas.domain import PointInTimeResearchRequest

BEFORE, AFTER = date(2024, 6, 15), date(2026, 3, 15)


def _search(question: str, on: date) -> list[str]:
    found = get_default_temporal_store().search_with_abstention(question, on)
    assert found.is_abstained is not bool(found.results)
    return list(dict.fromkeys(r.node_id for r in found.results))


@pytest.mark.parametrize(
    ("question", "on", "expected"),
    [
        ("Section 9 Act 709", BEFORE, {"PDPA-2010-SEC-9-V1", "PDPA-2010-SEC-9-V1-BM"}),
        (
            "Seksyen 9 Akta 709",
            AFTER,
            {
                "PDPA-2010-SEC-9-V2",
                "PDPA-2010-SEC-9-V2-BM",
                "PDPA-2010-SEC-9-V2-SUB-1A",
            },
        ),
        (
            "Section 34 Act 712",
            date(2026, 12, 15),
            {"ACT-712-SEC-34-V2", "ACT-712-SEC-34-V2-BM"},
        ),
        (
            "Section 420 of the Penal Code",
            AFTER,
            {"ACT-574-SEC-420-V1", "ACT-574-SEC-420-V1-BM"},
        ),
        ("Section 6 of Act A1727", AFTER, {"PUB-522-2024-P3"}),
    ],
)
def test_a_cited_section_is_the_whole_answer(
    question: str, on: date, expected: set[str]
) -> None:
    assert set(_search(question, on)) == expected


@pytest.mark.parametrize(
    ("question", "on"),
    [
        ("Section 41 Act 709", AFTER),  # not in the corpus
        ("Section 16 Act 712", AFTER),  # section 16 belongs to Act 713
        ("Section 12B PDPA", BEFORE),  # not yet in force
        ("Is there a DPO requirement under the PDPA?", BEFORE),
        ("What does Act 333 say about data breach?", AFTER),
        ("Section 9 Personal Data Protection Act 2012", AFTER),  # Singapore's Act
        ("Singapore Employment Act overtime rate", AFTER),
        ("PDPA maternity leave", AFTER),
    ],
)
def test_no_other_provision_stands_in_for_a_missing_one(
    question: str, on: date
) -> None:
    assert _search(question, on) == []
    answer = get_default_temporal_store().execute_point_in_time_research(
        PointInTimeResearchRequest(query=question, as_of_date=on)
    )
    assert answer.status == "insufficient_evidence" and not answer.claims


@pytest.mark.parametrize(
    ("question", "best"),
    [
        ("PDPA data breach notification deadline", "PDPA-2010-SEC-12B-V1"),
        ("PDPA retention of personal data", "PDPA-2010-SEC-10-V1"),
        ("PDPA data portability right", "PDPA-2010-SEC-43A-V1"),
        ("Competition Act price fixing", "ACT-712-SEC-4"),
        ("Akta 854 kewajipan melaporkan insiden", "CSA-2024-SEC-23-V1"),
        ("MACC Act adequate procedures defence", "ACT-694-SEC-17A"),
    ],
)
def test_naming_an_act_does_not_lift_all_its_sections(question: str, best: str) -> None:
    assert _search(question, AFTER)[0].startswith(best)


def test_an_act_brought_up_by_subject_is_answered_too() -> None:
    found = _search("PDPA and stamp duty on data processing agreements", AFTER)
    assert {i.split("-SEC-")[0] for i in found} >= {"PDPA-2010", "ACT-378"}


def test_citations_are_read_from_ordinary_wording() -> None:
    assert cited_acts("the PDPA, Akta 854 and the Contracts Act") == {
        "act 709",
        "act 854",
        "act 136",
    }
    assert cited_acts("Personal Data Protection (Amendment) Act 2024") == {"act 709"}
    assert cited_sections("ss. 12A, 12B and s 9; SEC-8.1; PDPA's 7 principles") == {
        "12a",
        "12b",
        "9",
    }
    assert QuestionCitation.parse("notice period for breach").acts == frozenset()


def test_lexicon_terms_match_whole_words() -> None:
    """ "permit" contains "rmit", and "jaminan" (guarantee) contains "jam" (hours)."""
    assert normalize_and_expand_query("The Vendor shall permit inspection.")[2] == []
    assert normalize_and_expand_query("Vendor memberi jaminan prestasi.")[2] == []
    assert "bnm" in normalize_and_expand_query("RMiT incident reporting")[2]


def test_search_survives_an_embedding_service_that_is_down(
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[str] = []

    def _down(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(503)

    retriever = HybridStatutoryRetriever(
        embedder=LiveHTTPEmbeddingAdapter(
            api_url="https://embeddings.example.com/v1/embeddings",
            api_key="secret-key",
            transport=httpx.MockTransport(_down),
        )
    )
    for question in ("breach notification deadline", "data protection officer"):
        found = retriever.explain(query=question, as_of_date=AFTER)
        assert not found.is_abstained
        assert found.embedding_provider == "subword-deterministic-v1"
    assert len(calls) == 1  # not retried on every request
    retriever._skip_external_until = 0.0
    retriever.explain(query="breach notification deadline", as_of_date=AFTER)
    assert len(calls) == 2  # tried again once the pause is over
    assert "HTTPStatusError" in caplog.text and "secret-key" not in caplog.text


def test_a_search_lists_each_provision_once_in_the_language_of_the_question() -> None:
    def ids(question: str) -> list[str]:
        found = HybridStatutoryRetriever().explain(
            query=question, as_of_date=date(2026, 9, 15), top_k=5
        )
        return [c.node_id for c in found.candidates]

    english = ids("What is the minimum age to open a social media account?")
    malay = ids("Berapakah umur minimum untuk mendaftar akaun media sosial?")
    assert english[0] == "ACT-866-CPC-2026-V1"
    assert malay[0] == "ACT-866-CPC-2026-V1-BM"
    assert not any(i.endswith("-BM") for i in english)
    assert all(i.endswith("-BM") for i in malay)
