"""Reads a sub-clause together with the heading or lead-in it belongs to.

"9.1 The Processor shall tell the Controller within 5 days." is about a data breach only because
clause 9 is headed "Data breach". `split_clauses` gives that heading as the context of 9.1.
"""

from __future__ import annotations

import functools

from lexgraph_lah.ingestion.business_facts import business_facts, topics_in


def in_context(clause: str, context: str) -> str:
    """The clause as the readers need it: after its heading, as `clause_edits.place` reads it too."""
    return f"{context}: {clause}" if context else clause


@functools.lru_cache(maxsize=1024)
def topics_with(topics: frozenset[str], context: str) -> frozenset[str]:
    """What a clause is about: the topics of the contract and those of its heading."""
    return topics | topics_in(business_facts(context)) if context else topics


__all__ = ["in_context", "topics_with"]
