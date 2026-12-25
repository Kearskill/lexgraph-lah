"""Which Act and section a question cites, and which provisions that rules out.

"What does section 9 of Act 709 say?" has one right answer. Word similarity alone also offers
the Act's other sections, and other Acts that share its vocabulary.
"""

import re
from functools import lru_cache
from typing import NamedTuple

from lexgraph_lah.graph.bilingual_router import (
    ACT_NAMES,
    ACT_TOPICS,
    mentions,
    phrase_re,
)
from lexgraph_lah.schemas import domain as _d

_ACT_NUMBER_RE = re.compile(r"\b(?:act|akta) (a\d{3,4}|\d{1,3})\b")
# "Competition (Amendment) Act 2025" amends the Competition Act 2010.
_AMENDING_TITLE_RE = re.compile(r" \((?:amendment|pindaan)\)( act)?(?: \d{4})?")
_TITLE_WITH_YEAR_RE = re.compile(r"\bacts? \d{4}\b|\bakta (?:[a-z-]+ ){1,9}\d{4}\b")
# "section 9", "ss. 12A and 12B", "Seksyen 5(1A)", "Article 8". Contract clause numbers
# such as "SEC-8.1" are not statute citations.
_SECTIONS_RE = re.compile(
    r"(?<!['’])\b(?:sections?|secs?\.?|ss?\.?|seksyen|sek\.?|articles?|art\.?|perkara)\s*"
    r"(\d+[a-z]*(?:\(\w+\))*(?:\s*(?:,|and|&|or|dan|atau)\s*\d+[a-z]*(?:\(\w+\))*)*)(?![\w.]*\d)"
    r"(\s+(?:of\s+)?(?:act|akta)\s+a\d{3,4})?",
    re.IGNORECASE,
)
_YEAR_RE = re.compile(r"\b(?:19|20)\d\d\b")
_SECTION_NO_RE = re.compile(r"(?<![\w(])\d+[a-z]*", re.IGNORECASE)
_SECTION_CODE_RE = re.compile(r"(?:SEC|ART)-(\d+[A-Z]*)")
_QUESTION_WORDS_RAW = (
    "about any apply applies been change changed changes did explain give had has have in into "
    "is it list me my need our please say says show there was we were you your "
    "adakah ada berapa bila sebutkan"
)
_QUESTION_WORDS = frozenset(_QUESTION_WORDS_RAW.split())


def _acts_mentioned(text: str, table: dict[str, tuple[str, ...]]) -> frozenset[str]:
    return frozenset(
        act for act, names in table.items() if any(mentions(text, n) for n in names)
    )


def _normalise(text: str) -> str:
    return _AMENDING_TITLE_RE.sub(r"\1", " ".join(text.lower().split()))


@lru_cache(maxsize=2048)
def cited_acts(text: str) -> frozenset[str]:
    """Acts a text names by number or title, such as {"act 709", "act a1727"}."""
    t = _normalise(text)
    numbers = frozenset(f"act {m.group(1)}" for m in _ACT_NUMBER_RE.finditer(t))
    return numbers | _acts_mentioned(t, ACT_NAMES)


@lru_cache(maxsize=2048)
def cited_sections(text: str, of_amending_act: bool = False) -> frozenset[str]:
    """Section or article numbers a text cites, such as {"9", "12b"}.

    "Section 6 of Act A1727" is a section of the amending Act, not of the Act it amends, so
    those are left out unless of_amending_act asks for them, and then only them.
    """
    return frozenset(
        n.lower()
        for m in _SECTIONS_RE.finditer(text)
        if bool(m.group(2)) is of_amending_act
        for n in _SECTION_NO_RE.findall(m.group(1))
    )


def topic_of(question: str, other_acts: frozenset[str] = frozenset()) -> str:
    """What is left of a question without the Acts and sections it cites.

    The subjects of other_acts, such as "stamp duty", are left out as well.
    """
    t = _SECTIONS_RE.sub(" ", _normalise(question))
    t = _ACT_NUMBER_RE.sub(" ", t)
    subjects = [ACT_TOPICS.get(act, ()) for act in other_acts]
    for names in [*ACT_NAMES.values(), *subjects]:
        for name in names:
            t = phrase_re(name).sub(" ", t)
    t = _YEAR_RE.sub(" ", t)
    return " ".join(w for w in t.split() if w.strip("?!.,;:") not in _QUESTION_WORDS)


def section_number(section_code: str) -> str:
    """The number in a provision's code: "12b" for "SEC-12B(1)", or "" if it has none."""
    m = _SECTION_CODE_RE.match(section_code)
    return m.group(1).lower() if m else ""


def _acts_of(node: _d.StatutoryNode) -> frozenset[str]:
    """The Act a provision is in and the Act that amended it.

    Guidance and gazette orders are not part of an Act, so they count as the Act they serve.
    """
    served = node.regime_code.lower().replace("_", " ").removesuffix(" bo")
    own = cited_acts(node.act_number) or frozenset({served})
    return own | cited_acts(f"{node.act_name} {node.amendment_act_ref or ''}")


class QuestionCitation(NamedTuple):
    """What a question cites. Every field is empty for a question that cites nothing."""

    acts: frozenset[str]
    topic_acts: frozenset[str]  # Acts it brings up by subject, such as "stamp duty"
    sections: frozenset[str]
    of_amending_act: (
        bool  # "section 6 of Act A1727", which is not section 6 of the PDPA
    )

    @classmethod
    def parse(cls, question: str) -> "QuestionCitation":
        acts = cited_acts(question)
        lowered = question.lower()
        if not acts and _TITLE_WITH_YEAR_RE.search(lowered):
            acts = frozenset({"an act this corpus does not hold"})
        # "The PDPA as amended by Act A1727" is a question about the PDPA.
        acts = frozenset(a for a in acts if not a.startswith("act a")) or acts
        topic_acts = _acts_mentioned(lowered, ACT_TOPICS) - acts
        if amending := cited_sections(question, of_amending_act=True):
            return cls(acts, topic_acts, amending, True)
        return cls(acts, topic_acts, cited_sections(question), False)

    def act_of(self, node: _d.StatutoryNode) -> str:
        """Which of the Acts the question concerns a provision belongs to, "" if none."""
        return min(_acts_of(node) & (self.acts | self.topic_acts), default="")

    def is_exactly(self, node: _d.StatutoryNode) -> bool:
        """Whether the provision is the very section of the Act that is cited."""
        return (
            not self.of_amending_act
            and section_number(node.section_code) in self.sections
            and bool(self.acts & _acts_of(node))
        )

    def rules_out(self, node: _d.StatutoryNode) -> bool:
        """Whether the provision is outside the Act, or the section of it, that is cited."""
        if not self.acts:
            return False
        own = _acts_of(node)
        if own & self.topic_acts:
            return False
        if not own & self.acts:
            return True
        if not self.sections or self.is_exactly(node):
            return False
        text = f"{node.act_number} {node.text}"
        return not cited_sections(text, self.of_amending_act) & self.sections
