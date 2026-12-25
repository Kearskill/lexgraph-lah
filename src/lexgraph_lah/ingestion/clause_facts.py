"""What a clause says about data incidents, liability and personal data (EN and BM).

Every engine judges clauses through `read_clause`, so they agree with each other.
A clause is read sentence by sentence: `clause_statements` works out what one sentence
allows, and this module joins the sentences up. The wording is in `clause_patterns`.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Literal, NamedTuple

from lexgraph_lah.ingestion import clause_patterns as _p
from lexgraph_lah.ingestion.clause_statements import (
    DataMetric,
    Statement,
    is_incident,
    personal_data_in,
    plain_words,
)
from lexgraph_lah.ingestion.deadlines import extract_numeric_sla_from_text
from lexgraph_lah.ingestion.text_canonicalizer import (
    canonicalize_legal_text,
    parse_word_or_numeric_token,
)

Metric = (
    DataMetric
    | Literal[
        "incident_notice_max_hours",
        "incident_notice_refused",  # True, or "deferred" until something else happens
        "full_report_max_days",
        "subject_notice_max_days",  # until the affected individuals are told
        "subject_notice_refused",
        "processor_direct_liability",
        "dpo_refused",
        "regulator_audit_access",
    ]
)
_HEADING_MAX_CHARS = 90
_SHORT_ITEM_WORDS = 9


class ClauseFact(NamedTuple):
    """The value of one clause metric, with the sentence that sets it."""

    quote: str
    value: float | str | bool


def sentences(canon: str) -> list[str]:
    """Splits a clause into sentences. An item of a list keeps the words that introduce it.

    "Vendor shall not (a) copy data; or (b) sell it" becomes "Vendor shall not (a) copy
    data;" and "Vendor shall not or (b) sell it".
    """
    out: list[str] = []
    stem = ""
    for line in canon.split("\n"):
        if not (line := line.strip()):
            continue
        in_list = bool(stem and _p.LIST_ITEM_RE.match(line))
        if not in_list:
            stem = ""
        buf = ""
        for piece in re.split(r"(?<=[.;!?])\s+", line):
            buf = f"{buf} {piece}".strip()
            # A question belongs with its answer.
            if _p.ABBREVIATION_RE.search(buf) or buf.endswith("?"):
                continue
            if stem and (in_list or _p.LIST_ITEM_RE.match(buf)):
                out.append(f"{stem} {buf}")
            else:
                out.append(buf)
                head, colon, rest = buf.partition(":")
                if colon and (not rest.strip() or _p.LIST_ITEM_RE.match(rest)):
                    stem = head
                elif buf.endswith(";") and (first := _p.FIRST_ITEM_RE.search(buf)):
                    stem = buf[: first.start()]
            buf = ""
        if buf:
            out.append(f"{stem} {buf}" if in_list else buf)
    return out


def _split_recipients(low: str, *, to_person: bool) -> tuple[str, list[float]]:
    """Takes out the periods given for telling affected individuals. Returns them in days.

    `to_person` is set in a notice to the person whose data it is, so that "you" is them.
    Minutes, weeks and months in what remains are rewritten as hours or days.
    """
    subject_days: list[float] = []

    def _period(m: re.Match[str]) -> str:
        raw, in_unit = m["num"], _p.HOURS_IN[m["unit"].rstrip("s")]
        n = _p.VAGUE_NUMBERS.get(raw) or parse_word_or_numeric_token(raw)
        if n is None:
            return m[0]
        hours = n * in_unit
        before, after = low[: m.start()], low[m.end() :]
        if _p.ADVANCE_NOTICE_RE.search(after) or _p.KEPT_FOR_RE.search(before):
            return " "
        *_, last = (None, *_p.RECIPIENT_RE.finditer(before))
        # A person is told after the Commissioner; a business customer is told first.
        person = to_person or _p.AFTER_REPORT_RE.search(after)
        if last is not None and (last["subject"] or (last["you"] and person)):
            subject_days.append(hours / 24)
            return " "
        # Records are kept "for 2 years after" an incident; notices are not.
        if not (
            _p.DEADLINE_WORD_RE.search(before.rstrip())
            or (hours < _p.HOURS_IN["year"] and _p.RUNS_FROM_RE.search(after))
        ):
            return m[0]
        if hours < 24 or in_unit == 1:
            return f"{hours:g} hours"
        return f"{hours / 24:g} days"

    return _p.PERIOD_RE.sub(_period, low), subject_days


def _periodic_days(low: str) -> float | None:
    """How long "in the quarterly report" can take."""
    if not (m := _p.PERIODIC_RE.search(low)):
        return None
    word = (m["en"] or m["bm"] or m["end"])[:5]
    return next((d for w, d in _p.PERIODIC_DAYS.items() if word.startswith(w)), 365)


class _ClauseReader:
    """Reads the sentences of one clause in order, remembering what the last one was about."""

    def __init__(self, canon: str, *, about_incidents: bool = False) -> None:
        self.facts: dict[Metric, ClauseFact] = {}
        self.sentences = sentences(canon)
        # What to read a deadline from, and the sentence it stands in.
        self._notices: list[tuple[str, str]] = []

        whole = plain_words(canon).replace("\n", " ")
        heading, colon, _ = (self.sentences or [""])[0].lower().partition(":")
        self._about_incidents = about_incidents or (
            bool(colon)
            and len(heading) < _HEADING_MAX_CHARS
            and is_incident(heading)
            and not _p.CONTRACT_BREACH_RE.search(whole)
        )
        self._tells_affected = bool(_p.AFFECTED_RE.search(whole))
        self._to_person = bool(_p.ADDRESSES_PERSON_RE.search(whole))
        self._any_data = self._to_person or bool(_p.PROCESSOR_RE.search(whole))

        # About the sentence before the one being read.
        self._after_incident = self._after_statute = False
        self._after_data = self._after_dpo = False
        self._no_leave = False
        self._allowed: tuple[DataMetric, str] | None = None

    def _found(
        self, metric: Metric, sentence: str, value: float | str | bool = True
    ) -> None:
        self.facts.setdefault(metric, ClauseFact(sentence, value))

    def read(self) -> dict[Metric, ClauseFact]:
        for sentence in self.sentences:
            low = plain_words(sentence)
            data = personal_data_in(
                low, any_data=self._any_data, after_data=self._after_data
            )
            st = Statement(low, data)
            self._read_incident(sentence, low)
            self._read_liability(sentence, st)
            self._read_permissions(sentence, st)
            if st.refuses_dpo(about_dpo=self._after_dpo):
                self._found("dpo_refused", sentence)
            self._after_dpo = bool(_p.DPO.words.search(low))
            if st.refuses_regulator_audit():
                self._found("regulator_audit_access", sentence, False)
        self._read_deadlines()
        return self.facts

    def _read_incident(self, sentence: str, low: str) -> None:
        about_one = (
            self._about_incidents
            or is_incident(low)
            or (self._tells_affected and _p.TELLS_WHOM_RE.search(low))
        )
        # "Such notice ...", "... within a week of learning of it": still the same incident.
        self._after_incident = bool(
            about_one
            or self._after_incident
            and any(
                p.search(low)
                for p in (_p.REFERS_BACK_RE, _p.AFTER_EVENT_RE, _p.TELLS_WHOM_RE)
            )
        )
        if self._after_incident and _p.NOTIFY_RE.search(low):
            self._read_notice(sentence, low)

    def _read_notice(self, sentence: str, low: str) -> None:
        """Reads who must be told of an incident, by when, or that nobody need be told."""
        rest, subject_days = _split_recipients(low, to_person=self._to_person)
        if subject_days:
            known = self.facts.get("subject_notice_max_days")
            slowest = max(*subject_days, float(known.value) if known else 0.0)
            if known is None or slowest > float(known.value):
                self.facts["subject_notice_max_days"] = ClauseFact(sentence, slowest)
        elif extract_numeric_sla_from_text(rest)[0] is None:
            refused = _p.NO_DUTY_TO_TELL_RE.search(low)
            if refused or _p.DEFERRED_RE.search(low):
                self._read_refusal(sentence, low, refused)
                return
            if (every := _periodic_days(low)) and not _p.PROMPT_RE.search(low):
                rest = f"notify within {every:g} days"
        self._notices.append((rest, sentence))

    def _read_refusal(
        self, sentence: str, low: str, refused: re.Match[str] | None
    ) -> None:
        """`refused` is None when telling people is only put off until something else happens."""
        if (
            _p.HARMLESS_INCIDENT_RE.search(low)
            or _p.ON_INSTRUCTION_RE.search(low)
            or (refused and _p.OUTSIDERS_RE.search(low, refused.end()))
        ):
            return
        to = _p.RECIPIENT_RE.search(low, refused.start() if refused else 0)
        to_subject = to and (to["subject"] or (to["you"] and self._to_person))
        self._found(
            "subject_notice_refused" if to_subject else "incident_notice_refused",
            sentence,
            True if refused else "deferred",
        )

    def _read_liability(self, sentence: str, st: Statement) -> None:
        excluded = st.excludes_liability(
            about_incident=self._about_incidents, about_statute=self._after_statute
        )
        self._after_statute = bool(_p.STATUTORY_DUTY_RE.search(st.low))
        if excluded == "zero_statutory_liability_waiver":
            self.facts.pop("processor_direct_liability", None)  # the graver finding
        if excluded:
            self._found("processor_direct_liability", sentence, excluded)

    def _read_permissions(self, sentence: str, st: Statement) -> None:
        if st.data:
            for metric in st.data_permissions(unasked=st.no_leave or self._no_leave):
                self._found(metric, sentence)
        elif (  # "(a) store the pupils' records; (b) encryption is not required"
            self._after_data
            and len(st.low.split()) < _SHORT_ITEM_WORDS
            and st.takes_away(_p.ENCRYPTION)
        ):
            self._found("personal_data_unencrypted", sentence)
        # "We share your details with partners. Your permission is not needed."
        if st.no_leave and self._allowed:
            self._found(*self._allowed)
        allowed = st.allowed_if_unasked()
        self._allowed = (allowed, sentence) if allowed else None
        self._no_leave, self._after_data = st.no_leave, bool(st.data)

    def _read_deadlines(self) -> None:
        """Reads the deadlines together: a later sentence can defer an earlier one."""
        read = extract_numeric_sla_from_text("\n".join(r for r, _ in self._notices))
        names: tuple[Metric, ...] = (
            "incident_notice_max_hours",
            "full_report_max_days",
        )
        for i, (metric, value) in enumerate(zip(names, read, strict=True)):
            if value is None:
                continue
            sets_it = (
                s
                for r, s in self._notices
                if extract_numeric_sla_from_text(r)[i] == value
            )
            self._found(metric, next(sets_it, self._notices[0][1]), value)


@functools.lru_cache(maxsize=4096)
def read_clause(text: str) -> Mapping[Metric, ClauseFact]:
    """Reads one clause of a contract or policy into metrics, each with its sentence."""
    return MappingProxyType(_ClauseReader(canonicalize_legal_text(text)).read())


@functools.lru_cache(maxsize=1024)
def read_incident_notice(text: str) -> Mapping[Metric, ClauseFact]:
    """Reads a clause handed in as an incident-notice clause, even if it does not say so.

    "Sub-processor notifies within 24 hours" counts; notice of termination does not.
    """
    facts = read_clause(text)
    if "incident_notice_max_hours" in facts or "incident_notice_refused" in facts:
        return facts
    canon = canonicalize_legal_text(text)
    low = plain_words(canon)
    if (
        not _p.BARE_NOTICE_RE.search(low)
        or _p.OTHER_OCCASION_RE.search(low)
        or _p.FORCE_MAJEURE_RE.search(low)
    ):
        return facts
    return MappingProxyType(
        _ClauseReader(canon, about_incidents=True).read() | dict(facts)
    )


def find_period(text: str, hours: float) -> tuple[int, int] | None:
    """Finds where a text gives a period of so many hours."""
    for m in _p.PERIOD_RE.finditer(text):
        raw = m["num"].lower()
        n = _p.VAGUE_NUMBERS.get(raw) or parse_word_or_numeric_token(raw)
        if n and abs(n * _p.HOURS_IN[m["unit"].lower().rstrip("s")] - hours) < 0.01:
            return m.span()
    return None


def clause_metrics(text: str) -> dict[str, float | str | bool]:
    """The metrics of a clause, without the sentences that set them."""
    return {metric: fact.value for metric, fact in read_clause(text).items()}


def overrides_and_weakens(text: str) -> bool:
    """True when a clause overrides others ("notwithstanding ...") to limit a party's duties."""
    return any(
        _p.OVERRIDES_RE.search(s)
        and _p.WEAKENS_RE.search(s)
        and not _p.KEEPS_LIABILITY_RE.search(s)
        for s in sentences(canonicalize_legal_text(text))
    )


def overrides_protection(text: str) -> bool:
    """True when a sentence that overrides the whole agreement takes away duties about data.

    "Notwithstanding anything to the contrary, neither party is liable for indirect loss" leaves
    the duties to protect data and to report incidents as they are.
    """
    return any(
        overrides_and_weakens(s)
        and (_p.PROTECTIVE_RE.search(s) or _p.OWES_NOTHING_RE.search(s))
        for s in sentences(canonicalize_legal_text(text))
    )


def is_protective(text: str) -> bool:
    """True when a clause is about data incidents, security, personal data or audits."""
    return bool(_p.PROTECTIVE_RE.search(canonicalize_legal_text(text)))


def mentions_personal_data(text: str) -> bool:
    """True when the text is about personal data or the law that protects it."""
    return bool(_p.PDPA_TOPIC_RE.search(canonicalize_legal_text(text)))


def addresses_person(text: str) -> bool:
    """True when the text speaks to the person whose data it is about ("we ... your data")."""
    low = plain_words(canonicalize_legal_text(text)).replace("\n", " ")
    return bool(_p.ADDRESSES_PERSON_RE.search(low))


def mentions_dpo(text: str) -> bool:
    """True when the text speaks of a data protection officer."""
    return bool(_p.DPO.words.search(canonicalize_legal_text(text)))


@functools.lru_cache(maxsize=4096)
def protections(text: str) -> Mapping[str, str]:
    """The duties in a text that protect data, each with the sentence that sets it."""
    found: dict[str, str] = {}
    if notice := read_clause(text).get("incident_notice_max_hours"):
        found["incident_notice"] = notice.quote
    if promise := security_commitment(text):
        found["data_security"] = promise
    for sentence in sentences(canonicalize_legal_text(text)):
        low = plain_words(sentence)
        if (
            _p.REGULATOR_RE.search(low)
            and _p.AUDIT.words.search(low)
            and _p.GRANTS_RE.search(low)
            and not Statement(low, []).refuses_regulator_audit()
        ):
            found.setdefault("regulator_audit", sentence)
    return MappingProxyType(found)


def security_commitment(text: str) -> str:
    """The sentence that commits someone to protecting personal data, if there is one."""
    for sentence in sentences(canonicalize_legal_text(text)):
        low = plain_words(sentence)
        if (
            _p.PDPA_TOPIC_RE.search(low)
            and _p.COMMITS_TO_SECURITY_RE.search(low)
            and not _p.SAYS_NOT_RE.search(low)
        ):
            return sentence
    return ""


__all__ = [
    "ClauseFact",
    "Metric",
    "addresses_person",
    "clause_metrics",
    "find_period",
    "is_protective",
    "mentions_dpo",
    "mentions_personal_data",
    "overrides_and_weakens",
    "overrides_protection",
    "protections",
    "read_clause",
    "read_incident_notice",
    "security_commitment",
    "sentences",
]
