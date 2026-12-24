"""What one sentence of a contract lets someone do, or takes away.

"Shall not sell customer lists without consent" and "may sell customer lists without
consent" use the same words, so every judgement here goes through `Statement.allows`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Literal

from lexgraph_lah.ingestion import clause_patterns as _p

DataMetric = Literal[
    "personal_data_unencrypted",
    "personal_data_disclosed_without_consent",
    "personal_data_kept_indefinitely",
    "personal_data_sent_abroad_unprotected",
]
Spans = list[tuple[int, int]]
_VERB_LIST_RE = re.compile(
    r"^(?:\s*,?\s*(?:and/or|and|or|dan|atau|otherwise)?\s*[\w-]+(?=,|\s+(?:and|or|dan|atau)\b))*"
    r"\s*,?\s*(?:(?:and/or|and|or|dan|atau)\s+)?(?:[^\s,.;:]+\s+){0,7}$"
)
_NEW_SUBJECT_RE = re.compile(r"\b(?:to\s+)?(?:whom|whose|where|when|if|unless|yang)\b")
_ANSWER_RE = re.compile(r"\?\s*(?:a(?:nswer)?\s*[:.]\s*)?(?P<yes>yes|ya|yup|sure)?\b")
_NEGATIVE_RE = re.compile(r"\b(?:no|not|never|nor|neither)\b")
# How far a verb may stand from the data and the purpose it goes with.
_PASSIVE_REACH, _PURPOSE_REACH = 160, 200


def plain_words(sentence: str) -> str:
    """Lower-cases a sentence and writes its short forms out ("won't", "tak")."""
    low = sentence.lower().replace("’", "'")
    for short, full in _p.SHORT_FORMS:
        low = short.sub(full, low)
    return low


def _blank(pattern: re.Pattern[str], low: str) -> str:
    """Hides what `pattern` matches, keeping every other word where it was."""
    return pattern.sub(lambda m: " " * len(m[0]), low)


def personal_data_in(low: str, *, any_data: bool, after_data: bool) -> Spans:
    """Finds where a sentence mentions personal data.

    `any_data` is set in clauses where "the data" is personal data without saying so,
    `after_data` when the sentence before is about personal data ("... may sell it").
    """
    if _p.NOT_PERSONAL_RE.search(low) or _p.DEFINITION_RE.search(low):
        return []
    personal = _blank(_p.BUSINESS_INFO_RE, low)
    spans = [m.span() for m in _p.PERSONAL_DATA_RE.finditer(personal)]
    if any_data:
        spans += [m.span() for m in _p.BARE_DATA_RE.finditer(low)]
    if spans or after_data:
        spans += [m.span() for m in _p.REFERS_TO_DATA_RE.finditer(low)]
    return spans


# --- Incidents ---------------------------------------------------------------


def _is_data_incident(low: str) -> bool:
    if _p.INCIDENT_RE.search(low):
        return not _p.FORCE_MAJEURE_RE.search(low)
    return bool(
        _p.BREACH_NOTICE_RE.search(low) and not _p.CONTRACT_BREACH_RE.search(low)
    )


def is_incident(low: str) -> bool:
    """True when a sentence is about a data or security incident.

    A plain "incident" counts too, unless it is about goods, injuries and the like.
    """
    if _is_data_incident(low):
        return True
    if _p.OTHER_INCIDENT_RE.search(low) and not _p.ABOUT_DATA_RE.search(low):
        return False
    return any(
        not _p.SUPPORT_TICKET_RE.search(low[: m.start()])
        for m in _p.PLAIN_INCIDENT_RE.finditer(low)
    )


# --- Allowed or forbidden ----------------------------------------------------


class Statement:
    """A sentence, and what it lets someone do.

    `plain` is the sentence without phrases such as "no later than" and "without the
    customer's consent", so that a "not" left in it really does forbid something.
    """

    def __init__(self, low: str, data: Spans) -> None:
        self.low = low
        self.data = data  # where personal data is mentioned
        self.plain = _blank(_p.NEUTRAL_NEGATIVE_RE, low)
        waived = [m.span("cue") for m in self._removals(_p.LEAVE)]
        for start, end in waived:
            self.plain = self.plain[:start] + " " * (end - start) + self.plain[end:]
        # Whether it says that nobody will be asked, or that objections do not count.
        self.no_leave = bool(waived or _p.NO_LEAVE_RE.search(low))
        self.plain = _blank(_p.NO_LEAVE_RE, self.plain)

    def allows(self, pos: int) -> bool:
        """True when the sentence lets happen what stands at `pos`, or says that it does."""
        if (answer := _ANSWER_RE.search(self.plain, pos)) and not answer["yes"]:
            return False
        before = self.plain[:pos]
        for m in _p.NEW_STATEMENT_RE.finditer(before):
            start = m.start()
            if _p.FORBIDS_RE.search(before, start) or _p.MODAL_RE.search(before, start):
                before = " " * start + before[start:]
        if _p.FORBIDS_RE.search(before):
            return False
        *_, maybe = (-1, *(m.start() for m in _p.HYPOTHETICAL_RE.finditer(before)))
        return maybe < 0 or bool(_p.MODAL_RE.search(before, maybe))

    def _removals(self, protection: _p.Protection) -> Iterator[re.Match[str]]:
        for pattern in protection.removals:
            for m in pattern.finditer(self.plain):
                if protection.words.fullmatch(m["cue"]):
                    continue  # "destroyed or permanently deleted" takes nothing away
                if "?" in m[0] or self.allows(m.start("cue")):
                    yield m

    def takes_away(self, protection: _p.Protection) -> re.Match[str] | None:
        """Finds where the sentence removes `protection`, if it does."""
        return next(self._removals(protection), None)

    def _allowed_on_data(self, verbs: re.Pattern[str]) -> Iterator[re.Match[str]]:
        """Finds the `verbs` that the sentence lets someone do to personal data."""
        for verb in verbs.finditer(self.low):
            if self._on_data(verb) and self.allows(verb.start()):
                yield verb

    def sells(self) -> bool:
        return any(self._allowed_on_data(_p.SELL_RE))

    def shares(self) -> bool:
        """True when the sentence lets someone pass personal data on to others."""
        noun = _p.SHARING_RE.search(self.low) if self.data else None
        return bool(noun and self.allows(noun.start())) or any(
            self._allowed_on_data(_p.SHARE_RE)
        )

    def shares_commercially(self) -> bool:
        """True when it is passed on for the benefit of whoever shares or gets it."""
        return any(
            _p.COMMERCIAL_RE.search(self.low, v.end(), v.end() + _PURPOSE_REACH)
            for v in self._allowed_on_data(_p.SHARE_RE)
        )

    def _on_data(self, verb: re.Match[str]) -> bool:
        """'Sell ... customer lists', or 'customer lists ... may be sold'."""
        before = self.low[: verb.start()]
        if verb[0].endswith("nya"):  # "menjualnya": the data is part of the verb
            return bool(self.data)
        passive = (
            verb[0].startswith("di") or verb[0] == "goes to" or _p.BE_RE.search(before)
        )
        # "Provided the vendor has the customers' details ..." shares nothing.
        if verb[0] == "provided" and not (
            passive or before.endswith(("has ", "have "))
        ):
            return False
        if _p.OWN_DETAILS_RE.search(before) and _p.BY_PERSON_RE.search(before):
            return False
        for start, end in self.data:
            if start >= verb.end():
                if _VERB_LIST_RE.match(self.low[verb.end() : start]):
                    return True
            elif (
                passive
                and end <= verb.start() <= end + _PASSIVE_REACH
                and not _NEW_SUBJECT_RE.search(self.low, end, verb.start())
            ):
                return True
        return False

    # --- Judgements ---

    def data_permissions(self, *, unasked: bool) -> Iterator[DataMetric]:
        """What the sentence lets someone do with personal data.

        `unasked` is set when it, or the sentence before, says that nobody will be asked.
        """
        low = self.low
        plain_text = _p.UNENCRYPTED_RE.search(low)
        if self.takes_away(_p.ENCRYPTION) or (
            plain_text
            and self.allows(plain_text.start())
            # "Unencrypted personal data must not be sent" forbids it after naming it.
            and not _p.FORBIDS_RE.search(self.plain, plain_text.end())
        ):
            yield "personal_data_unencrypted"

        agreed = not unasked and _p.CONSENT_RE.search(low)
        shares = self.shares if unasked else self.shares_commercially
        if not (agreed or _p.LAWFUL_RE.search(low)) and (
            self.sells() or (not _p.ABROAD_RE.search(low) and shares())
        ):
            yield "personal_data_disclosed_without_consent"

        if self._keeps_forever():
            yield "personal_data_kept_indefinitely"

        if self.sends_abroad_unprotected(unasked=unasked):
            yield "personal_data_sent_abroad_unprotected"

    def allowed_if_unasked(self) -> DataMetric | None:
        """What becomes a problem if the next sentence says that no consent is needed."""
        if (
            not self.data
            or _p.CONSENT_RE.search(self.low)
            or _p.LAWFUL_RE.search(self.low)
        ):
            return None
        if _p.ABROAD_RE.search(self.low):
            if self.sends_abroad_unprotected(unasked=True):
                return "personal_data_sent_abroad_unprotected"
            return None
        return "personal_data_disclosed_without_consent" if self.shares() else None

    def _keeps_forever(self) -> bool:
        low = self.low
        if _p.LAWFUL_RE.search(low):
            return False
        never = _p.NEVER_DELETED_RE.search(low) or self.takes_away(_p.DELETION)
        if never and not (
            _p.UNTIL_RE.search(low, never.end())
            or _p.UNTIL_RE.search(low, 0, never.start())
        ):
            return True
        forever = _p.FOREVER_RE.search(low)
        return bool(
            forever
            and _p.KEEP_RE.search(low)
            and not _p.JUST_DELETED_RE.search(low[: forever.start()])
            and self.allows(forever.start())
        )

    def sends_abroad_unprotected(self, *, unasked: bool) -> bool:
        abroad, moved = _p.ABROAD_RE.search(self.low), _p.MOVE_RE.search(self.low)
        if (
            not (abroad and moved)
            or not self.allows(moved.start())
            or _p.NOT_ABROAD_RE.search(self.plain[: abroad.start()])
        ):
            return False
        if self.takes_away(_p.RESIDENCE):
            return True
        if _p.STAYS_HOME_RE.search(self.low):
            return False
        safeguards = _blank(_p.NO_SAFEGUARD_RE, self.low)
        return bool(
            unasked
            or safeguards != self.low
            or self.takes_away(_p.SAFEGUARDS)
            or not _p.SAFEGUARD_RE.search(safeguards)
        )

    def refuses_dpo(self, *, about_dpo: bool) -> bool:
        """`about_dpo` is set when the sentence before mentions a data protection officer."""
        if _p.BELOW_THRESHOLD_RE.search(self.low):
            return False
        refused = _p.DPO_REFUSED_RE.search(self.low) or self.takes_away(_p.DPO)
        if not refused and about_dpo:
            refused = _p.HAS_NONE_RE.search(self.low)
        return bool(refused and not _p.EXCEPTION_RE.search(self.low, refused.end()))

    def refuses_regulator_audit(self) -> bool:
        if everything := _p.AUDIT_ALL_REFUSED_RE.search(self.low):
            return self.allows(everything.start())
        regulator = _p.REGULATOR_RE.search(self.low)
        exception = _p.EXCEPTION_RE.search(self.low)
        if (
            not regulator
            or (exception and exception.start() < regulator.start())
            or _p.AUDIT_ALLOWED_RE.search(self.plain)
            or not _p.AUDIT_TOPIC_RE.search(self.low)
        ):
            return False
        return bool(_p.AUDIT_REFUSED_RE.search(self.plain) or self.takes_away(_p.AUDIT))

    def excludes_liability(
        self, *, about_incident: bool, about_statute: bool
    ) -> str | None:
        """Says which liability is excluded: a statutory one, or any for data incidents.

        `about_statute` is set when the sentence before names a statutory duty.
        """
        low = self.low
        exception = _p.EXCEPTION_RE.search(low)
        head = low[: exception.start()] if exception else low
        if _p.KEEPS_LIABILITY_RE.search(head):
            return None
        statutory = _p.STATUTORY_DUTY_RE.search(head) or (
            about_statute and _p.SUCH_DUTIES_RE.search(head)
        )
        if statutory and _p.ACT_DISAPPLIED_RE.search(head):
            return "zero_statutory_liability_waiver"
        released = _p.NO_LIABILITY_RE.search(head)
        if released and released[0].startswith("any"):
            # "Any liability" releases nobody unless a negative comes before it.
            released = _NEGATIVE_RE.search(head[: released.start()])
        shifted = _p.SHIFTED_LOSS_RE.search(head) and _p.VENDOR_CAUSED_RE.search(head)
        if (
            not (released or shifted)
            or (not shifted and _p.OTHER_PARTY_CAUSED_RE.search(low))
            or (exception and _p.AT_FAULT_RE.search(low, exception.end()))
        ):
            return None
        if statutory:
            return "zero_statutory_liability_waiver"
        if (
            about_incident
            or _p.DATA_LOSS_RE.search(head)
            or _is_data_incident(_blank(_p.GENERIC_LOSS_RE, head))
        ):
            return "data_liability_excluded"
        return None


__all__ = ["DataMetric", "Statement", "is_incident", "personal_data_in", "plain_words"]
