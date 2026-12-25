"""What a clause says about tax, work, credit, competition, corruption and ownership.

The counterpart of `clause_facts`, which reads clauses on data and incidents. A clause is
read sentence by sentence against the wording in `business_patterns`. What the facts mean
in law is decided elsewhere (`compliance.clause_rules`).
"""

from __future__ import annotations

import functools
import re
from collections.abc import Iterable, Iterator, Mapping
from types import MappingProxyType

from lexgraph_lah.core.rules import RM_AMOUNT_RE, extract_rm_amounts, rm_amount
from lexgraph_lah.ingestion import business_patterns as _p
from lexgraph_lah.ingestion.business_wording import (
    amounts_in_figures,
    straighten,
    without_wrongs,
)
from lexgraph_lah.ingestion.clause_facts import sentences
from lexgraph_lah.ingestion.clause_patterns import HOURS_IN, PERIOD_RE, VAGUE_NUMBERS
from lexgraph_lah.ingestion.clause_statements import plain_words
from lexgraph_lah.ingestion.contract_law_facts import read_contract_law
from lexgraph_lah.ingestion.text_canonicalizer import (
    canonicalize_legal_text,
    is_consolidated_einvoice_prohibited,
    parse_word_or_numeric_token,
)

Facts = dict[str, float | str | bool]
_SHORT = 200  # characters in a sentence that goes with the one beside it


def _hours_in(low: str) -> Iterator[tuple[int, float]]:
    """The periods in a sentence, each with its position, in hours."""
    for m in PERIOD_RE.finditer(low):
        n = VAGUE_NUMBERS.get(m["num"]) or parse_word_or_numeric_token(m["num"])
        if n is not None:
            yield m.start(), n * HOURS_IN[m["unit"].rstrip("s")]


def _percentages(low: str) -> list[float]:
    return [float(m[1]) for m in _p.PERCENT_RE.finditer(low)]


def _says(sign: _p.Sign, low: str, around: str) -> bool:
    """True when a sentence says it, and nothing in the sentence makes it harmless.

    `around` is the sentence with its neighbours.
    """
    if (
        (sign.along_with and not sign.along_with.search(low))
        or (sign.unless and sign.unless.search(low))
        or (sign.near and not sign.near.search(around))
    ):
        return False
    for m in sign.says.finditer(low):
        start = _statement_start(low, m.start())
        if _p.KEEPS_RE.search(low, start, m.end()):
            continue
        if sign.may_be_forbidden and _forbidden(low, start, m.start()):
            continue
        if sign.not_if:
            # "If it asks for the TIN, the Buyer need not give it": the "if" ends at the comma.
            nots = [n.start() for n in _p.NOT_RE.finditer(low, m.start(), m.end())]
            if _p.CONDITION_RE.search(low[start : nots[-1] if nots else m.start()]):
                continue
        return True
    return False


def _statement_start(low: str, pos: int) -> int:
    """Where the statement at `pos` starts.

    A semicolon starts a new one, and so does "and permits" after "does not have ...".
    """
    start = low.rfind(";", 0, pos) + 1
    # `pos` may stand on the verb itself: "... and permits deactivation without notice".
    for verb in _p.NEW_STATEMENT_RE.finditer(low, start):
        if verb.start() >= pos:
            break
        start = verb.start()
    return start


def _forbidden(low: str, start: int, end: int) -> bool:
    """True when "shall not" and the like stand before `end`.

    The "not" in "no notice is given" forbids nothing, nor does the one in "no rebate is
    given except under the Rule of 78".
    """
    before = _p.NOBODY_ASKED_RE.sub(lambda m: " " * len(m[0]), low[start:])
    for only in _p.EXCEPT_RE.finditer(before, 0, end - start):
        start_of_rest = only.end()
        before = " " * start_of_rest + before[start_of_rest:]
    return bool(_p.FORBIDS_RE.search(before, 0, end - start))


def _around(said: list[str], i: int) -> str:
    """A sentence with its neighbours, as long as they are short.

    Long sentences side by side share words by chance.
    """
    near = (said[i - 1] if i else "", said[i], said[i + 1] if i + 1 < len(said) else "")
    return " ".join(s for s in near if s is said[i] or len(s) <= _SHORT)


def _read_signs(said: list[str], whole: list[str], facts: Facts) -> None:
    """Looks for every sign. `whole` still has the parts about wrongs in it."""
    clause = " ".join(whole)
    for sign in _p.SIGNS:
        if sign.metric in facts or (sign.topic and sign.topic not in facts):
            continue
        read = whole if sign.penalty_is_harm else said
        if any(
            _says(sign, low, _around(read, i)) for i, low in enumerate(read)
        ) and not (sign.answered_by and sign.answered_by.search(clause)):
            facts[sign.metric] = True


def _allowed(pattern: re.Pattern[str], low: str) -> re.Match[str] | None:
    """Finds what a straightened sentence says without a "not" in front of it."""
    for m in pattern.finditer(low):
        start = _statement_start(low, m.start())
        if not (
            _forbidden(low, start, m.start()) or _p.KEEPS_RE.search(low, start, m.end())
        ):
            return m
    return None


def _stamping_hours(low: str) -> Iterator[float]:
    """The time a sentence gives for stamping: the period next to the word.

    "Customer pays the stamp duty and reimburses Vendor within 60 days" gives none, nor
    does "stamps this Agreement at once and keeps the certificate for seven years".
    """
    periods = list(_hours_in(low))
    for m in _p.STAMPING_RE.finditer(low):
        after = next(((at, h) for at, h in periods if at >= m.end()), None)
        before = next(((at, h) for at, h in reversed(periods) if at < m.start()), None)
        if before and (not after or m.start() - before[0] < 40 < after[0] - m.end()):
            at, hours = before
            nearby = low[at : m.end()]
        elif after:
            at, hours = after
            nearby = low[max(0, m.start() - 60) : at]
        else:
            continue
        if not (_p.OTHER_PAYMENT_RE.search(nearby) or _p.RETAIN_RE.search(nearby)):
            yield hours


def _read_stamping(low: str, after: str, facts: Facts) -> None:
    """Reads a sentence on stamp duty. `after` is the sentence that follows it."""
    if not _p.STAMPING_RE.search(low):
        return
    facts["stamp_duty_mentioned"] = True
    amounts = extract_rm_amounts(low)
    if amounts and _p.EXEMPT_RE.search(low) and _p.EMPLOYMENT_RE.search(low):
        facts["stamp_duty_exempt_claimed_myr"] = min(amounts)
    if (
        _p.FOREIGN_BUYER_RE.search(low)
        and _p.RESIDENTIAL_RE.search(low)
        and (rates := _percentages(low))
    ):
        facts["foreign_residential_stamp_duty_pct"] = min(rates)
    hours = list(_stamping_hours(low))
    if not hours and _p.TO_DO_SO_RE.search(after):
        hours = [h for _, h in _hours_in(after)]
    if hours:
        known = float(facts.get("stamp_duty_payment_days", 0.0))
        facts["stamp_duty_payment_days"] = max(max(hours) / 24, known)


def _single_amounts(low: str) -> Iterator[tuple[float, bool]]:
    """The amounts of single sales in a sentence, and whether it means more than that."""
    for m in RM_AMOUNT_RE.finditer(low):
        before = low[: m.start()]
        if not (_p.TOTAL_RE.search(before) or _p.TURNOVER_RE.search(low)):
            more = _p.MORE_THAN_RE.search(before)
            yield rm_amount(m), bool(more and not _p.LEFT_OUT_RE.search(before))


def _read_consolidated(said: list[str], facts: Facts) -> None:
    """Reads which sales a clause puts into a consolidated e-invoice."""
    if not any(
        _p.INVOICE_RE.search(low)
        and _allowed(_p.CONSOLIDATED_RE, low)
        and not is_consolidated_einvoice_prohibited(low)
        for low in said
    ):
        return
    facts["myinvois_consolidated_billing"] = True
    if any(
        _allowed(_p.SEPARATE_INVOICE_RE, low)
        and max(extract_rm_amounts(low), default=0.0) <= 10_000
        for low in said
    ):
        return
    sales = [sale for low in said for sale in _single_amounts(low)]
    if sales:
        facts["myinvois_max_single_tx_myr"] = max(amount for amount, _ in sales)
    if any(more and amount >= 10_000 for amount, more in sales) or any(
        _p.ANY_AMOUNT_RE.search(low) for low in said
    ):
        facts["myinvois_consolidated_any_amount"] = True


def bills_by_consolidated_invoice(text: str) -> bool:
    """Whether a document puts sales into consolidated e-invoices."""
    facts: Facts = {}
    words = (plain_words(s) for s in sentences(canonicalize_legal_text(text)))
    _read_consolidated(
        [straighten(without_wrongs(s)) for s in words if _p.CONSOLIDATED_RE.search(s)],
        facts,
    )
    return "myinvois_consolidated_billing" in facts


def _cancelling_hours(low: str) -> Iterator[float]:
    """The times a sentence gives for cancelling an invoice, not for what follows it.

    "... may cancel it within 24 hours and shall issue a new one within five days"
    """
    for at, hours in _hours_in(low):
        cancel = max((m.start() for m in _p.CANCEL_RE.finditer(low, 0, at)), default=-1)
        other = max(
            (m.start() for m in _p.AFTER_CANCEL_RE.finditer(low, 0, at)), default=-1
        )
        if cancel >= other:
            yield hours


def _read_invoicing(plain: list[str], said: list[str], facts: Facts) -> None:
    """Reads a clause that deals with e-invoices."""
    _read_consolidated(said, facts)
    for i, low in enumerate(plain):
        about = _p.INVOICE_RE.search(low) or (
            i and _p.IT_RE.search(low) and _p.INVOICE_RE.search(plain[i - 1])
        )
        if about and _p.CANCEL_RE.search(low):
            known = float(facts.get("myinvois_cancellation_hours", 0.0))
            if hours := max([*_cancelling_hours(low), known]):
                facts["myinvois_cancellation_hours"] = hours
    for i, low in enumerate(said):
        if not _p.EXEMPT_RE.search(low) or _p.NOT_EXEMPT_RE.search(low):
            continue
        if _p.GROUP_COMPANY_RE.search(low) and not _p.GROUP_COUNTED_RE.search(low):
            facts["myinvois_related_company_flag"] = True
        # "e-Invoice status: exempted. Reason: annual revenue under RM4 million."
        for near in (low, *said[i + 1 : i + 2], *said[max(0, i - 1) : i]):
            amounts = extract_rm_amounts(near)
            if amounts and _p.TURNOVER_RE.search(near):
                facts["myinvois_claimed_exemption_myr"] = max(amounts)
                break


def _read_ownership(low: str, said: str, facts: Facts) -> None:
    """Reads what a sentence says about the beneficial owners of a company."""
    if _allowed_owner_secrecy(said):
        facts["bo_nominee_shield"] = True
    if "bo_context_present" not in facts:
        return
    if _allowed(_p.OWNERSHIP_REFUSED_RE, said):
        facts["bo_disclosure_excluded"] = True
    if _p.OWNERSHIP_EXEMPT_RE.search(low) and not _p.MINISTER_RE.search(low):
        facts["bo_unilateral_exemption_claim"] = True
    if _p.OWNERSHIP_PROMISED_RE.search(said) and "bo_nominee_shield" not in facts:
        facts["bo_disclosure_warranty_present"] = True
    if not _p.OWNERSHIP_RE.search(low):
        return
    if _allowed(_p.OWNERSHIP_UPDATE_PUT_OFF_RE, said):
        facts["ebos_lodgement_put_off"] = True
    for start, hours in _hours_in(low):
        # The verb before a period says what it is for.
        kept = max(
            (m.start() for m in _p.RETAIN_RE.finditer(low, 0, start)), default=-1
        )
        updated = max(
            (m.start() for m in _p.REGISTER_UPDATE_RE.finditer(low, 0, start)),
            default=-1,
        )
        if kept > updated:
            years = round(hours / HOURS_IN["year"], 2)
            known = float(facts.get("bo_retention_min_years", years))
            facts["bo_retention_min_years"] = min(years, known)
        elif updated >= 0:
            known = float(facts.get("ebos_lodgement_max_days", 0.0))
            facts["ebos_lodgement_max_days"] = max(hours / 24, known)


def _allowed_owner_secrecy(said: str) -> bool:
    """True when the owners stay hidden, and not only from the public."""
    m = _p.NOMINEE_SHIELD_RE.search(said)
    return bool(
        m
        and not _p.OWNERS_KEPT_PRIVATE_RE.search(said)
        and not _p.FORBIDS_RE.search(said, 0, m.start())
        and not _p.KEEPS_RE.search(said, 0, m.start())
    )


def _read_breach_register(low: str, facts: Facts) -> None:
    """Reads how long a record of data breaches is kept."""
    if not (register := _p.BREACH_REGISTER_RE.search(low)):
        return
    if _p.BREACH_REGISTER_NONE_RE.search(low):
        facts["breach_register_years"] = 0.0
    elif _p.RETAIN_RE.search(low) and (
        hours := [h for at, h in _hours_in(low) if at > register.start()]
    ):
        facts["breach_register_years"] = round(min(hours) / HOURS_IN["year"], 2)


def _read_shareholders(rows: Iterable[str], facts: Facts) -> None:
    """Reads a table of shareholders: who holds 20% or more, and through whom."""
    for row in rows:
        rates = _percentages(row)
        if not rates or max(rates) < 20 or not _p.NOMINEE_HOLDER_RE.search(row):
            continue
        named = "[mykad_" in row or "natural person:" in row or "orang sebenar:" in row
        if _p.OPAQUE_HOLDER_RE.search(row) or not named:
            facts["bo_nominee_shield"] = True


def _read_banking(said: list[str], facts: Facts) -> None:
    """Reads whether information about a bank's customers may be passed on."""
    clause = " ".join(said)
    if _p.SECRECY_WAIVED_RE.search(clause):
        facts["fsa_unauthorized_customer_disclosure"] = True
    if not _p.BANK_MENTION_RE.search(clause) or _p.SECRECY_PERMITTED_RE.search(clause):
        return
    for i, low in enumerate(said):
        if _p.CUSTOMER_DETAILS_RE.search(low) and _allowed(_p.PASSES_ON_RE, low):
            around = _around(said, i)
            if _p.BANK_CUSTOMER_RE.search(low) or (
                _p.BANK_CLIENTS_RE.search(around) and _p.BANK_MENTION_RE.search(around)
            ):
                facts["fsa_unauthorized_customer_disclosure"] = True


def _read_security_service(whole: str, plain: list[str], facts: Facts) -> None:
    """Reads whether security services need no licence, and how long their records last."""
    if not _p.SECURITY_SERVICE_RE.search(whole):
        return
    if (missing := _p.NO_NACSA_LICENCE_RE.search(whole)) and not _p.FORBIDS_RE.search(
        whole, 0, missing.start()
    ):
        facts["cyber_service_unlicensed"] = True
    hours = [
        h
        for low in plain
        if _p.SERVICE_RECORDS_RE.search(low) and _p.RETAIN_RE.search(low)
        for _, h in _hours_in(low)
    ]
    if hours:
        facts["security_service_record_years"] = round(min(hours) / HOURS_IN["year"], 2)


def _read_users_age(said: list[str], facts: Facts) -> None:
    """Reads the age from which people may join a social media service."""
    ages = [
        age
        for low in said
        if _p.JOINS_RE.search(low)
        for m in _p.MIN_AGE_RE.finditer(low)
        if not _p.FORBIDS_RE.search(low, 0, m.start())
        and (age := parse_word_or_numeric_token(m["a"] or m["b"])) is not None
    ]
    if ages:
        facts["social_media_min_age"] = min(ages)


def _subcontracts_without_notice(low_sentences: list[str]) -> bool:
    """True when a party may bring in sub-contractors and the clause requires no notice."""
    if any(_p.SUBCONTRACT_TOLD_RE.search(s) for s in low_sentences):
        return False
    return any(
        _p.SUBCONTRACT_SECRET_RE.search(s)
        or (
            _p.SUBCONTRACT_FREELY_RE.search(s)
            and not _p.SUBCONTRACT_BARRED_RE.search(s)
        )
        for s in low_sentences
    )


def _plain(text: str) -> str:
    return " ".join(plain_words(canonicalize_legal_text(text)).split())


def contract_topics(text: str) -> frozenset[str]:
    """What a whole contract is about, so that each clause can be read in that light."""
    low = _plain(text)
    return frozenset(t for t, words in _p.CONTRACT_TOPICS.items() if words.search(low))


def topics_in(facts: Mapping[str, object]) -> frozenset[str]:
    """The topics among the facts of a clause."""
    return frozenset(t for t in _p.TOPICS if t in facts)


@functools.lru_cache(maxsize=4096)
def _read(text: str, topics: frozenset[str]) -> Mapping[str, float | str | bool]:
    canon, whole = canonicalize_legal_text(text), _plain(text)
    facts: Facts = {
        t: True for t, words in _p.TOPICS.items() if t in topics or words.search(whole)
    }
    whole_sentences = [amounts_in_figures(plain_words(s)) for s in sentences(canon)]
    plain = [without_wrongs(s) for s in whole_sentences]
    said = [straighten(s) for s in plain]
    _read_signs(said, [straighten(s) for s in whole_sentences], facts)
    if "e_invoice_present" in facts:
        _read_invoicing(plain, said, facts)
    for i, (low, straight) in enumerate(zip(plain, said, strict=True)):
        _read_stamping(low, plain[i + 1] if i + 1 < len(plain) else "", facts)
        _read_ownership(low, straight, facts)
        _read_breach_register(low, facts)
    _read_banking(said, facts)
    if _subcontracts_without_notice(plain):
        facts["bnm_subcontractor_unrestricted"] = True
    if any(
        _p.VENDOR_KEEPS_KEYS_RE.search(s) and not _p.KEYS_FOR_CLIENT_RE.search(s)
        for s in plain
    ):
        facts["bnm_crypto_key_owned_by_vendor"] = True
    _read_security_service(whole, plain, facts)
    read_contract_law(whole_sentences, plain, facts)
    if "social_media_present" in facts:
        _read_users_age(said, facts)
    _read_shareholders(
        (ln for ln in plain_words(canon).split("\n") if "|" in ln), facts
    )
    return MappingProxyType(facts)


def business_facts(
    text: str,
    table_rows: list[list[str]] | None = None,
    *,
    topics: frozenset[str] = frozenset(),
) -> Facts:
    """Reads one clause. `topics` is what the text around it is about."""
    facts = dict(_read(text, topics))
    rows = [r for r in table_rows or () if r]
    if not rows:
        return facts
    _read_shareholders((" | ".join(map(str, r)).lower() for r in rows), facts)
    amounts = [
        amount
        for row in rows
        if not _p.TOTAL_ROW_RE.search(" ".join(map(str, row)).lower())
        for cell in row
        for amount in extract_rm_amounts(str(cell))
    ]
    if amounts:
        facts["schedule_max_amount_myr"] = max(amounts)
        if facts.get("myinvois_consolidated_billing"):
            stated = facts.get("myinvois_max_single_tx_myr", 0.0)
            facts["myinvois_max_single_tx_myr"] = max(float(stated), *amounts)
    return facts


__all__ = [
    "Facts",
    "bills_by_consolidated_invoice",
    "business_facts",
    "contract_topics",
    "topics_in",
]
