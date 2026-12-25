"""Checks the clauses of a contract against the business laws in `clause_rules`.

Every clause that breaks a rule gets a finding of its own. Good practice is added as
advice, once for each contract, and never counts as a breach.
"""

from __future__ import annotations

from collections.abc import Collection, Iterator, Mapping, Sequence
from datetime import date
from typing import TYPE_CHECKING, NamedTuple

from lexgraph_lah.compliance.clause_edits import addition, edits_where
from lexgraph_lah.compliance.clause_rules import (
    AI_ADVICE,
    CORRUPTION_ADVICE,
    CORRUPTION_COVER,
    OWNERSHIP_ADVICE,
    RULES,
    STAMP_ADVICE,
    Advice,
    ClauseRule,
    Facts,
)
from lexgraph_lah.compliance.limits import einvoice_exemption
from lexgraph_lah.core.rules import limit_headroom, span_ids_for
from lexgraph_lah.ingestion.business_facts import business_facts, topics_in
from lexgraph_lah.ingestion.text_canonicalizer import in_language_of
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.schemas.citation import full_citation

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

# A text this long, or with this many clauses, is a whole agreement and not an extract.
_AGREEMENT_CLAUSES, _AGREEMENT_CHARS = 6, 4000


class ClauseText(NamedTuple):
    """A clause and what it says (`extract_clause_metrics`)."""

    clause_id: str
    text: str
    extracted_metrics: Mapping[str, float | str | bool]


_Clause = ClauseText | _d.ContractClauseNode


def _day(day: date) -> str:
    return f"{day.day} {day:%B %Y}"


def _not_yet_in_force(
    rule: ClauseRule, store: TemporalGraphStore, as_of: date
) -> tuple[list[str], str] | None:
    """The provisions behind a rule that are published but have not started, and a note."""
    nodes = [store.nodes[i] for i in rule.rests_on if i in store.nodes]
    pending = [n for n in nodes if n.is_gazetted_pending_on(as_of)]
    if not pending or not (published := pending[0].gazette_date):
        return None
    law = pending[0]
    starts = law.effective_from or law.valid_from
    when = (
        "has no start date yet" if starts == date.max else f"starts on {_day(starts)}"
    )
    name = full_citation(law.act_name, law.act_number, law.section_code)
    note = f"Not in force yet: {name} was published on {_day(published)} and {when}. "
    return [n.node_id for n in pending], note


class _Checker:
    """Checks one contract on one date."""

    def __init__(
        self, clauses: Sequence[_Clause], as_of: date, store: TemporalGraphStore
    ) -> None:
        self.as_of, self.store = as_of, store
        self.clauses = clauses
        # What a clause means also depends on the date and on the payment schedules.
        self.around: dict[str, float | str | bool] = {}
        if exemption := einvoice_exemption(as_of, store):
            self.around["einvoice_exemption_limit_myr"] = float(exemption.amount)
        amounts = [
            float(amount)
            for c in self.clauses
            if (amount := c.extracted_metrics.get("schedule_max_amount_myr"))
        ]
        if amounts:
            self.around["myinvois_max_single_tx_myr"] = max(amounts)

    def facts(self, clause: _Clause) -> Facts:
        return Facts(self.around | dict(clause.extracted_metrics))

    def breaches(
        self, laws: Collection[str]
    ) -> Iterator[tuple[ClauseRule, _d.ClauseAudit]]:
        """Every rule that a clause breaks, clause by clause.

        An Act that will replace another repeats its rules. While the old one is in force,
        the notice about the new one would say the same thing twice.
        """
        for clause in self.clauses:
            told: set[str] = set()
            for rule in RULES:
                if (
                    rule.law in laws
                    and rule.title not in told
                    and (finding := self.judge(rule, clause))
                ):
                    told.add(rule.title)
                    yield rule, finding

    def judge(self, rule: ClauseRule, clause: _Clause) -> _d.ClauseAudit | None:
        """The finding for a clause under a rule, if the clause breaks it."""
        facts = self.facts(clause)
        if not rule.when(facts):
            return None
        severity, note = rule.severity, ""
        in_force = [
            i
            for i in self.store.in_force(rule.rests_on, self.as_of)
            if i in rule.rests_on or not rule.from_this_version
        ]
        if in_force:
            cites = [*in_force, *self.store.in_force(rule.see_also, self.as_of)]
            if rule.worse_from and self.as_of >= rule.worse_from[0]:
                severity = rule.worse_from[1]
        elif pending := _not_yet_in_force(rule, self.store, self.as_of):
            cites, note = pending
            severity = _d.RiskSeverity.MEDIUM
        else:
            return None
        why = rule.why.format(**facts)
        if rule.depends_on and not facts.says(rule.depends_on[0]):
            severity = _d.RiskSeverity.MEDIUM
            why = f"{rule.depends_on[1]} {why}"
        topics = topics_in(facts)

        def causes(sentence: str) -> bool:
            said = business_facts(sentence, topics=topics)
            return rule.when(Facts(self.around | said))

        wording = in_language_of(clause.text, rule.wording)
        return self._finding(
            clause,
            title=rule.title,
            severity=severity,
            why=note + why,
            wording=wording,
            edits=edits_where(clause.text, causes, wording, rule.title),
            cites=cites,
            deontic_modality="PRE_COMMENCEMENT_ADVISORY" if note else rule.modality,
            is_pre_commencement_advisory=bool(note),
            concession_headroom=limit_headroom(*rule.limit, facts.number(rule.limit[0]))
            if rule.limit
            else None,
        )

    def advise(
        self,
        advice: Advice,
        clause: _Clause,
        *,
        gap: str = "",
        wording: str = "",
    ) -> _d.ClauseAudit | None:
        """Advice placed below a clause, if what it cites is in force."""
        if not (cites := self.store.in_force(advice.cites, self.as_of)):
            return None
        wording = in_language_of(clause.text, wording or advice.wording)
        return self._finding(
            clause,
            title=advice.title,
            severity=_d.RiskSeverity.LOW,
            why=advice.why.format(gap=gap),
            wording=wording,
            edits=[addition(clause.text, wording, advice.title)],
            cites=cites,
            deontic_modality="VOLUNTARY_GUIDELINE",
            is_voluntary_guideline=True,
        )

    def _finding(
        self,
        clause: _Clause,
        *,
        title: str,
        severity: _d.RiskSeverity,
        why: str,
        wording: str,
        edits: list[_d.ClauseEdit],
        cites: list[str],
        deontic_modality: str,
        is_pre_commencement_advisory: bool = False,
        is_voluntary_guideline: bool = False,
        concession_headroom: dict[str, object] | None = None,
    ) -> _d.ClauseAudit:
        return _d.ClauseAudit(
            clause_id=clause.clause_id,
            category=title,
            exact_quote=clause.text,
            severity=severity,
            rationale=why,
            recommended_redline=wording,
            edits=edits,
            violated_statute_ids=cites,
            source_span_ids=span_ids_for(self.store, cites),
            deontic_modality=deontic_modality,  # type: ignore[arg-type]
            is_pre_commencement_advisory=is_pre_commencement_advisory,
            is_voluntary_guideline=is_voluntary_guideline,
            concession_headroom=concession_headroom,
        )

    # --- Good practice ---------------------------------------------------------------

    def _with(self, fact: str) -> list[_Clause]:
        return [c for c in self.clauses if c.extracted_metrics.get(fact) is True]

    def _is_whole_agreement(self) -> bool:
        # 5.1 to 5.6 are one clause of an agreement, not six.
        numbers = {c.clause_id.partition(".")[0] for c in self.clauses}
        return (
            len(numbers) >= _AGREEMENT_CLAUSES
            or sum(len(c.text) for c in self.clauses) >= _AGREEMENT_CHARS
        )

    def on_corruption(self) -> _d.ClauseAudit | None:
        """Names what the anti-corruption terms leave out, or that there are none."""
        about = self._with("abac_context_present")
        if self._with("macc_s17a_exclusion_or_waiver"):
            return None
        if not about:
            if not self._is_whole_agreement():
                return None
            gap = "the agreement has no anti-corruption clause."
            return self.advise(CORRUPTION_ADVICE, self.clauses[-1], gap=gap)
        missing = [
            words
            for fact, words in CORRUPTION_COVER.items()
            if not any(c.extracted_metrics.get(fact) for c in about)
        ]
        if not missing:
            return None
        gap = f"the anti-corruption terms do not mention {'; '.join(m[0] for m in missing)}."
        wording = (
            f"{' '.join(m[1] for m in missing)} | BM: {' '.join(m[2] for m in missing)}"
        )
        return self.advise(CORRUPTION_ADVICE, about[-1], gap=gap, wording=wording)

    def on_stamping(self) -> _d.ClauseAudit | None:
        if self._with("stamp_duty_mentioned") or not self._is_whole_agreement():
            return None
        return self.advise(STAMP_ADVICE, self.clauses[-1])

    def on_ownership(self, doc_role: str | None) -> _d.ClauseAudit | None:
        papers = self._with("bo_relevant_instrument")
        if self._with("bo_context_present") or not (
            papers or (doc_role == "CORPORATE_GUARANTEE" and self.clauses)
        ):
            return None
        return self.advise(OWNERSHIP_ADVICE, self.clauses[-1])

    def on_ai(self) -> Iterator[_d.ClauseAudit | None]:
        for clause in self.clauses:
            facts = self.facts(clause)
            gaps = [
                words
                for fact, words in (
                    ("aige_hitl_omitted", "human oversight of the AI system"),
                    ("aige_audit_trail_omitted", "records of its decisions"),
                )
                if facts.says(fact)
            ]
            if gaps:
                yield self.advise(AI_ADVICE, clause, gap=" and ".join(gaps))


def business_breaches(
    clauses: Sequence[_Clause],
    laws: Collection[str],
    as_of_date: date,
    store: TemporalGraphStore,
) -> Iterator[tuple[str, _d.ClauseAudit]]:
    """The rules that these clauses break, each with its rule id. Gives no advice."""
    for rule, finding in _Checker(clauses, as_of_date, store).breaches(laws):
        yield rule.rule_id, finding


def evaluate_fiscal_aige_clauses(
    *,
    ast_graph: _d.ContractASTGraph,
    envelope: _d.CompositeDeonticEnvelope | None,
    as_of_date: date,
    store: TemporalGraphStore,
    doc_role: str | None = None,
) -> list[_d.ClauseAudit]:
    """Checks a contract against the business laws among the regimes of `envelope`."""
    laws = set(envelope.regimes_evaluated if envelope else ())
    if not ast_graph.clauses:
        return []
    checker = _Checker(ast_graph.clauses, as_of_date, store)
    found: list[_d.ClauseAudit | None] = [f for _, f in checker.breaches(laws)]
    if "ACT_694" in laws:
        found.append(checker.on_corruption())
    if "ACT_378" in laws:
        found.append(checker.on_stamping())
    if "ACT_777_BO" in laws:
        found.append(checker.on_ownership(doc_role))
    if "MOSTI_AIGE" in laws:
        found.extend(checker.on_ai())

    return [f for f in found if f]


__all__ = ["ClauseText", "business_breaches", "evaluate_fiscal_aige_clauses"]
