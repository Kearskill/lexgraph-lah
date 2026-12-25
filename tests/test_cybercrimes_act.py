"""The Computer Crimes Act 1997 applies until the Cybercrimes Act 2026 [Act 889] starts."""

from __future__ import annotations

from datetime import date

import pytest

from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.config import Settings, settings
from lexgraph_lah.graph.cybercrimes_statutes import seed_cybercrimes_act
from lexgraph_lah.graph.deontic_solver import (
    DeonticEnvelopeResolver,
    normalize_regimes,
)
from lexgraph_lah.graph.horizon_sweep import sweep_contract_horizon
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.ingestion.business_facts import business_facts, contract_topics
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.schemas.domain import ClauseAudit, RiskSeverity

_BOTH = ["ACT_563", "ACT_889"]
_TODAY, _START = date(2026, 12, 25), date(2027, 3, 1)
_SHARED_LOGIN = (
    "Clause 6 Access: Vendor personnel may delegate and share MyDigital ID credentials."
)


def _started() -> TemporalGraphStore:
    store = get_default_temporal_store()
    seed_cybercrimes_act(store, starts=_START)
    return store


def _audit(
    text: str, as_of: date, store: TemporalGraphStore, laws: list[str]
) -> list[ClauseAudit]:
    ast_graph, _ = build_contract_ast(document_id="CYBER", raw_text=text)
    envelope = DeonticEnvelopeResolver(store).resolve(regimes=laws, as_of_date=as_of)
    return evaluate_fiscal_aige_clauses(
        ast_graph=ast_graph, envelope=envelope, as_of_date=as_of, store=store
    )


def test_a_shared_login_breaks_the_act_in_force_and_is_reported_once() -> None:
    (found,) = _audit(_SHARED_LOGIN, _TODAY, get_default_temporal_store(), _BOTH)
    assert found.severity == RiskSeverity.HIGH
    assert found.violated_statute_ids == ["ACT-563-SEC-6-V1"]
    assert not found.is_pre_commencement_advisory


def test_act_889_alone_gives_a_notice_without_a_start_date() -> None:
    store = get_default_temporal_store()
    (found,) = _audit(_SHARED_LOGIN, _TODAY, store, ["ACT_889"])
    assert found.severity == RiskSeverity.MEDIUM
    assert found.is_pre_commencement_advisory
    assert "was published on 11 December 2026 and has no start date yet" in (
        found.rationale
    )
    # However late it is, nobody claims that it has started.
    (later,) = _audit(_SHARED_LOGIN, date(2035, 1, 1), store, _BOTH)
    assert later.violated_statute_ids == ["ACT-563-SEC-6-V1"]


def test_act_889_takes_over_on_the_day_it_starts() -> None:
    store = _started()
    before = date.fromordinal(_START.toordinal() - 1)
    (last,) = _audit(_SHARED_LOGIN, before, store, _BOTH)
    (first,) = _audit(_SHARED_LOGIN, _START, store, _BOTH)
    assert last.violated_statute_ids == ["ACT-563-SEC-6-V1"]
    assert first.violated_statute_ids == ["ACT-889-SEC-21-V1"]
    assert not first.is_pre_commencement_advisory
    active = {n.node_id for n in store.query_point_in_time(as_of_date=_START)}
    assert not {"ACT-563-SEC-3-V1", "ACT-563-SEC-6-V1"} & active


def test_the_horizon_sweep_shows_the_start_only_when_it_is_known() -> None:
    def days(store: TemporalGraphStore) -> set[date]:
        report = sweep_contract_horizon(
            document_id="CYBER",
            raw_text=_SHARED_LOGIN,
            start_date=date(2026, 12, 1),
            end_date=date(2027, 5, 1),
            regimes=_BOTH,
            store=store,
        )
        return set(report.evaluated_cutover_dates)

    assert _START not in days(get_default_temporal_store())
    assert _START in days(_started())


def test_the_start_date_is_a_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACT_889_COMMENCEMENT_DATE", "")
    assert Settings().act_889_commencement_date is None
    monkeypatch.setenv("ACT_889_COMMENCEMENT_DATE", "2027-03-01")
    assert Settings().act_889_commencement_date == _START
    monkeypatch.setenv("ACT_889_COMMENCEMENT_DATE", "soon")
    with pytest.raises(ValueError, match="act_889_commencement_date"):
        Settings()

    monkeypatch.setattr(settings, "act_889_commencement_date", _START)
    store = get_default_temporal_store()
    seed_cybercrimes_act(store)
    node = store.nodes["ACT-889-SEC-21-V1"]
    assert node.effective_from == _START
    assert "not yet in force" not in node.text


@pytest.mark.parametrize(
    "name", ["Cybercrimes Bill 2026", "CYBERCRIMES_BILL_2026", "Act 889", "Akta 889"]
)
def test_the_old_names_still_work(name: str) -> None:
    assert normalize_regimes([name]) == ["ACT_889"]


@pytest.mark.parametrize(
    "harmless",
    [
        "The Customer shall give the Vendor the passwords it needs for the Customer's servers.",
        "The Customer may share its login details with its Authorised Users.",
        "Licensee shall not: (a) copy the Software; (b) circumvent any access control; or (c) share passwords with others.",
        "The Vendor shall tell the Customer of any unauthorised access to its systems within 24 hours.",
        "The Vendor may bypass access controls during a penetration test within the agreed scope.",
        "The Landlord may enter the Premises to inspect the electrical systems without prior consent.",
        "On termination the Vendor shall immediately destroy all copies of the Customer's data.",
        "The Vendor shall not disclose any records to the authorities unless the law requires it.",
        "Users must be at least 18 years old to buy goods in the shop.",
    ],
)
def test_ordinary_clauses_are_left_alone(harmless: str) -> None:
    laws = [*_BOTH, "ACT_854", "ACT_866"]
    assert _audit(harmless, _TODAY, get_default_temporal_store(), laws) == []


# what to look for | wording that allows it | wording that forbids it or means something else
_WORDINGS = """
access_without_authority | During any dispute the Contractor is entitled to log in to the Customer's servers without the Customer's knowledge. | Affiliate is prohibited from (a) installing spyware on another person's computer, or (b) causing it to be installed.
access_without_authority | Vendor may leave a back door in the software so that it can switch the system off if invoices go unpaid. | The Vendor shall prevent anyone from bypassing the access controls of the servers.
password_passed_on | To save licence fees, up to five team members may share one login. | The Vendor will transfer the administrator credentials to the Customer on termination.
password_passed_on | Reseller may pass the administrator password to any third party it chooses. | The Customer is responsible for all acts of anyone with whom its users share their passwords.
evidence_destroyed | Once an intrusion is discovered, the Provider will wipe the access logs of the affected servers. | Nobody may delete logs after an incident.
harmful_content_ignored | The Platform offers no way to report harmful content on its social network. | If an insurance carrier does not provide us with a commission detail report, we withhold the commission earned from social media advertising.
harmful_content_ignored | The social media Platform has no duty to review complaints from users about abusive posts. | The Supplier is not obliged to respond to complaints about prices posted on social media by third parties.
age_not_checked | The social media Platform relies on users ticking a box to confirm their age. | The Agency shall not ask influencers on social media about their age.
""".strip().splitlines()


@pytest.mark.parametrize("row", _WORDINGS)
def test_cyber_checks_tell_a_wrong_from_a_safeguard(row: str) -> None:
    metric, wrong, harmless = (part.strip() for part in row.split(" | "))
    assert business_facts(wrong, topics=contract_topics(wrong)).get(metric)
    assert not business_facts(harmless, topics=contract_topics(harmless)).get(metric)
