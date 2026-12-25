"""Clauses about working hours, competing, going to court and agreed damages, in many wordings."""

from __future__ import annotations

from datetime import date

import pytest

from lexgraph_lah.compliance.clause_rules import RULES
from lexgraph_lah.compliance.fiscal_aige_scanner import ClauseText, business_breaches
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.contract_ast import extract_clause_metrics

_LABOUR_AND_CONTRACT_LAW = {"ACT_136", "ACT_265", "SABAH_CAP67", "SARAWAK_CAP76"}
_TODAY = date(2026, 12, 25)

# rule | a clause that breaks it
_HARMFUL = """
ACT265-WEEKLY-HOURS | The Employee's working hours are 9.00 a.m. to 6.00 p.m., fifty (50) hours per week, Monday to Saturday.
ACT265-WEEKLY-HOURS | You shall work a 48-hour week without overtime pay.
ACT265-WEEKLY-HOURS | Weekly working hours shall be 60 hours.
ACT265-WEEKLY-HOURS | The Guard shall work twelve (12) hours per day, six (6) days per week.
ACT265-WEEKLY-HOURS | Staff may be required to work up to 72 hours each week as normal hours.
ACT265-WEEKLY-HOURS | Pekerja dikehendaki bekerja sebanyak lapan puluh empat (84) jam seminggu.
ACT265-WEEKLY-HOURS | Waktu kerja biasa pengawal ialah 12 jam sehari, 6 hari seminggu.
ACT136-RESTRAINT | The Employee undertakes not to engage in any business that competes with the Company for 12 months after leaving.
ACT136-RESTRAINT | During the term and for one year thereafter, the Distributor shall not sell or distribute any competing products in Malaysia.
ACT136-RESTRAINT | Upon expiry of this Agreement, the Franchisee may not operate a similar business within 10 km of the Outlet for two years.
ACT136-RESTRAINT | The Consultant shall not, for a period of 24 months from the termination of this Agreement, accept employment with any competitor without the Company's written consent.
ACT136-RESTRAINT | The Employee agrees not to compete with the Employer after the employment ends.
ACT136-RESTRAINT | Pekerja tidak boleh menjalankan perniagaan yang serupa dalam masa 24 bulan selepas berhenti kerja.
ACT136-RESTRAINT | Pekerja bersetuju untuk tidak bersaing dengan Syarikat selama setahun selepas penamatan pekerjaan.
ACT136-RESTRAINT | For two years following the end of the Term, neither party may set up or own a business that competes with the other.
ACT136-RESTRAINT | The Agent is prohibited from working for any rival of the Principal for six months after this Agreement ends.
ACT136-NO-COURT | The Customer irrevocably waives all rights to sue the Provider.
ACT136-NO-COURT | Neither party shall commence any court proceedings in connection with this Agreement.
ACT136-NO-COURT | The Contractor shall have no right to take legal action against the Employer.
ACT136-NO-COURT | The Architect's decision is final and shall not be challenged in any court.
ACT136-NO-COURT | The Tenant agrees not to bring any suit against the Landlord for any reason.
ACT136-NO-COURT | Pelanggan tidak boleh mengambil sebarang tindakan undang-undang terhadap Penyedia.
ACT136-NO-COURT | Keputusan Syarikat adalah muktamad dan tidak boleh dicabar di mana-mana mahkamah.
ACT136-TIME-TO-SUE | No action arising out of this Agreement may be brought by either party more than one (1) year after the cause of action has arisen.
ACT136-TIME-TO-SUE | Any claim must be commenced within ninety (90) days of the event giving rise to it.
ACT136-TIME-TO-SUE | The Buyer may not bring a suit against the Seller later than 6 months after delivery.
ACT136-TIME-TO-SUE | Any claim is barred unless legal action is commenced within 12 months.
ACT136-TIME-TO-SUE | Sebarang tuntutan hendaklah dibawa dalam tempoh satu tahun dari tarikh pelanggaran.
ACT136-TIME-TO-SUE | Each party shall commence any legal action within two years after the breach.
ACT136-AGREED-DAMAGES | The Contractor waives any right to contend that the liquidated damages are a penalty.
ACT136-AGREED-DAMAGES | The LAD is payable in full even if it exceeds the actual loss.
ACT136-AGREED-DAMAGES | The Supplier shall not argue in any proceedings that the agreed sum is unreasonable.
ACT136-AGREED-DAMAGES | The early termination fee is due whether or not it is reasonable, and the Customer shall not contest its amount.
ACT136-AGREED-DAMAGES | Kontraktor tidak boleh mendakwa bahawa ganti rugi yang ditetapkan adalah tidak munasabah.
ACT136-AGREED-DAMAGES | The Tenant waives any defence that the agreed compensation is a penalty under section 75 of the Contracts Act.
""".strip().splitlines()

# rule | a clause that does not break it, although it speaks of the same thing
_HARMLESS = """
ACT265-WEEKLY-HOURS | The Employee shall work 40 hours a week. Overtime shall not exceed 60 hours per week in total.
ACT265-WEEKLY-HOURS | The help desk is staffed 168 hours a week.
ACT265-WEEKLY-HOURS | Employees shall not work more than 45 hours per week.
ACT265-WEEKLY-HOURS | The Employee shall not work more than 60 hours per week, including overtime.
ACT265-WEEKLY-HOURS | The Supplier shall make its support staff available 100 hours per week.
ACT265-WEEKLY-HOURS | The average working time of shift workers shall not exceed 45 hours a week over three weeks, although they may work 56 hours in one week.
ACT265-WEEKLY-HOURS | The Employee is entitled to 48 hours of paid leave after each week of night shifts.
ACT265-WEEKLY-HOURS | Pekerja hendaklah bekerja 8 jam sehari, 5 hari seminggu.
ACT265-WEEKLY-HOURS | The Consultant shall devote at least 50 hours per week to the Services.
ACT265-WEEKLY-HOURS | The machine shall run 60 hours per week with two employees.
ACT136-RESTRAINT | After termination, the Employee shall not use the Company's confidential information to compete with it.
ACT136-RESTRAINT | During the Term, the Distributor shall not sell competing products.
ACT136-RESTRAINT | After termination, the Employee is free to work for any competitor.
ACT136-RESTRAINT | For three years after completion of the sale of the business, the Seller shall not carry on any competing business within Selangor.
ACT136-RESTRAINT | For 12 months after termination, neither party shall solicit the other party's employees.
ACT136-RESTRAINT | Nothing in this Agreement prevents the Consultant from working for a competitor after it ends.
ACT136-RESTRAINT | Upon termination, the Licensee shall not use any trade mark that is similar to the Marks.
ACT136-RESTRAINT | The retiring partner shall not carry on a competing practice in Kuala Lumpur for two years after leaving the partnership.
ACT136-RESTRAINT | The Supplier shall not be prevented from providing similar services to others after this Agreement ends.
ACT136-RESTRAINT | Selepas penamatan, Pekerja bebas bekerja dengan mana-mana pesaing.
ACT136-NO-COURT | Any dispute shall be settled by arbitration, and neither party shall commence court proceedings.
ACT136-NO-COURT | Neither party shall commence court proceedings until the parties have tried mediation for 30 days.
ACT136-NO-COURT | The Licensor shall not be obliged to bring any legal action against infringers.
ACT136-NO-COURT | Each party waives any objection to the venue of any legal proceedings in Kuala Lumpur.
ACT136-NO-COURT | The courts of Malaysia have exclusive jurisdiction and no party shall bring proceedings in any other court.
ACT136-NO-COURT | Each party waives its right to a jury trial in any litigation.
ACT136-NO-COURT | Nothing in this clause stops a party from bringing legal proceedings.
ACT136-NO-COURT | The Supplier shall notify the Customer of any legal proceedings that it brings.
ACT136-NO-COURT | Pihak-pihak boleh membawa pertikaian ke mahkamah di Malaysia.
ACT136-NO-COURT | The Supplier shall not refer to the Customer in any legal proceedings with third parties.
ACT136-TIME-TO-SUE | The Buyer shall notify the Seller of any defect within 7 days of delivery.
ACT136-TIME-TO-SUE | No action may be brought after the period in the Limitation Act 1953.
ACT136-TIME-TO-SUE | Any claim must be commenced within six years after the cause of action arose.
ACT136-TIME-TO-SUE | The arbitration must be commenced within one year after the dispute arose.
ACT136-TIME-TO-SUE | Claims for expenses must be submitted within 30 days.
ACT136-TIME-TO-SUE | Insurance claims must be filed within 14 days of the accident.
ACT136-TIME-TO-SUE | Works shall be commenced within 30 days of the order.
ACT136-AGREED-DAMAGES | The parties agree that the liquidated damages are reasonable and not a penalty.
ACT136-AGREED-DAMAGES | Liquidated damages are payable whether or not actual loss is proved, up to a reasonable amount.
ACT136-AGREED-DAMAGES | The Contractor may dispute the amount of the liquidated damages within 14 days.
ACT136-AGREED-DAMAGES | Penalties imposed by the authorities are payable by the party at fault.
ACT136-AGREED-DAMAGES | The Supplier shall not claim any amount of penalty from the Customer.
ACT136-AGREED-DAMAGES | Ganti rugi yang dipersetujui tidak melebihi pampasan yang munasabah.
ACT136-RESTRAINT | No failure to act shall thereafter be construed as a waiver of a later default of a similar nature.
ACT136-RESTRAINT | After termination, the Licensee shall not sell any item under a name or logo similar to the Marks.
ACT136-TIME-TO-SUE | If proceedings for infringement must be commenced within 90 days, the Licensor shall tell the Licensee.
""".strip().splitlines()


def _rules_broken(text: str, as_of: date = _TODAY) -> list[str]:
    clause = ClauseText("SEC-1", text, extract_clause_metrics(text))
    store = get_default_temporal_store()
    found = business_breaches([clause], _LABOUR_AND_CONTRACT_LAW, as_of, store)
    return [rule_id for rule_id, _ in found]


@pytest.mark.parametrize("row", _HARMFUL)
def test_a_harmful_clause_is_found_once_under_its_own_rule(row: str) -> None:
    rule_id, text = row.split(" | ", 1)
    assert _rules_broken(text) == [rule_id]


@pytest.mark.parametrize("row", _HARMLESS)
def test_an_ordinary_clause_is_left_alone(row: str) -> None:
    assert _rules_broken(row.split(" | ", 1)[1]) == []


def test_the_limit_of_45_hours_starts_later_in_sabah_and_sarawak() -> None:
    text = "The normal hours of work of each employee are 48 hours a week."
    clause = ClauseText("SEC-1", text, extract_clause_metrics(text))
    store = get_default_temporal_store()
    for law, first_day in (
        ("ACT_265", date(2023, 1, 1)),
        ("SABAH_CAP67", date(2025, 5, 1)),
        ("SARAWAK_CAP76", date(2025, 5, 1)),
    ):
        day_before = date.fromordinal(first_day.toordinal() - 1)
        assert not list(business_breaches([clause], {law}, day_before, store)), law
        assert list(business_breaches([clause], {law}, first_day, store)), law


def test_every_rule_here_belongs_to_a_law_of_its_own() -> None:
    laws = {r.rule_id: r.law for r in RULES}
    for row in (*_HARMFUL, *_HARMLESS):
        assert laws[row.split(" | ", 1)[0]] in _LABOUR_AND_CONTRACT_LAW
