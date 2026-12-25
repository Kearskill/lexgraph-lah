"""What the reader takes from clauses on tax, work, credit, competition and ownership."""

from __future__ import annotations

import pytest

from lexgraph_lah.core.rules import extract_rm_amounts
from lexgraph_lah.ingestion import business_patterns
from lexgraph_lah.ingestion.business_facts import (
    bills_by_consolidated_invoice,
    business_facts,
)
from lexgraph_lah.ingestion.business_wording import (
    amounts_in_figures,
    straighten,
    without_wrongs,
)

# What must be read | clause. "-" means that nothing in the clause is a problem.
_CLAUSES = """
stamp_duty_excluded | This Agreement need not be stamped and neither party shall be responsible for stamp duty.
stamp_duty_excluded | The parties agree to waive stamping of this Agreement.
stamp_duty_excluded | Perjanjian ini tidak perlu disetemkan dan tiada pihak akan membayar duti setem.
- | Stamp duty on this Agreement shall be borne by the Purchaser and paid within 30 days of execution.
- | This Agreement shall not take effect until it has been duly stamped.
- | This employment contract is exempt from stamp duty as the monthly salary does not exceed RM3,000.
- | Duti setem atas Perjanjian ini hendaklah dibayar oleh Pembeli dalam tempoh 30 hari.
- | Neither party may rely on this Agreement in court before it is duly stamped.
stamp_duty_payment_days=60 | The Tenant shall attend to stamping of the tenancy agreement within 60 days of signing.
stamp_duty_payment_days=90 | Duti setem hendaklah dijelaskan dalam tempoh 3 bulan dari tarikh Perjanjian ini.
- | The Vendor pays the stamp duty and the Customer reimburses it within 60 days of the Vendor's invoice.
myinvois_consolidated_billing | Supplier may issue one consolidated e-invoice each month for all orders, including single orders of RM 15,000.
- | Consolidated e-invoices shall not be used for any transaction above RM10,000; each such transaction has its own e-invoice.
- | The Supplier sends a consolidated monthly statement of account of about RM45,000.
myinvois_cancellation_hours=120 | Buyer may reject a validated e-invoice within 120 hours of validation.
myinvois_unilateral_post72h_cancel | Supplier may cancel any e-invoice at any time, including after 72 hours.
- | After 72 hours, an e-invoice can only be corrected by a credit note, debit note or refund note.
myinvois_validation_omitted | Customer shall accept invoices without a UIN and Supplier need not submit them to MyInvois.
- | Customer is not obliged to pay any invoice without a validated e-invoice.
- | Supplier shall not deliver an invoice without a UIN.
myinvois_tin_refused | Buyer refuses to provide its TIN for the purposes of e-invoicing.
myinvois_tin_refused | Pembeli tidak akan memberikan TIN untuk e-Invois.
- | Each party shall provide its TIN and SST registration number so that e-invoices can be validated.
myinvois_self_billed_omitted | Customer shall not be required to issue self-billed e-invoices for services from the overseas Supplier.
- | Customer shall issue a self-billed e-invoice for services supplied from abroad.
myinvois_claimed_exemption_myr | As its annual turnover is below RM5,000,000, Supplier is exempt from issuing e-invoices.
gig_service_schedule_omitted | Riders are engaged without a written service agreement and are told their rates verbally only.
access_ended_without_process | The Platform may deactivate a gig worker's account at any time without notice or reasons.
access_ended_without_process | Platform boleh menyahaktifkan akaun pekerja gig pada bila-bila masa tanpa notis.
- | The Platform shall not deactivate a gig worker's account without prior written notice and a hearing.
- | Before ending a gig worker's access the Platform gives written notice, hears the worker and explains its decision in writing.
- | The Platform shall consult the gig worker before any change of the rates.
gig_rights_waiver | The rider waives any right to refer a dispute to the Gig Workers Tribunal.
gig_rights_waiver | Pekerja gig mengetepikan hak untuk merujuk pertikaian ke Tribunal Pekerja Gig.
- | Nothing in this Agreement waives the gig worker's right to go to the Gig Workers Tribunal.
gig_perkeso_omitted | The Platform will not deduct or remit PERKESO contributions for gig workers.
gig_perkeso_omitted | The driver is solely responsible for his own SOCSO contributions and the platform makes none.
- | The Platform shall deduct 1.25% of the gig worker's earnings and remit it to PERKESO.
gig_exclusivity | While registered with the Platform, the rider shall not work for any other platform.
- | The gig worker is free to work for other platforms at any time.
gig_penalty_deduction | The Platform may deduct a penalty of RM50 from the rider's earnings for each customer complaint.
contract_transfer_without_approval | The Contractor may assign or novate this government contract without the approval of the Ministry.
- | The Contractor shall not assign this government contract without the prior written approval of the controlling officer.
- | Kontraktor tidak boleh memindahkan kontrak kerajaan ini tanpa kelulusan bertulis.
public_sector_data_duty_disclaimed | The Contractor disclaims all duties under Act 864 for the public sector data it migrates.
- | The Contractor shall handle public sector data in compliance with Act 864 and its security requirements.
credit_rule_of_78 | On early settlement the rebate of interest is computed using the Rule of 78.
credit_rule_of_78 | Non-bank BNPL operator applies Rule-of-78 flat-rate interest calculation without SKP licensing under Consumer Credit Act 2025.
- | Interest is charged on the reducing balance and never by the Rule of 78.
- | The Rule of 78 shall not be used to compute the rebate.
- | Kaedah 78 tidak akan digunakan untuk mengira rebat.
credit_unlicensed | The Operator offers buy now pay later plans without a licence from SKP.
- | The Operator shall not offer buy now pay later plans without a licence from SKP.
insolvency_excluded_person | A foreign insolvency moratorium shall bind any licensed bank and individual guarantor in Malaysia.
- | A foreign stay under Act 877 shall not apply to individuals or licensed banks.
insolvency_creditor_protection_waived | The foreign representative may remove the assets without regard to local creditors, and local creditors waive the RM200,000 threshold.
macc_s17a_exclusion_or_waiver | The parties waive any liability under section 17A of the MACC Act.
- | Nothing in this Agreement excludes liability under section 17A of the MACC Act.
- | Vendor is not liable for data corruption caused by the Customer's systems.
competition_rpm_clause | The Distributor shall not resell the Products below RM1,500 per unit.
competition_rpm_clause | Pengedar tidak boleh menjual semula Produk pada harga lebih rendah daripada senarai harga Pembekal.
- | The recommended retail price is a suggestion only and the Distributor is free to set its own prices.
competition_market_sharing_clause | The competitors agree to divide customers between them by state.
- | The parties shall not divide markets or customers with any competitor.
- | The Distributor's territory is Selangor and Johor.
competition_bid_rigging_clause | The bidders shall coordinate their tender prices and submit cover bids.
- | The Supplier shall not take part in bid rigging, cover bidding or any exchange of tender prices.
- | The consortium members shall prepare and submit a joint bid for the project.
- | No employee shall engage in bid-rigging.
competition_unlawful_tying_exclusivity | Purchase of the software is conditional on buying unrelated maintenance services.
competition_mycc_gag_or_whistleblower_ban | The Dealer shall not report any pricing matter to MyCC or supply information to it.
- | Nothing in this clause prevents a party from reporting to MyCC.
- | The Company shall not penalise any employee who reports a matter to MyCC.
terms_varied_without_exit | The Provider may change the subscription fees at any time without notice.
- | The Provider may change the fees on 30 days' written notice and the consumer may terminate without penalty.
cpa_blanket_negligence_exclusion | The Provider excludes all liability to consumers for negligence.
cpa_blanket_negligence_exclusion | Penyedia tidak bertanggungjawab atas sebarang kecuaian terhadap pengguna.
- | The Provider is liable for loss caused by its negligence.
- | Nothing in these terms limits liability for negligence.
cpa_disproportionate_forfeiture | On cancellation the consumer forfeits the entire deposit even if the Provider is in breach.
- | On cancellation the consumer pays a fee of RM50 and the balance of the deposit is refunded.
bo_nominee_shield | The Shareholder holds through a nominee and need not disclose the natural person who is the beneficial owner.
bo_nominee_shield | Syarikat tidak perlu mendedahkan pemunya benefisial kepada pihak yang satu lagi.
- | Each party shall disclose its beneficial owners on request.
ebos_lodgement_max_days=30 | Changes to the register of beneficial owners shall be lodged with SSM within 30 days.
bo_retention_min_years=3 | Records of former beneficial owners are kept for 3 years.
- | The Company shall lodge changes to the register of beneficial owners within 14 days and keep records for 7 years.
fsa_unauthorized_customer_disclosure | Vendor may disclose bank customer account data and customer financial records to offshore third party sub-processors for analytics.
cyber_service_unlicensed | Vendor provides managed SOC monitoring without a NACSA licence.
- | Vendor shall not provide penetration testing without a NACSA licence.
bnm_subcontractor_unrestricted | Vendor may appoint sub-contractors without prior notice to the Bank.
""".strip().splitlines()

_LIMITS = {
    "stamp_duty_payment_days": lambda days: days > 30,
    "ebos_lodgement_max_days": lambda days: days > 14,
    "bo_retention_min_years": lambda years: years < 7,
    "myinvois_cancellation_hours": lambda hours: hours > 72,
}
# Facts that are not a problem by themselves.
_NEUTRAL = {
    sign.metric
    for sign in business_patterns.SIGNS
    if sign.metric.startswith("macc_") and "waiver" not in sign.metric
}
_PROBLEMS = {sign.metric for sign in business_patterns.SIGNS} - _NEUTRAL | {
    "bo_nominee_shield",
    "bo_disclosure_excluded",
    "bo_unilateral_exemption_claim",
    "bnm_subcontractor_unrestricted",
    "credit_unlicensed",
    "cyber_service_unlicensed",
    "fsa_unauthorized_customer_disclosure",
    "myinvois_consolidated_billing",
}


def _problems(clause: str) -> set[str]:
    facts = business_facts(clause)
    found = {fact for fact in facts if fact in _PROBLEMS}
    for fact, beyond in _LIMITS.items():
        if fact in facts and beyond(float(facts[fact])):
            found.add(fact)
    return found


@pytest.mark.parametrize("row", _CLAUSES)
def test_a_clause_says_what_it_says(row: str) -> None:
    want, clause = row.split(" | ", 1)
    if want == "-":
        assert _problems(clause) == set()
    elif "=" in want:
        fact, value = want.split("=")
        assert float(business_facts(clause)[fact]) == pytest.approx(float(value), abs=2)
    else:
        assert want in business_facts(clause)


@pytest.mark.parametrize(
    ("said", "same_as"),
    [
        ("the platform shall not refuse to give notice", "shall give notice"),
        ("neither the buyer nor the seller shall pay stamp duty", "shall not pay"),
        ("no invoice raised by the vendor will be validated", "will not be validated"),
        ("the supplier has no duty to issue an e-invoice", "need not issue"),
        ("it shall not assign the contract without consent", "may assign the contract"),
        ("penyedia tidak bertanggungjawab membayar duti setem", "tidak perlu membayar"),
    ],
)
def test_roundabout_wording_is_straightened(said: str, same_as: str) -> None:
    assert same_as in straighten(said)


def test_what_happens_after_a_wrong_is_not_a_permission() -> None:
    remedy = (
        "if the platform ends the rider's access without notice, the rider is entitled"
        " to be paid for the lost days"
    )
    assert "without notice" not in without_wrongs(remedy)
    assert _problems(f"The rider is a gig worker. {remedy.capitalize()}.") == set()


@pytest.mark.parametrize(
    ("words", "amount"),
    [
        ("RM1.5 million", 1_500_000),
        ("RM 2 juta", 2_000_000),
        ("RM250k", 250_000),
        ("RM 10,000.00", 10_000),
        ("MYR 3,000", 3_000),
    ],
)
def test_amounts_are_read_with_their_size(words: str, amount: float) -> None:
    assert extract_rm_amounts(f"The price is {words} for each year.") == [amount]


def test_amounts_in_words_are_read() -> None:
    assert extract_rm_amounts(
        amounts_in_figures("a sale of fifteen thousand ringgit")
    ) == [15_000]
    facts = business_facts(
        "Sales of fifteen thousand ringgit each go into the consolidated e-invoice."
    )
    assert facts["myinvois_max_single_tx_myr"] == 15_000


@pytest.mark.parametrize(
    "clause",
    [
        (
            "The rider does not have a written service schedule and permits deactivation of"
            " the gig worker's account without notice."
        ),
        (
            "This gig work agreement has no service schedule, and allows the platform to"
            " deactivate accounts without notice."
        ),
    ],
)
def test_a_not_ends_where_a_new_statement_starts(clause: str) -> None:
    facts = business_facts(clause)
    assert facts.get("gig_service_schedule_omitted") is True
    assert facts.get("access_ended_without_process") is True


@pytest.mark.parametrize(
    ("text", "consolidated"),
    [
        ("Fees of RM25,000 are billed by consolidated monthly e-invoice.", True),
        ("Consolidated e-invoices shall not be used for this contract.", False),
        ("Vendor sends a consolidated statement of account every month.", False),
        ("Vendor issues an e-invoice for each sale.", False),
    ],
)
def test_which_documents_bill_by_consolidated_invoice(
    text: str, consolidated: bool
) -> None:
    assert bills_by_consolidated_invoice(text) is consolidated
