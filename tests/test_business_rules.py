"""Every rule on business clauses: what breaks it, what does not, from which day, and the fix."""

from __future__ import annotations

from datetime import date

import pytest

from lexgraph_lah.compliance.clause_edits import apply
from lexgraph_lah.compliance.clause_rules import RULES, ClauseRule
from lexgraph_lah.compliance.fiscal_aige_scanner import (
    ClauseText,
    business_breaches,
    evaluate_fiscal_aige_clauses,
)
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.ingestion.contract_ast import (
    build_contract_ast,
    extract_clause_metrics,
)
from lexgraph_lah.schemas.domain import ClauseAudit, RiskSeverity

_BY_ID = {rule.rule_id: rule for rule in RULES}
_TODAY = date(2027, 6, 1)  # every law here with a known start has started

# rule | a clause that breaks it | a clause that does not
_EXAMPLES = """
ACT709-BREACH-REGISTER | The Data Controller keeps its register of personal data breaches for one year. | The Data Controller keeps its register of personal data breaches for three years.
ACT378-UNSTAMPED | This Agreement need not be stamped and neither party shall pay any stamp duty. | The Buyer shall pay the stamp duty on this Agreement.
ACT378-LATE | The Tenant shall have this Agreement stamped within 60 days of signing. | The Tenant shall have this Agreement stamped within 14 days of signing.
ACT378-FOREIGN-BUYER | The foreign purchaser shall pay stamp duty of 4% on the transfer of the residential property. | The foreign purchaser shall pay stamp duty of 8% on the transfer of the residential property.
ACT378-WAGE-LIMIT | Employment contracts are exempt from stamp duty only where the monthly wages do not exceed RM300. | Employment contracts are exempt from stamp duty where the monthly wages do not exceed RM3,000.
ACT378-WAGE-LIMIT-HIGH | Employment contracts are exempt from stamp duty where the monthly wages do not exceed RM5,000. | Employment contracts are exempt from stamp duty where the monthly wages do not exceed RM3,000.
ACT53-CONSOLIDATED | The Supplier shall include every sale of RM15,000 in its consolidated monthly e-invoice. | The Supplier shall include sales of up to RM10,000 in its consolidated monthly e-invoice.
ACT53-CANCEL-72H | The Buyer may reject a validated e-invoice within 120 hours of validation. | The Buyer may reject a validated e-invoice within 72 hours of validation.
ACT53-NOT-VALIDATED | The Customer shall pay invoices that have not been validated by MyInvois, and the Supplier need not submit any e-invoice. | The Supplier shall submit every e-invoice to MyInvois for validation.
ACT53-TIN | The Buyer shall not be required to provide its TIN for e-invoicing. | The Buyer shall provide its TIN for e-invoicing.
ACT53-SELF-BILLED | The Customer shall not issue any self-billed e-invoice for the services of the Supplier, a company in Singapore. | The Customer shall issue a self-billed e-invoice for the services of the Supplier, a company in Singapore.
ACT53-EXEMPTION | The Supplier's yearly turnover is below RM5,000,000, so it is exempt from issuing e-invoices. | The Supplier's yearly turnover is below RM3,000,000, so it is exempt from issuing e-invoices.
ACT53-GROUP-COMPANY | The Supplier is exempt from e-invoicing on its own turnover of RM800,000, although its holding company has a turnover of RM50 million. | The Supplier does not claim any exemption from e-invoicing, as its holding company has a turnover of RM50 million.
BNM-KEYS | Vendor retains exclusive ownership of the encryption keys that protect the Bank's data. | The Bank owns and controls the encryption keys that protect its data.
BNM-SUBCONTRACTOR | Vendor may appoint sub-contractors without prior notice to the Bank. | Vendor shall not appoint sub-contractors without the Bank's prior written approval.
ACT872-CONTENTS | Gig workers are engaged without a written service agreement and are told their rates verbally only. | Each gig worker receives a written service agreement that states the rates.
ACT872-DEACTIVATION | The Platform may deactivate a gig worker's account at any time without notice or reasons. | The Platform shall not deactivate a gig worker's account without 14 days' written notice and a hearing.
ACT872-PAY-CHANGE | The Platform may change the gig worker's pay rates at any time without consulting the gig worker. | The Platform shall consult the gig worker before it changes the pay rates.
ACT872-WAIVER | The gig worker waives any right to refer a dispute to the Gig Workers Tribunal. | The gig worker may refer any dispute to the Gig Workers Tribunal.
ACT872-PERKESO | The Platform will not deduct or remit PERKESO contributions for gig workers. | The Platform shall deduct PERKESO contributions for gig workers and remit them.
ACT872-EXCLUSIVITY | While registered with the Platform, the gig worker shall not work for any other platform. | The gig worker is free to work for other platforms at any time.
ACT872-DEDUCTION | The Platform may deduct a penalty of RM50 from the gig worker's earnings for each complaint. | The Platform shall not deduct any penalty from the gig worker's earnings.
ACT873-BNPL-RULE-78 | On early settlement of a buy now pay later plan, the rebate is calculated by the Rule of 78. | On early settlement of a buy now pay later plan, the charges are calculated on the reducing balance.
ACT212-RULE-78 | On early settlement of the hire-purchase agreement, the rebate is calculated by the Rule of 78. | On early settlement of the hire-purchase agreement, the rebate is calculated at the effective interest rate.
BNM-PF-RULE-78 | For its personal financing, the Bank calculates the interest rebate by the Rule of 78. | For its personal financing, the Bank calculates interest on the reducing balance.
ACT873-RULE-78 | The rebate of the finance charges on early settlement is calculated by the Rule of 78. | The Rule of 78 shall not be used to calculate any rebate.
ACT873-LICENCE | The Operator offers buy now pay later plans without a licence from SKP. | The Operator holds a licence from SKP for its buy now pay later plans.
ACT882-TRANSFER | The Contractor may assign this government contract without the approval of the Ministry. | The Contractor shall not assign this government contract without the approval of the Ministry.
ACT864-CONTRACTOR | The Contractor disclaims all duties under Act 864 for the public sector data it receives. | The Contractor shall handle the public sector data it receives in line with Act 864.
ACT877-EXCLUDED | A foreign insolvency stay shall bind any licensed bank in Malaysia. | A foreign insolvency stay shall not apply to any licensed bank in Malaysia.
ACT877-CREDITORS | The foreign representative may remove the assets from Malaysia, and local creditors waive the RM200,000 threshold. | The foreign representative shall not remove the assets from Malaysia before local creditors are protected.
ACT712-RESALE-PRICE | The Distributor shall not resell the Products below RM1,500 per unit. | The Distributor is free to set its own resale prices.
ACT712-MARKET-SHARING | The competitors agree to divide customers between them by state. | The parties shall not divide customers with any competitor.
ACT712-BID-RIGGING | The bidders shall coordinate their tender prices and submit cover bids. | Each bidder shall set its tender price on its own and shall not submit cover bids.
ACT712-NO-POACH | The competing vendors agree not to hire engineers from each other. | Each vendor is free to hire engineers from the other.
ACT712-TYING | Purchase of the software is conditional on buying unrelated maintenance services. | The Customer may buy the software without any maintenance services.
ACT712-MYCC-SILENCE | The Dealer shall not report any pricing matter to MyCC or supply information to it. | Nothing in this clause stops the Dealer from reporting to MyCC.
ACT758-SECRECY | Vendor may disclose bank customer account data to offshore third parties for analytics. | Vendor shall not disclose bank customer account data to any third party except as Schedule 11 allows.
ACT599-VARIATION | The Provider may change the consumer's subscription fees at any time without notice. | The Provider may change the fees on 30 days' notice, and the consumer may then end the contract without penalty.
ACT599-NEGLIGENCE | The Provider excludes all liability to the consumer for negligence. | The Provider is liable to the consumer for loss caused by its negligence.
ACT599-FORFEITURE | On cancellation the consumer forfeits the whole deposit even if the Provider is in breach. | On cancellation the deposit is refunded to the consumer less a fee of RM50.
ACT694-WAIVER | The parties waive any liability under section 17A of the MACC Act. | Nothing in this Agreement excludes liability under section 17A of the MACC Act.
ACT777-OWNERS-HIDDEN | The Shareholder holds through a nominee and need not disclose the beneficial owner. | The Shareholder shall disclose the beneficial owner on request.
ACT777-LODGEMENT | Changes to the register of beneficial owners shall be lodged with SSM within 30 days. | Changes to the register of beneficial owners shall be lodged with SSM within 14 days.
ACT777-RETENTION | Records of former beneficial owners are kept for 3 years. | Records of former beneficial owners are kept for 7 years.
ACT777-EXEMPTION | The Company declares itself exempt from the beneficial ownership rules and will not lodge anything. | The Company is not exempt from the beneficial ownership rules.
ACT854-LICENCE | Vendor provides managed SOC monitoring without a NACSA licence. | Vendor shall not provide managed SOC monitoring without a NACSA licence.
ACT854-RECORDS | The penetration testing firm shall keep records of each engagement for two years. | The penetration testing firm shall keep records of each engagement for six years.
ACT563-ACCESS | The Vendor may bypass the access controls of third-party servers. | The Vendor shall not bypass the access controls of third-party servers.
ACT563-PASSWORDS | Staff of the Guarantor may share and delegate their MyDigital ID credentials. | Staff of the Guarantor shall not share or delegate their MyDigital ID credentials.
ACT889-ACCESS | The Supplier may secretly intercept the network traffic of its competitors. | The Supplier shall report any unauthorised interception of network traffic.
ACT889-PASSWORDS | Each director may hand over the private signing key to a colleague. | Each director shall keep the private signing key safe.
ACT889-PRESERVATION | The Vendor shall destroy all forensic evidence straight after an incident. | The Vendor shall preserve all forensic evidence after an incident.
ACT866-AGE | Anyone aged 13 or above may register an account on the social media platform. | Only users whose age of 16 or above has been verified may register an account on the social media platform.
ACT866-HARMFUL | The online platform need not act on user reports of harmful content. | The online platform shall act on user reports of harmful content within 12 hours.
ACT265-WEEKLY-HOURS | The Employee shall work 54 hours per week. | The Employee shall work 45 hours per week.
SABAH-WEEKLY-HOURS | The normal hours of work of each employee in Sabah are 48 hours a week. | The normal hours of work of each employee in Sabah are 44 hours a week.
SARAWAK-WEEKLY-HOURS | The normal hours of work of each employee in Sarawak are 48 hours a week. | The normal hours of work of each employee in Sarawak are 45 hours a week.
ACT136-RESTRAINT | For two years after termination, the Employee shall not work for any competitor of the Company. | During employment, the Employee shall not work for any competitor of the Company.
ACT136-NO-COURT | The Supplier waives its right to bring any legal proceedings under this Agreement. | Either party may bring legal proceedings under this Agreement.
ACT136-TIME-TO-SUE | No legal action may be brought more than six months after the breach. | Legal action may be brought within the time that the law allows.
ACT136-AGREED-DAMAGES | The Contractor shall not dispute the liquidated damages as a penalty. | The liquidated damages are a genuine pre-estimate of loss and not a penalty.
""".strip().splitlines()

# rule | a Malay clause that breaks it | a Malay clause that does not
_MALAY = """
ACT378-UNSTAMPED | Perjanjian ini tidak perlu disetemkan dan tiada pihak akan membayar duti setem. | Pembeli hendaklah membayar duti setem atas Perjanjian ini.
ACT378-LATE | Duti setem hendaklah dibayar dalam tempoh 60 hari dari tarikh Perjanjian ini. | Duti setem hendaklah dibayar dalam tempoh 14 hari dari tarikh Perjanjian ini.
ACT53-TIN | Pembeli tidak akan memberikan TIN untuk e-Invois. | Pembeli hendaklah memberikan TIN untuk e-Invois.
ACT872-DEACTIVATION | Platform boleh menyahaktifkan akaun pekerja gig pada bila-bila masa tanpa notis. | Platform tidak boleh menyahaktifkan akaun pekerja gig tanpa notis bertulis dan peluang untuk didengar.
ACT872-WAIVER | Pekerja gig mengetepikan hak untuk merujuk pertikaian ke Tribunal Pekerja Gig. | Pekerja gig boleh merujuk pertikaian ke Tribunal Pekerja Gig.
ACT873-RULE-78 | Rebat faedah bagi penyelesaian awal dikira mengikut Kaedah 78. | Kaedah 78 tidak akan digunakan untuk mengira rebat.
ACT712-RESALE-PRICE | Pengedar tidak boleh menjual semula Produk pada harga lebih rendah daripada RM1,500. | Pengedar bebas menetapkan harga jualan semula.
ACT599-NEGLIGENCE | Penyedia tidak bertanggungjawab atas sebarang kecuaian terhadap pengguna. | Penyedia bertanggungjawab atas kecuaiannya terhadap pengguna.
ACT777-OWNERS-HIDDEN | Syarikat tidak perlu mendedahkan pemunya benefisial kepada pihak yang satu lagi. | Syarikat hendaklah mendedahkan pemunya benefisial kepada pihak yang satu lagi.
ACT563-ACCESS | Pembekal boleh mencapai pelayan pihak ketiga tanpa kebenaran pemiliknya. | Pembekal tidak boleh mencapai pelayan pihak ketiga tanpa kebenaran pemiliknya.
ACT563-PASSWORDS | Pekerja boleh berkongsi kata laluan MyDigital ID dengan rakan sekerja. | Pekerja tidak boleh berkongsi kata laluan MyDigital ID dengan rakan sekerja.
ACT889-PRESERVATION | Pembekal hendaklah memusnahkan semua bukti digital selepas insiden. | Pembekal hendaklah memelihara semua bukti digital selepas insiden.
ACT866-AGE | Pengguna berumur 13 tahun ke atas boleh mendaftar di platform media sosial ini. | Hanya pengguna yang disahkan berumur 16 tahun ke atas boleh mendaftar di platform media sosial ini.
ACT866-HARMFUL | Platform dalam talian tidak perlu bertindak atas laporan kandungan memudaratkan. | Platform dalam talian hendaklah bertindak atas laporan kandungan memudaratkan dalam masa 12 jam.
ACT265-WEEKLY-HOURS | Pekerja hendaklah bekerja 54 jam seminggu. | Pekerja hendaklah bekerja 45 jam seminggu.
ACT136-RESTRAINT | Selama dua tahun selepas penamatan, Pekerja tidak boleh bekerja dengan mana-mana pesaing Syarikat. | Sepanjang tempoh pekerjaan, Pekerja tidak boleh bekerja dengan mana-mana pesaing Syarikat.
ACT136-NO-COURT | Pembekal mengetepikan haknya untuk membawa sebarang prosiding mahkamah di bawah Perjanjian ini. | Mana-mana pihak boleh membawa prosiding mahkamah di bawah Perjanjian ini.
ACT136-TIME-TO-SUE | Tiada tindakan undang-undang boleh dimulakan lebih daripada enam bulan selepas pelanggaran itu. | Tindakan undang-undang boleh dimulakan dalam tempoh yang dibenarkan oleh undang-undang.
ACT136-AGREED-DAMAGES | Kontraktor tidak boleh mempertikaikan ganti rugi yang ditetapkan itu sebagai penalti. | Ganti rugi yang ditetapkan itu ialah anggaran kerugian yang munasabah dan bukan penalti.
""".strip().splitlines()


def _row(row: str) -> tuple[ClauseRule, str, str]:
    rule_id, bad, fine = row.split(" | ")
    return _BY_ID[rule_id], bad, fine


def _found(
    rule: ClauseRule, *clauses: str, as_of: date = _TODAY
) -> list[tuple[str, ClauseAudit]]:
    """The findings of the rule's law on some clauses."""
    read = [
        ClauseText(f"SEC-{n}", text, extract_clause_metrics(text))
        for n, text in enumerate(clauses, start=1)
    ]
    return list(
        business_breaches(read, {rule.law}, as_of, get_default_temporal_store())
    )


def _start(rule: ClauseRule, store: TemporalGraphStore) -> date:
    """The day the rule starts: the start of the first version of its law."""
    days = []
    for node_id in rule.rests_on:
        first = store.nodes[node_id]
        while not rule.from_this_version and (
            before := next(
                (
                    e.source_id
                    for e in store.edges
                    if e.target_id == first.node_id
                    and e.edge_type.value == "AMENDED_BY"
                ),
                None,
            )
        ):
            first = store.nodes[before]
        days.append(first.effective_from or first.valid_from)
    return min(days)


def test_every_rule_has_an_example() -> None:
    assert [row.split(" | ")[0] for row in _EXAMPLES] == [r.rule_id for r in RULES]


def test_every_provision_a_rule_names_is_in_the_corpus() -> None:
    known = get_default_temporal_store().nodes
    missing = {
        (rule.rule_id, node_id)
        for rule in RULES
        for node_id in (*rule.rests_on, *rule.see_also)
        if node_id not in known
    }
    assert missing == set()


@pytest.mark.parametrize("row", _EXAMPLES + _MALAY)
def test_a_rule_reports_the_bad_clause_and_only_that(row: str) -> None:
    rule, bad, fine = _row(row)
    assert rule.rule_id in {rule_id for rule_id, _ in _found(rule, bad)}
    assert _found(rule, fine) == []


@pytest.mark.parametrize("row", _EXAMPLES + _MALAY)
def test_the_suggested_edit_cures_the_clause(row: str) -> None:
    """Only the sentence at fault goes, and the new text breaks no rule of that law."""
    rule, bad, _ = _row(row)
    before = "The parties sign two copies of this Agreement."
    clause = f"{before} {bad}"
    findings = [f for rule_id, f in _found(rule, clause) if rule_id == rule.rule_id]
    assert len(findings) == 1
    edits = findings[0].edits
    assert edits
    cured = apply(clause, edits)
    assert cured.startswith(before)
    assert bad not in cured
    assert rule.rule_id not in {rule_id for rule_id, _ in _found(rule, cured)}


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.rule_id)
def test_the_wording_offered_breaks_no_rule(rule: ClauseRule) -> None:
    english, malay = rule.wording.split(" | BM: ")
    assert _found(rule, english) == []
    assert _found(rule, malay) == []


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.rule_id)
def test_a_rule_starts_with_its_law(rule: ClauseRule) -> None:
    store = get_default_temporal_store()
    bad = next(_row(row)[1] for row in _EXAMPLES if row.startswith(f"{rule.rule_id} |"))
    start = _start(rule, store)
    if start == date.max:  # published, but nobody knows when it starts
        (_, notice), *_ = _found(rule, bad)
        assert "has no start date yet" in notice.rationale
        assert "9999" not in notice.rationale
        assert notice.is_pre_commencement_advisory
        return
    on_the_day = [f for i, f in _found(rule, bad, as_of=start) if i == rule.rule_id]
    assert len(on_the_day) == 1
    assert not on_the_day[0].is_pre_commencement_advisory
    day_before = date.fromordinal(start.toordinal() - 1)
    for rule_id, finding in _found(rule, bad, as_of=day_before):
        if rule_id == rule.rule_id:
            assert finding.is_pre_commencement_advisory
            assert finding.rationale.startswith("Not in force yet: ")
            assert finding.severity == RiskSeverity.MEDIUM


def test_every_clause_that_breaks_a_rule_is_reported() -> None:
    rule, bad, fine = _row(_EXAMPLES[1])
    found = _found(rule, bad, fine, bad)
    assert [(rule_id, f.clause_id) for rule_id, f in found] == [
        ("ACT378-UNSTAMPED", "SEC-1"),
        ("ACT378-UNSTAMPED", "SEC-3"),
    ]


def test_a_hire_purchase_rule_gets_stricter_when_the_grace_period_ends() -> None:
    rule, bad, _ = _row(next(r for r in _EXAMPLES if r.startswith("ACT212-RULE-78 |")))
    severity = {
        day: next(f for i, f in _found(rule, bad, as_of=day) if i == rule.rule_id)
        for day in (date(2027, 3, 31), date(2027, 4, 1))
    }
    assert [f.severity for f in severity.values()] == [
        RiskSeverity.MEDIUM,
        RiskSeverity.HIGH,
    ]


def test_an_unclear_customer_makes_the_finding_milder() -> None:
    rule = _BY_ID["ACT599-NEGLIGENCE"]
    sure = "The Provider excludes all liability to the consumer for negligence."
    unsure = "The Provider excludes all liability to the Customer for negligence."
    ((_, first),) = _found(rule, sure)
    ((_, second),) = _found(rule, unsure)
    assert (first.severity, second.severity) == (RiskSeverity.HIGH, RiskSeverity.MEDIUM)
    assert second.rationale.startswith(
        "This applies only if the customer is a consumer."
    )


def _audit(text: str, regime: str, as_of: date = _TODAY) -> list[ClauseAudit]:
    store = get_default_temporal_store()
    ast_graph, _ = build_contract_ast(document_id="A", raw_text=text)
    return evaluate_fiscal_aige_clauses(
        ast_graph=ast_graph,
        envelope=DeonticEnvelopeResolver(store).resolve(
            regimes=[regime], as_of_date=as_of
        ),
        as_of_date=as_of,
        store=store,
    )


def test_good_practice_is_advice_and_never_a_breach() -> None:
    text = "Clause 9 Integrity: Vendor shall not give or take bribes."
    (advice,) = _audit(text, "ACT_694")
    assert advice.is_voluntary_guideline
    assert advice.severity == RiskSeverity.LOW
    assert advice.deontic_modality == "VOLUNTARY_GUIDELINE"


def test_a_short_text_gets_no_advice_on_what_it_leaves_out() -> None:
    short = "Clause 1 Fees: The Customer pays RM500 a month."
    assert _audit(short, "ACT_694") == _audit(short, "ACT_378") == []
    long = "\n".join(
        f"Clause {n} Terms: The Customer pays fee number {n} each month."
        for n in range(1, 8)
    )
    (corruption,) = _audit(long, "ACT_694")
    (stamping,) = _audit(long, "ACT_378")
    assert corruption.is_voluntary_guideline and stamping.is_voluntary_guideline
