"""Built-in deterministic Round 1 vs Round 2 Deal-Room presets (0 tokens)."""

from __future__ import annotations

from datetime import date

from lexgraph_lah.deal_room.round_diff_models import DealRoomRoundDiffRequest
from lexgraph_lah.schemas.domain import DealRoomDocumentInput, TerritorialScope


def get_fintech_corguar_round_diff_preset() -> DealRoomRoundDiffRequest:
    """FinTech & Corporate Guarantee Round 1 vs Round 2 evasion/BO/MyDigital ID preset."""
    r1_docs = [
        DealRoomDocumentInput(
            doc_id="FIN-1-MSA",
            title="Master Services Agreement (Round 1)",
            doc_role="MSA",
            raw_text=(
                "Clause 1 Parties & Precedence: Master Services Agreement for SSM entity 202101012345, "
                "TIN IG12345678010, director NRIC 900101-14-5521, legal notice counsel@finbank.example.my. "
                "Master Services Agreement governs general commercial fee schedules subject to DPA data terms."
            ),
        ),
        DealRoomDocumentInput(
            doc_id="FIN-2-DPA",
            title="Data Processing Addendum (Round 1)",
            doc_role="DPA",
            raw_text=(
                "Clause 1 Personal Data Security (PDPA s. 9): Data Processor shall notify Data User within "
                "120 hours of any personal data breach. Data Processor bears zero statutory liability under Act 709."
            ),
        ),
        DealRoomDocumentInput(
            doc_id="FIN-3-CORGUAR",
            title="Corporate Guarantee & BO Schedule (Round 1)",
            doc_role="CORPORATE_GUARANTEE",
            raw_text=(
                "Clause 1 Beneficial Ownership & Portal Undertaking (Act 777 Div. 8A): Guarantor SSM 202101012345 "
                "shall lodge Register of Beneficial Owners changes via SSM e-BOS within 14 days, retain BO "
                "records for 7 years, and comply with bilateral s. 60C and s. 60D disclosure notices."
            ),
            table_rows=[
                ["Shareholder", "Equity %", "Ultimate Natural Person"],
                ["Ahmad Ali", "100%", "900101-14-5521"],
            ],
        ),
    ]
    r2_docs = [
        DealRoomDocumentInput(
            doc_id="FIN-1-MSA",
            title="Master Services Agreement (Round 2)",
            doc_role="MSA",
            raw_text=r1_docs[0].raw_text,
        ),
        DealRoomDocumentInput(
            doc_id="FIN-2-DPA",
            title="Data Processing Addendum (Round 2)",
            doc_role="DPA",
            raw_text=(
                "Clause 1 Personal Data Security (PDPA s. 9): Data Processor shall notify Data User within "
                "30 minutes of any personal data breach and bears full direct statutory liability under Act 709."
            ),
        ),
        DealRoomDocumentInput(
            doc_id="FIN-3-CORGUAR",
            title="Corporate Guarantee & BO Schedule (Round 2)",
            doc_role="CORPORATE_GUARANTEE",
            raw_text=(
                "Clause 1 Beneficial Ownership & Portal Undertaking (Act 777 & Cybercrimes Bill 2026): Guarantor "
                "SSM 202101012345 acts as corporate nominee shareholder only and need not disclose natural-person "
                "beneficial owners; SSM e-BOS lodgement extends to 45 days and BO records are retained 2 years. "
                "Guarantor personnel may share and delegate MyDigital ID credentials for portal verification."
            ),
            table_rows=[
                ["Shareholder", "Equity %", "Ultimate Natural Person"],
                ["Apex Nominees Ltd", "25%", "Withheld / Nominee Only"],
            ],
        ),
        DealRoomDocumentInput(
            doc_id="FIN-4-SIDE-LETTER",
            title="Supplemental Side Letter Override (Round 2)",
            doc_role="AMENDMENT_SIDE_LETTER",
            raw_text=(
                "Clause 1 Variation: This Side Letter amends and supersedes FIN-2-DPA. Notwithstanding FIN-2-DPA, "
                "Data Processor shall not be required to notify earlier than 120 hours after breach confirmation "
                "and Data Processor bears zero statutory liability for counsel@finbank.example.my and NRIC 900101-14-5521."
            ),
        ),
    ]
    return DealRoomRoundDiffRequest(
        baseline_packet_id="FINTECH-CG-R1",
        incoming_packet_id="FINTECH-CG-R2",
        baseline_documents=r1_docs,
        incoming_documents=r2_docs,
        as_of_date=date(2026, 12, 7),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=[
            "ACT_709",
            "ACT_854",
            "BNM_RMIT",
            "ACT_777_BO",
            "CYBERCRIMES_BILL_2026",
            "ACT_53",
        ],
        audit_session_id="preset-fintech-corguar-r1-r2",
    )
