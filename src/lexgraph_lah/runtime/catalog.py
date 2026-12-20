"""Declarative 12-node Malaysian statutory post-signing obligation catalog."""

from __future__ import annotations

from typing import Any

_RAW = """
EXECUTION_STAMP_SDSAS_30D|ACT_378|LHDN SDSAS Stamp Duty Return & Payment (30 days)|Penyata & Bayaran Duti Setem SDSAS LHDN (30 hari)|CONTRACT_SIGNED|30|days|Stamp Act 1949 [Act 378] SDSAS & s. 47A|SPAN-ACT-378-SDSAS-2026-V1,SPAN-ACT-388-SEC-54-V1
INCIDENT_BNM_1H|BNM_RMIT|BNM RMiT Initial Cyber Incident Alert (1 hour exact)|Amaran Awal Insiden Siber BNM RMiT (1 jam tepat)|INCIDENT_DECLARED|1|hours|BNM RMiT Policy Document s. 10.32|SPAN-BNM-RMIT-10-32-V1
INCIDENT_NACSA_6H|ACT_854|NACSA Cyber Security Incident Initial Notice (6 hours exact)|Notis Awal Insiden Keselamatan Siber NACSA (6 jam tepat)|INCIDENT_DECLARED|6|hours|Cyber Security Act 2024 [Act 854] s. 23 & P.U. (A) 220/2024|SPAN-ACT-854-SEC-23-V1
INCIDENT_NACSA_14D_FULL|ACT_854|NACSA Full Technical Incident Report (14 days Act 388 s. 54)|Laporan Teknikal Penuh NACSA (14 hari Akta 388 s. 54)|INCIDENT_DECLARED|14|days|Cyber Security Act 2024 [Act 854] P.U. (A) 220/2024 & Act 388 s. 54|SPAN-PUA-220-2024-REG-4,SPAN-ACT-388-SEC-54-V1
INCIDENT_PDPA_72H|ACT_709|PDPA Commissioner Personal Data Breach Notice (72 hours exact)|Notis Pelanggaran Data Peribadi Pesuruhjaya PDPA (72 jam tepat)|INCIDENT_DECLARED|72|hours|Personal Data Protection Act 2010 [Act 709] s. 12B|SPAN-PDPA-SEC9-V2
INCIDENT_DATA_SUBJECT_7D|ACT_709|Affected Data Subject Notification (7 days Act 388 s. 54)|Pemberitahuan Subjek Data Terjejas (7 hari Akta 388 s. 54)|INCIDENT_DECLARED|7|days|PDPA 2010 [Act 709] s. 12B(2) & Breach Guidelines|SPAN-PDPA-SEC9-V2,SPAN-ACT-388-SEC-54-V1
NCII_ANNUAL_RISK_ASSESSMENT|ACT_854|Annual NCII Cyber Security Risk Assessment (1 year)|Penilaian Risiko Keselamatan Siber NCII Tahunan (1 tahun)|CONTRACT_SIGNED|1|years|Cyber Security Act 2024 [Act 854] s. 22 & P.U. (A) 219/2024|SPAN-ACT-854-SEC-22-V1
NCII_BIENNIAL_AUDIT|ACT_854|Biennial NCII Independent Cyber Security Audit (2 years)|Audit Keselamatan Siber NCII Dwitahunan (2 tahun)|CONTRACT_SIGNED|2|years|Cyber Security Act 2024 [Act 854] s. 22 & P.U. (A) 219/2024|SPAN-PUA-219-2024-REG-3
MYINVOIS_72H_CANCEL_WINDOW|ACT_53|LHDN MyInvois Rejection/Cancellation Window (72 hours exact)|Tempoh Penolakan/Pembatalan MyInvois LHDN (72 jam tepat)|INVOICE_REJECTED|72|hours|Income Tax Act 1967 [Act 53] s. 82C|SPAN-ACT-53-SEC-82C-P1-V1
PDPA_2Y_BREACH_REGISTER|ACT_709|PDPA Breach Register Retention Mandate (2 years)|Kewajipan Penyimpanan Daftar Pelanggaran PDPA (2 tahun)|INCIDENT_DECLARED|2|years|PDPA Personal Data Breach Notification Guidelines 2025|SPAN-PDPA-SEC9-V2
MACC_ANNUAL_TRUST_AUDIT|ACT_694|MACC s. 17A T.R.U.S.T. Adequate Procedures Annual Review (1 year)|Semakan Tahunan Tatacara Mencukupi SPRM s. 17A (1 tahun)|CONTRACT_SIGNED|1|years|MACC Act 2009 [Act 694] s. 17A|SPAN-MACC-SEC-17A-V1
HORIZON_CUTOVER_REVIEW|ACT_882|Pending Commencement Cutover Readiness Review (90 days)|Semakan Kesediaan Tarikh Kuat Kuasa Perundangan (90 hari)|CONTRACT_SIGNED|90|days|Act 882 / Cybercrimes Bill 2026 Commencement Tracking|SPAN-ACT-882-SEC-45-V1
"""

OBLIGATION_CATALOG: tuple[dict[str, Any], ...] = tuple(
    {
        "kind": p[0],
        "regime": p[1],
        "title_en": p[2],
        "title_bm": p[3],
        "trigger": p[4],
        "amount": int(p[5]),
        "unit": p[6],
        "citation": p[7],
        "spans": p[8].split(","),
    }
    for ln in _RAW.strip().splitlines()
    for p in (ln.split("|"),)
)
