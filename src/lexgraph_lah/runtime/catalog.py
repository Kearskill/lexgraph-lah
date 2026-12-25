"""The duties a signed contract or an incident sets in motion, and how long each one leaves."""

from __future__ import annotations

from typing import Any

# KIND|LAW|TITLE (EN)|TITLE (BM)|STARTS WITH|AMOUNT|UNIT|CITATION|PROVISIONS
_RAW = """
EXECUTION_STAMP_SDSAS_30D|ACT_378|Stamp duty return (30 days from signing)|Penyata duti setem (30 hari dari tarikh tandatangan)|CONTRACT_SIGNED|30|days|Stamp Act 1949 [Act 378] ss 35A, 47 and 47A|ACT-378-SDSAS-2026-V1,ACT-388-SEC-54-V1
INCIDENT_BNM_2H|BNM_RMIT|Cyber incident notice to Bank Negara Malaysia (2 hours after confirmation)|Pemberitahuan insiden siber kepada Bank Negara Malaysia (2 jam selepas pengesahan)|INCIDENT_DECLARED|2|hours|Business Continuity Management [BNM/RH/PD 028-126] para. 10.5|BNM-BCM-10-5-V1
INCIDENT_NACSA_6H|ACT_854|Details of a cyber security incident to NACSA (6 hours)|Butiran insiden keselamatan siber kepada NACSA (6 jam)|INCIDENT_DECLARED|6|hours|Cyber Security Act 2024 [Act 854] s. 23; P.U. (A) 220/2024 reg. 2(2)|CSA-2024-SEC-23-V1
INCIDENT_NACSA_14D_FULL|ACT_854|Supplementary information to NACSA (14 days)|Maklumat tambahan kepada NACSA (14 hari)|INCIDENT_DECLARED|14|days|Cyber Security Act 2024 [Act 854] s. 23; P.U. (A) 220/2024 reg. 2(3)|CSA-2024-SEC-23-V1,ACT-388-SEC-54-V1
INCIDENT_PDPA_72H|ACT_709|Breach notification to the Personal Data Protection Commissioner (72 hours)|Pemberitahuan pelanggaran data kepada Pesuruhjaya Perlindungan Data Peribadi (72 jam)|INCIDENT_DECLARED|72|hours|Personal Data Protection Act 2010 [Act 709] s. 12B(1); Commissioner's Circular No. 2/2025 para. 4(4)|PDPA-2010-SEC-12B-V1,PDPD-DBN-2025-02
INCIDENT_DATA_SUBJECT_7D|ACT_709|Notice to the people affected (7 days)|Pemberitahuan kepada subjek data yang terjejas (7 hari)|INCIDENT_DECLARED|7|days|Personal Data Protection Act 2010 [Act 709] s. 12B(2); Commissioner's Circular No. 2/2025 para. 5(2)|PDPA-2010-SEC-12B-V1,PDPD-DBN-2025-02,ACT-388-SEC-54-V1
NCII_ANNUAL_RISK_ASSESSMENT|ACT_854|Cyber security risk assessment by an NCII entity (at least once a year)|Penilaian risiko keselamatan siber oleh entiti NCII (sekurang-kurangnya sekali setahun)|CONTRACT_SIGNED|1|years|Cyber Security Act 2024 [Act 854] s. 22(1); P.U. (A) 219/2024 reg. 3(a)|CSA-2024-SEC-22-V1
NCII_BIENNIAL_AUDIT|ACT_854|Cyber security audit by an NCII entity (at least once every 2 years)|Audit keselamatan siber oleh entiti NCII (sekurang-kurangnya sekali setiap 2 tahun)|CONTRACT_SIGNED|2|years|Cyber Security Act 2024 [Act 854] s. 22(1); P.U. (A) 219/2024 reg. 3(b)|CSA-2024-SEC-22-V1
MYINVOIS_72H_CANCEL_WINDOW|ACT_53|LHDN MyInvois Rejection/Cancellation Window (72 hours exact)|Tempoh Penolakan/Pembatalan MyInvois LHDN (72 jam tepat)|INVOICE_REJECTED|72|hours|Income Tax Act 1967 [Act 53] s. 82C|ACT-53-SEC-82C-P1-V1
PDPA_2Y_BREACH_REGISTER|ACT_709|Keep the entry in the data breach register (at least 2 years)|Simpan catatan dalam daftar pelanggaran data (sekurang-kurangnya 2 tahun)|INCIDENT_DECLARED|2|years|Commissioner's Circular No. 2/2025 para. 4(7)|PDPD-DBN-2025-02
MACC_ANNUAL_TRUST_AUDIT|ACT_694|MACC s. 17A T.R.U.S.T. Adequate Procedures Annual Review (1 year)|Semakan Tahunan Tatacara Mencukupi SPRM s. 17A (1 tahun)|CONTRACT_SIGNED|1|years|MACC Act 2009 [Act 694] s. 17A|ACT-694-SEC-17A-4-V1
HORIZON_CUTOVER_REVIEW|ACT_882|Pending Commencement Cutover Readiness Review (90 days)|Semakan Kesediaan Tarikh Kuat Kuasa Perundangan (90 hari)|CONTRACT_SIGNED|90|days|Act 882 / Cybercrimes Bill 2026 Commencement Tracking|ACT-882-SEC-28-V1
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
        "nodes": p[8].split(","),
    }
    for ln in _RAW.strip().splitlines()
    for p in (ln.split("|"),)
)
