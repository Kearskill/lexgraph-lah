"""Bilingual EN/BM statutory texts for Companies Act 2016 [Act 777] Division 8A (ss. 60A-60E)."""

from __future__ import annotations

from datetime import date
from typing import Any

from lexgraph_lah.schemas.domain import AuthorityTier

_A1701_REF = "Act 777 / Act A1701 [P.U. (B) 111/2024]"
_EFF_2024 = date(2024, 4, 1)
_T2 = AuthorityTier.TIER_2_PRINCIPAL_ACT

ACT777_PAIR_SPECS: tuple[tuple[Any, ...], ...] = (
    (
        "ACT-777-SEC-60A-V1",
        "SEC-60A",
        "Companies Act 2016 [Act 777] s. 60A (Act A1701)",
        _EFF_2024,
        _T2,
        _A1701_REF,
        "Section 60A: A beneficial owner of a company shall be a natural person who ultimately owns or controls at least 20 percent of the shares or voting rights or exercises effective control, and corporate nominee shields shall not obscure ultimate natural-person identity.",
        "Seksyen 60A: Pemunya benefisial sesuatu syarikat hendaklah merupakan orang sebenar yang memiliki atau mengawal sekurang-kurangnya 20 peratus saham atau hak mengundi atau menjalankan kawalan berkesan, dan penama korporat tidak boleh melindungi identiti orang sebenar.",
        [
            (
                "DC-ACT777-60A-NATPERSON",
                "OBLIGATION",
                "bo_natural_person_disclosure_required",
                "==",
                True,
                "boolean",
                "Natural-person BO identification required; corporate nominee shields invalid.",
            ),
            (
                "DC-ACT777-60A-PCT",
                "OBLIGATION",
                "bo_ownership_threshold_pct",
                "<=",
                20.0,
                "percent",
                "Beneficial ownership threshold >= 20% shares or voting rights.",
            ),
        ],
    ),
    (
        "ACT-777-SEC-60B-1-V1",
        "SEC-60B",
        "Companies Act 2016 [Act 777] s. 60B(1)-(4) (Act A1701)",
        _EFF_2024,
        _T2,
        _A1701_REF,
        "Section 60B: Every company shall keep a Register of Beneficial Owners, record prescribed particulars within 14 days, and lodge any change electronically with the Registrar via SSM e-BOS within 14 days prior to MBRS annual return lodgement.",
        "Seksyen 60B: Setiap syarikat hendaklah menyimpan Daftar Pemunya Benefisial, merekodkan butiran ditetapkan dalam tempoh 14 hari, dan menyerahsimpan apa-apa perubahan kepada Pendaftar melalui SSM e-BOS dalam tempoh 14 hari sebelum penyata tahunan MBRS.",
        [
            (
                "DC-ACT777-60B-REG",
                "OBLIGATION",
                "bo_register_recording_max_days",
                "<=",
                14.0,
                "days",
                "Register of Beneficial Owners recording ceiling of 14 days.",
            ),
            (
                "DC-ACT777-60B-EBOS",
                "OBLIGATION",
                "ebos_lodgement_max_days",
                "<=",
                14.0,
                "days",
                "SSM e-BOS change-lodgement ceiling of 14 days with MBRS pre-lodgement interlock.",
            ),
        ],
    ),
    (
        "ACT-777-SEC-60B-5-V1",
        "SEC-60B(5)-(6)",
        "Companies Act 2016 [Act 777] s. 60B(5)-(6) (Act A1701)",
        _EFF_2024,
        _T2,
        _A1701_REF,
        "Section 60B retention duty: A company shall retain beneficial owner records for at least 7 years from cessation of status; contravention incurs a fine up to RM20,000 and RM500 per day.",
        "Kewajipan penyimpanan Seksyen 60B: Syarikat hendaklah mengekalkan rekod pemunya benefisial sekurang-kurangnya 7 tahun selepas status tamat; pelanggaran dikenakan denda sehingga RM20,000 dan RM500 sehari.",
        [
            (
                "DC-ACT777-60B-RET",
                "OBLIGATION",
                "bo_retention_min_years",
                ">=",
                7.0,
                "years",
                "Minimum 7-year post-cessation BO retention floor (RM20,000 + RM500/day).",
            ),
        ],
    ),
    (
        "ACT-777-SEC-60C-V1",
        "SEC-60C",
        "Companies Act 2016 [Act 777] s. 60C (Act A1701)",
        _EFF_2024,
        _T2,
        _A1701_REF,
        "Section 60C: A company shall issue written notice requiring disclosure of beneficial ownership particulars and counterparties shall comply; non-compliance carries a penalty up to RM50,000.",
        "Seksyen 60C: Syarikat hendaklah mengeluarkan notis bertulis menghendaki penzahiran butiran pemunya benefisial dan pihak berkaitan hendaklah mematuhi; ketidakpatuhan membawa penalti sehingga RM50,000.",
        [
            (
                "DC-ACT777-60C-WARR",
                "OBLIGATION",
                "bo_bilateral_notice_warranty_required",
                "==",
                True,
                "boolean",
                "Bilateral s. 60C BO disclosure notice covenant required (RM50,000 ceiling).",
            ),
        ],
    ),
    (
        "ACT-777-SEC-60D-V1",
        "SEC-60D",
        "Companies Act 2016 [Act 777] s. 60D (Act A1701)",
        _EFF_2024,
        _T2,
        _A1701_REF,
        "Section 60D: A person who becomes or ceases to be a beneficial owner shall notify the company within 14 days; failure to self-notify attracts a fine up to RM50,000.",
        "Seksyen 60D: Seseorang yang menjadi atau berhenti menjadi pemunya benefisial hendaklah memberitahu syarikat dalam tempoh 14 hari; kegagalan memaklumkan sendiri dikenakan denda sehingga RM50,000.",
        [
            (
                "DC-ACT777-60D-SELF",
                "OBLIGATION",
                "bo_self_notification_warranty_required",
                "==",
                True,
                "boolean",
                "Beneficial-owner s. 60D 14-day self-notification warranty required (RM50,000 ceiling).",
            ),
        ],
    ),
    (
        "ACT-777-SEC-60E-V1",
        "SEC-60E",
        "Companies Act 2016 [Act 777] s. 60E (Act A1701)",
        _EFF_2024,
        _T2,
        _A1701_REF,
        "Section 60E: A company shall not claim exemption from Division 8A beneficial ownership obligations unless the Minister specifically exempts a class of companies by Gazette order.",
        "Seksyen 60E: Syarikat tidak boleh menuntut pengecualian daripada kewajipan pemunyaan benefisial Bahagian 8A melainkan Menteri mengecualikan sesuatu kelas syarikat melalui perintah Warta.",
        [
            (
                "DC-ACT777-60E-EXEMPT",
                "PROHIBITION",
                "bo_unilateral_exemption_claim_prohibited",
                "FORBIDDEN_CLAUSE",
                "unilateral_bo_exemption",
                "clause",
                "Division 8A exemption requires gazetted Ministerial order under s. 60E.",
            ),
        ],
    ),
)
