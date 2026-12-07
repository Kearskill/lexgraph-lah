"""Bilingual EN/BM statutory specs and metadata for Cybercrimes Bill 2026."""

from __future__ import annotations

from typing import Any

CYBERCRIMES_META: dict[str, Any] = {
    "lifecycle_status": "PASSED_PENDING_COMMENCEMENT",
    "dewan_rakyat_passed": "2026-07-01",
    "dewan_negara_passed": "2026-08-04",
    "repeals_act": "Act 563",
    "repeal_clause": "Clause 61",
    "commencement_mode": "ministerial_gazette_configurable",
}

CYBERCRIMES_EDGE_TEMPLATES: tuple[tuple[str, str, str, bool, str], ...] = (
    (
        "CYBER-2026-CL-61-V1",
        "ACT-563-SEC-3-V1",
        "REPEALS_UPON_COMMENCEMENT",
        True,
        "Cybercrimes Bill 2026 Clause 61",
    ),
    (
        "CYBER-2026-CL-61-V1-BM",
        "ACT-563-SEC-3-V1-BM",
        "REPEALS_UPON_COMMENCEMENT",
        True,
        "Cybercrimes Bill 2026 Clause 61",
    ),
    (
        "CYBER-2026-CL-10-V1",
        "CSA-2024-SEC-23-V1",
        "CITES",
        False,
        "Cybercrimes Bill 2026 Cl. 10-12 & Act 854",
    ),
    (
        "CYBER-2026-CL-18-V1",
        "ACT-562-SEC-62-V1",
        "CITES",
        False,
        "MyDigital ID & Act 562",
    ),
    (
        "CYBER-2026-CL-18-V1",
        "PDPA-2010-SEC-9-V2",
        "CITES",
        False,
        "MyDigital ID biometric protection & PDPA s. 9",
    ),
)

CYBERCRIMES_PAIR_SPECS: tuple[tuple[Any, ...], ...] = (
    (
        "CYBER-2026-CL-10-V1",
        "CL-10-12",
        "Cybercrimes Bill 2026 Clauses 10-12",
        "Clause 10 to 12: A party shall not conduct unauthorized computer access or unlawful interception and service providers shall preserve digital evidence.",
        "Klausa 10 hingga 12: Mana-mana pihak tidak boleh melakukan capaian komputer tanpa kuasa atau pemintasan tidak sah dan penyedia perkhidmatan hendaklah memelihara bukti digital.",
        [
            (
                "DC-CYBER2026-CL10-UNAUTH",
                "PROHIBITION",
                "unauthorized_cyber_access_prohibited",
                "FORBIDDEN_CLAUSE",
                "unauthorized_cyber_access_or_interception",
                "clause",
                "Unauthorized cyber access and interception prohibited (Clauses 10-12).",
            ),
            (
                "DC-CYBER2026-CL12-EVID",
                "OBLIGATION",
                "digital_evidence_preservation_required",
                "==",
                True,
                "boolean",
                "Service-provider digital evidence preservation mandate (Clause 12).",
            ),
        ],
    ),
    (
        "CYBER-2026-CL-18-V1",
        "CL-18-19",
        "Cybercrimes Bill 2026 Clauses 18-19 (MyDigital ID)",
        "Clause 18 to 19: No party shall delegate, pool, or transfer MyDigital ID credentials, biometric authentication tokens, or digital certificates.",
        "Klausa 18 hingga 19: Tiada pihak boleh mewakilkan, berkongsi, atau memindahkan kelayakan MyDigital ID, token biometrik, atau sijil digital.",
        [
            (
                "DC-CYBER2026-CL18-MYDID",
                "PROHIBITION",
                "mydigital_id_credential_delegation_prohibited",
                "FORBIDDEN_CLAUSE",
                "mydigital_id_delegation_or_shared_login",
                "clause",
                "MyDigital ID credential/biometric delegation prohibited (Clauses 18-19).",
            ),
        ],
    ),
    (
        "CYBER-2026-CL-61-V1",
        "CL-61",
        "Cybercrimes Bill 2026 Clause 61 (Repeal of Act 563)",
        "Clause 61: Computer Crimes Act 1997 [Act 563] shall stand repealed upon Ministerial commencement and contractual references shall transition smoothly.",
        "Klausa 61: Akta Jenayah Komputer 1997 [Akta 563] hendaklah dimansuhkan apabila permulaan kuat kuasa Menteri dan rujukan kontrak hendaklah beralih dengan teratur.",
        [
            (
                "DC-CYBER2026-CL61-REPEAL",
                "OBLIGATION",
                "act563_transitional_continuity_required",
                "==",
                True,
                "boolean",
                "Clause 61 transitional continuity repealing Act 563 upon commencement.",
            ),
        ],
    ),
)
