"""Turns the codes of statutory provisions into citations a reader can use."""

from __future__ import annotations

import re

# Prefix of a provision's code -> how to write it in English and Malay.
_KINDS = {
    "SEC": ("s. {}", "s. {}"),
    "REG": ("reg. {}", "peraturan {}"),
    "PARA": ("para. {}", "perenggan {}"),
    "ORDER": ("para. {}", "perenggan {}"),
    "ART": ("Article {}", "Perkara {}"),
    "SCH": ("Schedule {}", "Jadual {}"),
    "PART": ("Part {}", "Bahagian {}"),
    "DIV": ("Division {}", "Penggal {}"),
    "CH": ("Chapter {}", "Bab {}"),
    "CL": ("clause {}", "fasal {}"),
    "FIRST-SCHED-ITEM": ("First Schedule item {}", "Jadual Pertama butiran {}"),
}
# "12B(1)", "60B(5)-(6)", "10-12" or "IIIA", without what the corpus adds after it.
_CODE_RE = re.compile(
    rf"(?P<kind>{'|'.join(sorted(_KINDS, key=len, reverse=True))})-"
    r"(?P<number>(?:\d+[A-Z]*(?:\.\d+)*|[IVXL]+[A-Z]?)(?:\([0-9A-Za-z]+\))*"
    r"(?:-(?:\([0-9A-Za-z]+\)|\d+$))?)(?![0-9A-Za-z])"
)


# "[PDPA-2010-SEC-9-V2]": where our own number for a provision stands in a sentence.
_OWN_NUMBERS_RE = re.compile(r"\s\[[A-Z0-9]+(?:-[A-Z0-9]+)+(?:, [A-Z0-9-]+)*\]")

# How a document that is not an Act is called in Malay.
_MALAY_NAMES = (
    ("Commissioner's Circular No. ", "Pekeliling Pesuruhjaya Bil. "),
    (
        "PDPD Guideline on the Appointment of a Data Protection Officer",
        "Garis Panduan JPDP tentang Pelantikan Pegawai Perlindungan Data",
    ),
    (
        "PDPD Guideline on Cross Border Personal Data Transfer",
        "Garis Panduan JPDP tentang Pemindahan Data Peribadi Rentas Sempadan",
    ),
    ("e-Invoice Specific Guideline", "Garis Panduan Khusus e-Invois"),
    ("e-Invoice Guideline", "Garis Panduan e-Invois"),
    ("SKP Conduct Standards", "Standard Tatalaku SKP"),
)


_LAWS_WITHOUT_NUMBER = {
    "BNM_RMIT": ("BNM RMiT", "RMiT BNM"),
    "SABAH_CAP67": ("the Sabah Labour Ordinance", "Ordinan Buruh Sabah"),
    "SARAWAK_CAP76": ("the Sarawak Labour Ordinance", "Ordinan Buruh Sarawak"),
    "MOSTI_AIGE": ("the MOSTI AI guidelines", "garis panduan AI MOSTI"),
    "CYBERCRIMES_BILL_2026": ("the Cybercrimes Act 2026", "Akta Jenayah Siber 2026"),
}


def law_name(regime_code: str, *, malay: bool = False) -> str:
    """The name of a law for its code: "Act 709" for ACT_709."""
    if names := _LAWS_WITHOUT_NUMBER.get(regime_code):
        return names[malay]
    number = regime_code.removeprefix("ACT_").partition("_")[0]
    return f"{'Akta' if malay else 'Act'} {number}"


def _malay_number(act_number: str) -> str:
    for english, malay in _MALAY_NAMES:
        act_number = act_number.replace(english, malay)
    return re.sub(r"\bAct (?=A?\d)", "Akta ", act_number)


def without_own_numbers(text: str) -> str:
    """The text without our own numbers for provisions, which mean nothing outside the program."""
    return _OWN_NUMBERS_RE.sub("", text)


def provision_label(section_code: str, *, malay: bool = False) -> str:
    """ "s. 12B(1)" for "SEC-12B(1)", or "" for a code that stands for a whole document."""
    m = _CODE_RE.match(section_code)
    return _KINDS[m["kind"]][malay].format(m["number"]) if m else ""


def short_citation(act_number: str, section_code: str, *, malay: bool = False) -> str:
    """ "Act 709 s. 12B", or "Akta 709 s. 12B" in Malay."""
    if malay:
        act_number = _malay_number(act_number)
    label = provision_label(section_code, malay=malay)
    return f"{act_number} {label}".strip()


def full_citation(
    act_name: str, act_number: str, section_code: str, *, malay: bool = False
) -> str:
    """ "Personal Data Protection Act 2010 [Act 709] s. 12B"."""
    label = provision_label(section_code, malay=malay)
    if re.match(r"(?:Act|Akta) \d+$", act_number):
        number = _malay_number(act_number) if malay else act_number
        return f"{act_name} [{number}] {label}".strip()
    if act_number.startswith("BNM/"):
        return f"{act_name} ({act_number}) {label}".strip()
    if malay:
        act_number = _malay_number(act_number)
    return f"{act_number or act_name} {label}".strip()
