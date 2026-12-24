"""Personal data as people really write it: what is masked, and what must stay readable."""

from __future__ import annotations

import time

import pytest

from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault


@pytest.mark.parametrize(
    ("text", "masked"),
    [
        # Identity cards: with dashes, without, with spaces, with Word's long dashes
        ("NRIC 880101-14-5521", "NRIC [MYKAD_01]"),
        ("NRIC 880101145521", "NRIC [MYKAD_01]"),
        ("Ali bin Abu (880101145521)", "Ali bin Abu ([MYKAD_01])"),
        ("NRIC: 880101 14 5521", "NRIC: [MYKAD_01]"),
        ("880101 14 5521", "[MYKAD_01]"),
        ("No. K/P (Baru): 880101145521", "No. K/P (Baru): [MYKAD_01]"),
        ("I.C. No. 880101 - 14 - 5521", "I.C. No. [MYKAD_01]"),
        ("IC No. 880101\u201314\u20135521", "IC No. [MYKAD_01]"),
        ("Kad Pengenalan No. A1234567", "Kad Pengenalan No. [MYKAD_01]"),
        ("NRIC No. T/1234567", "NRIC No. [MYKAD_01]"),
        # Phones
        ("+60 12-345 6789", "[PHONE_MY_01]"),
        ("+6012-3456789", "[PHONE_MY_01]"),
        ("+60 (0)12-345 6789", "[PHONE_MY_01]"),
        ("(+60) 12-345 6789", "[PHONE_MY_01]"),
        ("(+6012-3456789) and", "([PHONE_MY_01]) and"),
        ("Tel: 60123456789", "Tel: [PHONE_MY_01]"),
        ("011-1234 5678", "[PHONE_MY_01]"),
        ("(03) 1234 5678", "[PHONE_MY_01]"),
        ("Kuching 082-123 456", "Kuching [PHONE_MY_01]"),
        # Passports, cards and accounts
        ("Passport No. A12345678", "Passport No. [PASSPORT_01]"),
        ("Pasport: E1234567X", "Pasport: [PASSPORT_01]"),
        ("Card 4111 1111 1111 1111", "Card [CARD_01]"),
        ("Akaun Bank 5140-1122-3344", "Akaun Bank [BANK_MY_01]"),
        ("SOCSO 880101145521", "SOCSO [PERKESO_01]"),
        ("FA 1234567890", "[TIN_MY_01]"),
        # A company number is not a birthday, though 2001-01-01 could be one
        ("Company No. 200101012345", "Company No. [SSM_REG_01]"),
        ("ali.0123456789@contoh.my", "[EMAIL_01]"),
    ],
)
def test_personal_data_is_masked_and_restored(text: str, masked: str) -> None:
    vault = ReversiblePIIVault()
    result, summary = vault.scrub(text)
    assert result == masked
    assert summary.redaction_count == 1
    assert vault.rehydrate(result) == text


@pytest.mark.parametrize(
    "text",
    [
        "Section 9 of the Personal Data Protection Act 2010 [Act 709]",
        "P.U. (B) 522/2024 and Act A1727",
        "RM 1,000,000.00 within 60 14-day periods",
        "2026-12-25, 01-12-2026 and 25/12/2026",
        "Purchase order 202412011234",
        "Years 2019 2020 2021 2022 2023",
        "Clause 60.1, 3000 units, 4000 hours",
        "topic 123456, PIC 880101 and IC design 7805",
        "47300 Petaling Jaya, Lot 12-34-56",
        "Hotline 1-300-88-1234",
    ],
)
def test_ordinary_numbers_stay_readable(text: str) -> None:
    assert ReversiblePIIVault().scrub(text)[0] == text


def test_one_person_written_in_two_ways_is_never_left_readable() -> None:
    vault = ReversiblePIIVault()
    text = "NRIC 880101-14-5521, later quoted as 880101145521 and again 880101-14-5521"
    masked, summary = vault.scrub(text)
    assert masked == "NRIC [MYKAD_01], later quoted as [MYKAD_02] and again [MYKAD_01]"
    assert summary.entity_counts == {"MY_NRIC": 2}
    assert vault.rehydrate(masked) == text


def test_new_tokens_never_repeat_text_that_was_there_before() -> None:
    vault = ReversiblePIIVault()
    text = "[MYKAD_01] is a heading; NRIC 880101-14-5521"
    masked, _ = vault.scrub(text)
    assert masked == "[MYKAD_01] is a heading; NRIC [MYKAD_02]"
    assert vault.rehydrate(masked) == text


@pytest.mark.parametrize(
    "piece", ["a.", "1", "1 ", "Account ", "IC No ", "(+60", "880101-", "A/", "a@"]
)
def test_scrubbing_time_grows_with_the_length_not_its_square(piece: str) -> None:
    text = piece * (200_000 // len(piece)) + "@"
    start = time.perf_counter()
    ReversiblePIIVault().scrub(text)
    assert time.perf_counter() - start < 3.0
