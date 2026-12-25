"""A section number is a reference to a law. The same digits in a price are not."""

from __future__ import annotations

from datetime import date

import pytest

from lexgraph_lah.deal_room.conflict_solver import verify_deal_room_coherence
from lexgraph_lah.schemas.domain import DealRoomDocumentInput, DealRoomVerifyRequest

ABROAD = "outside Malaysia (Act 709 s. 129)"
SHARED = "shared under Act 864"
UPSTREAM = (
    "Data Processing Agreement. The Processor shall process personal data only as the "
    "Controller instructs. {} The Processor shall notify the Controller of a personal "
    "data breach within 24 hours."
)
BELOW = (
    "Sub-Processor Agreement. The Sub-Processor shall process personal data for the "
    "Processor. {} The Sub-Processor shall notify the Processor of a personal data "
    "breach within 4 hours."
)


def _gaps(upstream: str, below: str) -> str:
    packet = DealRoomVerifyRequest(
        documents=[
            DealRoomDocumentInput(
                doc_id="DPA", raw_text=UPSTREAM.format(upstream), doc_role="DPA"
            ),
            DealRoomDocumentInput(
                doc_id="SUB",
                raw_text=BELOW.format(below),
                doc_role="SUBPROCESSOR_FLOWDOWN",
            ),
        ],
        as_of_date=date(2026, 12, 25),
        regimes=["ACT_709"],
    )
    conflicts = verify_deal_room_coherence(packet).conflicts
    return " ".join(c.description for c in conflicts)


@pytest.mark.parametrize(
    ("upstream", "below", "missing"),
    [
        ("Transfers abroad follow section 129.", "The fee is RM 129,000.", True),
        ("Transfers abroad follow s. 129.", "Transfers follow s.129(3).", False),
        ("Pemindahan mengikut seksyen 129.", "Pemindahan ikut seksyen 129.", False),
        ("The fee is RM 1,129 a month.", "", False),
    ],
)
def test_section_129_is_not_a_price(upstream: str, below: str, missing: bool) -> None:
    assert (ABROAD in _gaps(upstream, below)) is missing


@pytest.mark.parametrize(
    ("upstream", "below", "missing"),
    [
        ("Shared data is protected as Act 864 requires.", "Call 03-864 1290.", True),
        ("Shared data is protected as Act 864 requires.", "Act 864 applies.", False),
        ("Call 03-864 1290.", "", False),
    ],
)
def test_act_864_is_not_a_phone_number(
    upstream: str, below: str, missing: bool
) -> None:
    assert (SHARED in _gaps(upstream, below)) is missing
