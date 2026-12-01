"""
Backwards-compatible re-export wrapper for Multi-Document Deal-Room Coherence.

Canonical implementation lives in `lexgraph_lah.deal_room`.
"""

from __future__ import annotations

from lexgraph_lah.deal_room.conflict_solver import (
    get_fintech_5doc_deal_room_packet,
    get_sample_deal_room_packet,
    verify_deal_room_coherence,
)
from lexgraph_lah.deal_room.ingestor import classify_deal_room_role

__all__ = [
    "classify_deal_room_role",
    "get_fintech_5doc_deal_room_packet",
    "get_sample_deal_room_packet",
    "verify_deal_room_coherence",
]
