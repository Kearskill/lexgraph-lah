"""RFC 6962 Certificate-Transparency Merkle tree, proofs & Ed25519 SignedTreeHead."""

from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field

from lexgraph_lah.core.ooxml import canonical_json_bytes

if TYPE_CHECKING:
    from lexgraph_lah.security.attestation_ledger import (
        AttestationLedger,
        AttestationSigner,
    )

LEAF_PREFIX, NODE_PREFIX = b"\x00", b"\x01"
EMPTY_TREE_HASH = hashlib.sha256(b"").digest()


class SignedTreeHead(BaseModel):
    """Ed25519-signed RFC 6962 Merkle Tree Head checkpoint."""

    tree_size: int
    timestamp_utc: str
    root_hash_sha256: str
    key_id: str
    signature_b64: str


class MerkleInclusionProof(BaseModel):
    """Logarithmic O(log N) inclusion proof exposing only opaque sibling hashes."""

    manifest_id: str
    leaf_index: int
    tree_size: int
    leaf_hash_sha256: str
    audit_path: list[str] = Field(default_factory=list)
    signed_tree_head: SignedTreeHead


class MerkleConsistencyProof(BaseModel):
    """RFC 6962 append-only consistency proof between two tree sizes."""

    old_size: int
    new_size: int
    old_root_sha256: str
    new_root_sha256: str
    consistency_path: list[str] = Field(default_factory=list)


def merkle_leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def largest_pow2_lt(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _mth(hashes: list[bytes]) -> bytes:
    n = len(hashes)
    if n == 0:
        return EMPTY_TREE_HASH
    if n == 1:
        return hashes[0]
    k = largest_pow2_lt(n)
    return merkle_node_hash(_mth(hashes[:k]), _mth(hashes[k:]))


def compute_merkle_root(leaves: list[bytes]) -> bytes:
    return _mth([merkle_leaf_hash(d) for d in leaves])


def _audit_path(idx: int, hashes: list[bytes]) -> list[bytes]:
    n = len(hashes)
    if n <= 1:
        return []
    k = largest_pow2_lt(n)
    if idx < k:
        return [*_audit_path(idx, hashes[:k]), _mth(hashes[k:])]
    return [*_audit_path(idx - k, hashes[k:]), _mth(hashes[:k])]


def generate_inclusion_proof(leaf_index: int, leaves: list[bytes]) -> list[str]:
    if leaf_index < 0 or leaf_index >= len(leaves):
        raise IndexError(f"leaf_index {leaf_index} out of range for {len(leaves)}.")
    return [
        h.hex() for h in _audit_path(leaf_index, [merkle_leaf_hash(d) for d in leaves])
    ]


def _subproof(m: int, hashes: list[bytes], start: bool) -> list[bytes]:
    n = len(hashes)
    if m == n:
        return [] if start else [_mth(hashes)]
    k = largest_pow2_lt(n)
    if m <= k:
        return [*_subproof(m, hashes[:k], start), _mth(hashes[k:])]
    return [*_subproof(m - k, hashes[k:], False), _mth(hashes[:k])]


def generate_consistency_proof(
    old_size: int, new_size: int, leaves: list[bytes]
) -> list[str]:
    if not (0 <= old_size <= new_size <= len(leaves)):
        raise ValueError(
            f"Invalid sizes: old={old_size} new={new_size} len={len(leaves)}."
        )
    if old_size == 0 or old_size == new_size:
        return []
    return [
        h.hex()
        for h in _subproof(
            old_size, [merkle_leaf_hash(d) for d in leaves[:new_size]], True
        )
    ]


def tree_head_signing_message(
    tree_size: int, timestamp_utc: str, root_hash_sha256: str
) -> bytes:
    return canonical_json_bytes(
        {
            "tree_size": tree_size,
            "timestamp_utc": timestamp_utc,
            "root_hash_sha256": root_hash_sha256,
        }
    )


def sign_tree_head(
    leaves: list[bytes], signer: AttestationSigner, *, timestamp_utc: str | None = None
) -> SignedTreeHead:
    ts = timestamp_utc or datetime.now(UTC).isoformat()
    root_hex = compute_merkle_root(leaves).hex()
    sig = signer.sign(tree_head_signing_message(len(leaves), ts, root_hex))
    return SignedTreeHead(
        tree_size=len(leaves),
        timestamp_utc=ts,
        root_hash_sha256=root_hex,
        key_id=signer.key_id,
        signature_b64=base64.b64encode(sig).decode("ascii"),
    )


def canonical_ledger_leaf_bytes(
    *, seq: int, manifest_id: str, manifest_sha256: str, chain_hash: str
) -> bytes:
    return canonical_json_bytes(
        {
            "seq": seq,
            "manifest_id": manifest_id,
            "manifest_sha256": manifest_sha256,
            "chain_hash": chain_hash,
        }
    )


def build_ledger_merkle_proof(
    ledger: AttestationLedger, manifest_id: str
) -> MerkleInclusionProof:
    rows: list[dict[str, Any]] = ledger.list_rows_ordered()
    leaves = [
        canonical_ledger_leaf_bytes(
            seq=int(r["seq"]),
            manifest_id=str(r["manifest_id"]),
            manifest_sha256=str(r["manifest_sha256"]),
            chain_hash=str(r["chain_hash"]),
        )
        for r in rows
    ]
    idx = next(
        (i for i, r in enumerate(rows) if str(r["manifest_id"]) == manifest_id), None
    )
    if idx is None:
        raise KeyError(f"Manifest '{manifest_id}' not found in attestation ledger.")
    sth = sign_tree_head(
        leaves, ledger.signer, timestamp_utc=str(rows[-1]["recorded_at"])
    )
    return MerkleInclusionProof(
        manifest_id=manifest_id,
        leaf_index=idx,
        tree_size=len(leaves),
        leaf_hash_sha256=merkle_leaf_hash(leaves[idx]).hex(),
        audit_path=generate_inclusion_proof(idx, leaves),
        signed_tree_head=sth,
    )
