"""Offline RFC 6962 Merkle inclusion, consistency & SignedTreeHead verifier."""

from __future__ import annotations

import base64
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from lexgraph_lah.attestation.merkle import (
    EMPTY_TREE_HASH,
    SignedTreeHead,
    merkle_leaf_hash,
    merkle_node_hash,
    tree_head_signing_message,
)


def verify_inclusion_proof(
    leaf_data: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path: list[str],
    root_hash_hex: str,
) -> bool:
    """Verifies RFC 6962 Section 2.1.1 Merkle inclusion proof in O(log N)."""
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    fn, sn = leaf_index, tree_size - 1
    r = merkle_leaf_hash(leaf_data)
    for p_hex in audit_path:
        if sn == 0:
            return False
        try:
            p = bytes.fromhex(p_hex)
        except ValueError:
            return False
        if len(p) != 32:
            return False
        if (fn & 1) or fn == sn:
            r = merkle_node_hash(p, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = merkle_node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == root_hash_hex.lower()


def verify_consistency_proof(
    old_size: int,
    new_size: int,
    old_root_hex: str,
    new_root_hex: str,
    proof: list[str],
) -> bool:
    """Verifies RFC 6962 Section 2.1.2 append-only consistency proof."""
    if old_size < 0 or new_size < old_size:
        return False
    if old_size == 0:
        return len(proof) == 0 and old_root_hex.lower() == EMPTY_TREE_HASH.hex()
    if old_size == new_size:
        return len(proof) == 0 and old_root_hex.lower() == new_root_hex.lower()
    if not proof:
        return False
    try:
        nodes = [bytes.fromhex(h) for h in proof]
        old_root_b = bytes.fromhex(old_root_hex)
    except ValueError:
        return False
    if any(len(n) != 32 for n in nodes) or len(old_root_b) != 32:
        return False
    # RFC 6962 Section 2.1.2: prepend old_root when old_size is a power of 2
    if (old_size & (old_size - 1)) == 0:
        nodes = [old_root_b, *nodes]
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = nodes[0]
    for c in nodes[1:]:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            fr = merkle_node_hash(c, fr)
            sr = merkle_node_hash(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = merkle_node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return (
        sn == 0
        and fr.hex() == old_root_hex.lower()
        and sr.hex() == new_root_hex.lower()
    )


def verify_signed_tree_head(sth: SignedTreeHead, pubkey_pem: str | bytes) -> bool:
    """Verifies Ed25519 signature over SignedTreeHead."""
    raw_pem = pubkey_pem.encode("utf-8") if isinstance(pubkey_pem, str) else pubkey_pem
    try:
        key = serialization.load_pem_public_key(raw_pem)
        if not isinstance(key, Ed25519PublicKey):
            return False
        sig = base64.b64decode(sth.signature_b64, validate=True)
        msg = tree_head_signing_message(
            sth.tree_size, sth.timestamp_utc, sth.root_hash_sha256
        )
        key.verify(sig, msg)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def verify_merkle_proof_bundle(
    payload: dict[str, Any],
    pubkey_pem: str | bytes,
    expected_leaf_data: bytes,
) -> tuple[bool, list[str]]:
    """Validates embedded `merkle_proof.json` STH signature & RFC 6962 inclusion path."""
    reasons: list[str] = []
    try:
        sth = SignedTreeHead.model_validate(payload["signed_tree_head"])
        leaf_index = int(payload["leaf_index"])
        tree_size = int(payload["tree_size"])
        audit_path = [str(h) for h in payload["audit_path"]]
        claimed_leaf = str(payload.get("leaf_hash_sha256") or "")
    except (KeyError, ValueError, TypeError) as exc:
        return False, [f"Malformed merkle_proof.json payload: {exc}"]
    if tree_size != sth.tree_size:
        reasons.append("Merkle tree_size mismatch vs SignedTreeHead.")
    if not verify_signed_tree_head(sth, pubkey_pem):
        reasons.append("SignedTreeHead Ed25519 signature verification failed.")
    if (
        claimed_leaf
        and claimed_leaf.lower() != merkle_leaf_hash(expected_leaf_data).hex()
    ):
        reasons.append("Merkle leaf_hash_sha256 mismatch vs bundle manifest.")
    if not verify_inclusion_proof(
        expected_leaf_data, leaf_index, tree_size, audit_path, sth.root_hash_sha256
    ):
        reasons.append("RFC 6962 Merkle inclusion proof verification failed.")
    return len(reasons) == 0, reasons
