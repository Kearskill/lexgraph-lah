"""Formal & Hypothesis property tests for RFC 6962 Merkle audit proofs."""

from __future__ import annotations

import io
import zipfile
from datetime import date

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from lexgraph_lah.attestation.bundle import build_lexpack_bundle, verify_lexpack_bundle
from lexgraph_lah.attestation.merkle import (
    EMPTY_TREE_HASH,
    build_ledger_merkle_proof,
    compute_merkle_root,
    generate_consistency_proof,
    generate_inclusion_proof,
    merkle_leaf_hash,
    merkle_node_hash,
    sign_tree_head,
)
from lexgraph_lah.attestation.merkle_verify import (
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_signed_tree_head,
)
from lexgraph_lah.schemas.domain import ComplianceAttestationManifest
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    Ed25519AttestationSigner,
)


def test_rfc6962_domain_separation_and_empty_tree() -> None:
    payload = b"0123456789abcdef" * 4  # 64 bytes
    left, right = payload[:32], payload[32:]
    assert merkle_leaf_hash(payload) != merkle_node_hash(left, right)
    assert compute_merkle_root([]) == EMPTY_TREE_HASH


@settings(max_examples=25, deadline=None)
@given(
    n=st.integers(min_value=1, max_value=64),
    data=st.data(),
)
def test_rfc6962_inclusion_and_consistency_arbitrary_sizes(
    n: int, data: st.DataObject
) -> None:
    leaves = [f"manifest-{i}".encode() for i in range(n)]
    root_hex = compute_merkle_root(leaves).hex()
    idx = data.draw(st.integers(min_value=0, max_value=n - 1))
    proof = generate_inclusion_proof(idx, leaves)
    assert verify_inclusion_proof(leaves[idx], idx, n, proof, root_hex) is True
    # Single-bit tamper must fail
    tampered = bytes([leaves[idx][0] ^ 1]) + leaves[idx][1:]
    assert verify_inclusion_proof(tampered, idx, n, proof, root_hex) is False
    if proof:
        bad_h = bytes.fromhex(proof[0])
        bad_proof = [
            (bytes([bad_h[0] ^ 1]) + bad_h[1:]).hex(),
            *proof[1:],
        ]
        assert verify_inclusion_proof(leaves[idx], idx, n, bad_proof, root_hex) is False

    old_m = data.draw(st.integers(min_value=1, max_value=n))
    old_root_hex = compute_merkle_root(leaves[:old_m]).hex()
    cproof = generate_consistency_proof(old_m, n, leaves)
    assert verify_consistency_proof(old_m, n, old_root_hex, root_hex, cproof) is True
    if old_m < n:
        bad_root = (
            bytes([bytes.fromhex(old_root_hex)[0] ^ 1])
            + bytes.fromhex(old_root_hex)[1:]
        ).hex()
        assert verify_consistency_proof(old_m, n, bad_root, root_hex, cproof) is False


def test_rfc6962_lexpack_roundtrip_and_legacy_compat() -> None:
    signer = Ed25519AttestationSigner(seed="merkle-test-seed")
    led = AttestationLedger(db_path=":memory:", signer=signer)
    ids: list[str] = []
    for i in range(5):
        m = ComplianceAttestationManifest(
            document_id=f"MERKLE-DOC-{i}",
            input_doc_sha256=f"{i:064d}",
            graph_state_hash=f"{i + 10:064d}",
            as_of_date=date(2026, 9, 15),
            regimes=["ACT_709"],
            territorial_scope="All Malaysia",
            is_verified_grounded=True,
        )
        ids.append(led.record(m, tenant_id=f"tenant-{i % 2}").manifest_id)

    assert led.get_record_tenant_id(ids[0]) == "tenant-0"
    assert led.get_record_tenant_id(ids[1]) == "tenant-1"

    proof = build_ledger_merkle_proof(led, ids[3])
    assert verify_signed_tree_head(proof.signed_tree_head, signer.public_key_pem())
    assert proof.tree_size == 5 and proof.leaf_index == 3

    bundle = build_lexpack_bundle(ids[3], ledger=led)
    res = verify_lexpack_bundle(bundle)
    assert res["verified"] is True
    assert res["merkle"]["present"] is True
    assert res["merkle"]["verified"] is True
    assert res["checks"]["merkle_inclusion_valid"] is True

    # Tamper consistency edge: old_size > new_size must reject
    with pytest.raises(ValueError):
        generate_consistency_proof(6, 5, [b"a"] * 5)

    # Confirm merkle_proof.json is embedded inside archive
    with zipfile.ZipFile(io.BytesIO(bundle)) as zf:
        assert "merkle_proof.json" in zf.namelist()
    # Confirm sign_tree_head works cleanly on empty list
    empty_sth = sign_tree_head([], signer)
    assert empty_sth.root_hash_sha256 == EMPTY_TREE_HASH.hex()
    assert verify_signed_tree_head(empty_sth, signer.public_key_pem()) is True


def test_rfc6962_boundary_and_malformed_proof_rejections() -> None:
    from lexgraph_lah.attestation.merkle_verify import verify_merkle_proof_bundle

    leaves = [b"leaf-0", b"leaf-1", b"leaf-2"]
    root_hex = compute_merkle_root(leaves).hex()
    proof = generate_inclusion_proof(1, leaves)

    # generate_inclusion_proof / generate_consistency_proof bounds
    with pytest.raises(IndexError):
        generate_inclusion_proof(-1, leaves)
    with pytest.raises(IndexError):
        generate_inclusion_proof(3, leaves)
    assert generate_consistency_proof(0, 2, leaves) == []
    assert generate_consistency_proof(2, 2, leaves) == []
    with pytest.raises(ValueError):
        generate_consistency_proof(-1, 2, leaves)

    # verify_inclusion_proof bounds, bad hex, wrong length, extra path node
    assert verify_inclusion_proof(b"x", 0, 0, [], EMPTY_TREE_HASH.hex()) is False
    assert verify_inclusion_proof(leaves[0], -1, 3, proof, root_hex) is False
    assert verify_inclusion_proof(leaves[0], 3, 3, proof, root_hex) is False
    assert (
        verify_inclusion_proof(leaves[0], 1, 1, [], merkle_leaf_hash(leaves[0]).hex())
        is False
    )
    assert verify_inclusion_proof(leaves[0], 0, 1, ["00" * 32], root_hex) is False
    assert verify_inclusion_proof(leaves[1], 1, 3, ["not-hex"], root_hex) is False
    assert verify_inclusion_proof(leaves[1], 1, 3, ["aa" * 16], root_hex) is False

    # verify_consistency_proof bounds & edge cases
    assert verify_consistency_proof(-1, 2, root_hex, root_hex, []) is False
    assert verify_consistency_proof(3, 2, root_hex, root_hex, []) is False
    assert verify_consistency_proof(0, -1, EMPTY_TREE_HASH.hex(), root_hex, []) is False
    assert verify_consistency_proof(0, 2, EMPTY_TREE_HASH.hex(), root_hex, []) is True
    assert verify_consistency_proof(0, 2, root_hex, root_hex, []) is False
    assert (
        verify_consistency_proof(0, 2, EMPTY_TREE_HASH.hex(), root_hex, ["00" * 32])
        is False
    )
    assert verify_consistency_proof(2, 2, root_hex, root_hex, []) is True
    assert verify_consistency_proof(2, 2, root_hex, "00" * 32, []) is False
    assert verify_consistency_proof(2, 2, root_hex, root_hex, ["00" * 32]) is False
    assert verify_consistency_proof(1, 3, root_hex, root_hex, []) is False
    assert verify_consistency_proof(1, 3, "zz", root_hex, ["00" * 32]) is False
    assert verify_consistency_proof(1, 3, "00" * 16, root_hex, ["00" * 32]) is False
    short_root = b"\x00" * 16
    h2 = merkle_leaf_hash(b"leaf-1")
    forged_new = merkle_node_hash(short_root, h2).hex()
    assert (
        verify_consistency_proof(1, 2, short_root.hex(), forged_new, [h2.hex()])
        is False
    )
    assert verify_consistency_proof(1, 3, root_hex, root_hex, ["00" * 16]) is False

    # verify_merkle_proof_bundle edge checks (tree_size mismatch, leaf_hash mismatch, bad payload)
    signer = Ed25519AttestationSigner(seed="merkle-edge-seed")
    sth = sign_tree_head(leaves, signer)
    payload = {
        "signed_tree_head": sth.model_dump(mode="json"),
        "leaf_index": 1,
        "tree_size": 3,
        "leaf_hash_sha256": merkle_leaf_hash(leaves[1]).hex(),
        "audit_path": proof,
    }
    ok, reasons = verify_merkle_proof_bundle(
        payload, signer.public_key_pem(), leaves[1]
    )
    assert ok is True and reasons == []
    bad_leaf = {**payload, "leaf_hash_sha256": "00" * 32}
    ok2, r2 = verify_merkle_proof_bundle(bad_leaf, signer.public_key_pem(), leaves[1])
    assert ok2 is False and any("leaf_hash" in x for x in r2)
    no_leaf = {k: v for k, v in payload.items() if k != "leaf_hash_sha256"}
    ok3, _ = verify_merkle_proof_bundle(no_leaf, signer.public_key_pem(), leaves[1])
    assert ok3 is True
    bad_sz = {**payload, "tree_size": 2}
    ok4, r4 = verify_merkle_proof_bundle(bad_sz, signer.public_key_pem(), leaves[1])
    assert ok4 is False and any("tree_size" in x for x in r4)
    ok5, r5 = verify_merkle_proof_bundle({}, signer.public_key_pem(), leaves[1])
    assert ok5 is False and any("Malformed" in x for x in r5)
