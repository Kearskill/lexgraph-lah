"""Portable `.lexpack.zip` air-gapped evidence bundle builder & offline verifier."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import uuid
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from lexgraph_lah.attestation.merkle import (
    build_ledger_merkle_proof,
    canonical_ledger_leaf_bytes,
)
from lexgraph_lah.attestation.merkle_verify import verify_merkle_proof_bundle
from lexgraph_lah.core.ooxml import canonical_json_bytes, write_deterministic_zip
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security import attestation_ledger as _al
from lexgraph_lah.security.doc_firewall import ZipBombError, validate_zip_archive_safety
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import (
    ComplianceSpanRecord,
    measure_latency_ms,
    telemetry_registry,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

BUNDLE_VERSION = "1.0"
_REQUIRED_RAW = (
    "manifest.json signature.ed25519 public_key.pem "
    "statutory_snapshot.json verification_instructions.txt"
)
_REQUIRED_BUNDLE_FILES = tuple(_REQUIRED_RAW.split())
_CHECKS_RAW = (
    "archive_safe required_files_present bundle_ed25519_valid "
    "bundle_files_sha256_valid manifest_sha256_valid chain_hash_valid "
    "ledger_tip_signature_valid statutory_snapshot_valid"
)
_CHAIN_KEYS_RAW = (
    "input_doc_sha256 graph_state_hash manifest_sha256 prev_chain_hash chain_hash"
)
_FINOPS_KEYS_RAW = (
    "total_tokens estimated_cost_usd estimated_cost_myr model_used telemetry_snapshot"
)
_M_KEYS_RAW = (
    "manifest_id document_id input_doc_sha256 graph_state_hash as_of_date regimes "
    "territorial_scope is_verified_grounded retry_count estimated_cost_usd "
    "estimated_cost_myr total_tokens model_used trace_id citation_span_ids"
)
_M_KEYS = set(_M_KEYS_RAW.split())
_C_KEYS = (_M_KEYS - {"trace_id", "citation_span_ids"}) | {
    "manifest_sha256",
    "prev_chain_hash",
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _collect_statutory_snapshot(
    *, citation_span_ids: list[str], store: TemporalGraphStore
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    target, matched = set(citation_span_ids), set[str]()
    for nid, node in sorted(store.nodes.items()):
        if any(sp.span_id in target for sp in node.source_spans):
            matched.add(nid)
            if node.translation_node_id in store.nodes:
                matched.add(node.translation_node_id)
    entries, digests = list[dict[str, Any]](), dict[str, str]()
    for nid in sorted(matched):
        nd = store.nodes[nid]
        ef = (nd.effective_from or nd.valid_from).isoformat()
        et = nd.effective_to.isoformat() if nd.effective_to else None
        for sp in nd.source_spans:
            if sp.span_id in digests:
                continue
            cl = sp.text.strip()
            dig = _sha(cl.encode("utf-8")) if cl else sp.content_sha256
            digests[sp.span_id] = dig
            entries.append(
                {
                    "span_id": sp.span_id,
                    "node_id": nd.node_id,
                    "act_name": nd.act_name,
                    "act_number": sp.act_number,
                    "section_id": sp.section_id,
                    "canonical_citation": sp.canonical_citation,
                    "language": sp.language,
                    "effective_from": ef,
                    "effective_to": et,
                    "gazette_ref": nd.gazette_ref,
                    "content_sha256": dig,
                    "text": sp.text,
                }
            )
    return entries, digests


def build_lexpack_bundle(
    manifest_id: str,
    *,
    ledger: _al.AttestationLedger | None = None,
    store: TemporalGraphStore | None = None,
    docx_bytes: bytes | None = None,
    tenant_id: str = "default-tenant",
    extra_files: dict[str, bytes] | None = None,
) -> bytes:
    """Build a deterministic, air-gapped `.lexpack.zip` evidence bundle at 0 LLM tokens."""
    att_ledger = ledger or _al.default_attestation_ledger
    graph_store = store or get_default_temporal_store()
    with measure_latency_ms() as elapsed:
        if (seq_rec := att_ledger.get_with_seq(manifest_id)) is None:
            raise KeyError(
                f"Attestation manifest '{manifest_id}' was not found in the ledger."
            )
        seq, rec = seq_rec
        pub = att_ledger.get_public_key_info()
        snaps, span_digests = _collect_statutory_snapshot(
            citation_span_ids=rec.citation_span_ids, store=graph_store
        )
        as_of_s = rec.as_of_date.isoformat()
        instr = (
            f"lexgraph-lah Air-Gapped `.lexpack.zip` Evidence Bundle Verification Instructions\n"
            f"{'=' * 79}\nBundle Version : {BUNDLE_VERSION}\nManifest ID    : {rec.manifest_id}\n"
            f"Document ID    : {rec.document_id}\nAs-Of Date     : {as_of_s}\n"
            f"Signing Key ID : {pub.key_id} ({pub.algorithm})\nKey Fingerprint: {pub.fingerprint_sha256}\n\n"
            "Offline CLI Verification (0 network calls):\n"
            "  python -m lexgraph_lah.attestation.verify_cli --bundle <path.lexpack.zip>\n"
            "  python -m lexgraph_lah.attestation.verify_cli --bundle <path.lexpack.zip> --pubkey public_key.pem\n\n"
            "Verification Checks: Ed25519 signature.ed25519, bundle_files_sha256, manifest/chain_hash/signature_b64, statutory_snapshot SHA-256.\n"
        ).encode()
        files: dict[str, bytes] = {
            "public_key.pem": pub.public_key_pem.encode("ascii"),
            "statutory_snapshot.json": canonical_json_bytes(
                {
                    "bundle_version": BUNDLE_VERSION,
                    "manifest_id": rec.manifest_id,
                    "as_of_date": as_of_s,
                    "source_spans": snaps,
                }
            ),
            "verification_instructions.txt": instr,
        }
        if docx_bytes is not None:
            files["redlined_contract.docx"] = docx_bytes
        merkle_proof = build_ledger_merkle_proof(att_ledger, rec.manifest_id)
        files["merkle_proof.json"] = canonical_json_bytes(
            merkle_proof.model_dump(mode="json")
        )
        if extra_files:
            reserved = set(_REQUIRED_BUNDLE_FILES) | {"redlined_contract.docx"}
            for raw_n, content in extra_files.items():
                cn = raw_n.strip()
                if (
                    not cn
                    or any(t in cn for t in ("/", "\\", ".."))
                    or Path(cn).name != cn
                ):
                    raise ValueError(
                        f"Unsafe bundle extra filename '{raw_n}'; must be a single path segment."
                    )
                if cn in reserved:
                    raise ValueError(
                        f"Extra bundle filename '{cn}' cannot overwrite reserved artifact."
                    )
                files[cn] = content
        manifest_bytes = canonical_json_bytes(
            {
                "bundle_version": BUNDLE_VERSION,
                "manifest_id": rec.manifest_id,
                "document_id": rec.document_id,
                "seq": seq,
                "as_of_date": as_of_s,
                "regimes": rec.regimes,
                "territorial_scope": rec.territorial_scope,
                "signing_key_id": rec.signing_key_id or pub.key_id,
                "signature_algorithm": rec.signature_algorithm or "Ed25519",
                "public_key_fingerprint_sha256": pub.fingerprint_sha256,
                "chain_hashes": {k: getattr(rec, k) for k in _CHAIN_KEYS_RAW.split()},
                "statutory_source_span_digests": span_digests,
                "finops_summary": {
                    k: getattr(rec, k) for k in _FINOPS_KEYS_RAW.split()
                },
                "bundle_files_sha256": {f: _sha(c) for f, c in sorted(files.items())},
                "attestation_record": rec.model_dump(mode="json"),
            }
        )
        bundle_bytes = write_deterministic_zip(
            {
                **files,
                "manifest.json": manifest_bytes,
                "signature.ed25519": att_ledger.signer.sign(manifest_bytes),
            },
            external_attr=0o644 << 16,
        )
    tel = compute_telemetry_summary(
        0, 0, elapsed[0], 0, True, trace_id=f"lexpack-{uuid.uuid4().hex[:8]}"
    )
    telemetry_registry.record_span(
        ComplianceSpanRecord(
            span_id=tel.trace_id or "lexpack",
            document_id=rec.document_id,
            reference_date=as_of_s,
            active_statute_count=len(snaps),
            tenant_id=tenant_id,
            extra_attributes={
                "lexpack.manifest_id": rec.manifest_id,
                "lexpack.include_docx": docx_bytes is not None,
                "lexpack.bundle_bytes": len(bundle_bytes),
            },
            telemetry=tel,
            timestamp_epoch=time.time(),
        )
    )
    return bundle_bytes


def verify_lexpack_bundle(
    bundle: bytes | str | Path, *, pubkey_pem: str | bytes | None = None
) -> dict[str, Any]:
    """Offline zero-network verifier for `.lexpack.zip` evidence bundles."""
    reasons, checks = list[str](), dict.fromkeys(_CHECKS_RAW.split(), False)

    def _fail(
        msg: str, status: str = "TAMPERED", mid: str | None = None
    ) -> dict[str, Any]:
        reasons.append(msg)
        return {
            "verified": False,
            "status": status,
            "manifest_id": mid,
            "checks": checks,
            "reasons": reasons,
        }

    if isinstance(bundle, (str, Path)):
        if not (p := Path(bundle)).is_file():
            return _fail(f"Bundle file not found: {p}", "ERROR")
        bundle_bytes = p.read_bytes()
    else:
        bundle_bytes = bundle
    try:
        validate_zip_archive_safety(bundle_bytes)
        checks["archive_safe"] = True
    except ZipBombError as exc:
        return _fail(f"ZIP safety failure: {exc}")
    try:
        with zipfile.ZipFile(io.BytesIO(bundle_bytes), "r") as zf:
            names = set(zf.namelist())
            if missing := [r for r in _REQUIRED_BUNDLE_FILES if r not in names]:
                return _fail(f"Missing required bundle file(s): {', '.join(missing)}")
            checks["required_files_present"] = True
            manifest_bytes, sig_bytes = (
                zf.read("manifest.json"),
                zf.read("signature.ed25519"),
            )
            emb_pub, snap_bytes = (
                zf.read("public_key.pem"),
                zf.read("statutory_snapshot.json"),
            )
            file_map = {
                n: zf.read(n)
                for n in names
                if n not in {"manifest.json", "signature.ed25519"}
            }
    except zipfile.BadZipFile as exc:
        return _fail(f"Malformed ZIP archive: {exc}")
    try:
        obj = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _fail(f"Invalid manifest.json JSON: {exc}")
    mid = str(obj.get("manifest_id") or "")
    raw_pub = (
        pubkey_pem.encode("utf-8")
        if isinstance(pubkey_pem, str)
        else (pubkey_pem if pubkey_pem is not None else emb_pub)
    )
    try:
        key = serialization.load_pem_public_key(raw_pub)
    except (ValueError, TypeError) as exc:
        return _fail(f"Invalid Ed25519 public key: {exc}", mid=mid or None)
    if not isinstance(key, Ed25519PublicKey):
        return _fail(
            "Invalid Ed25519 public key: Public key is not an Ed25519 key.",
            mid=mid or None,
        )
    if pubkey_pem is not None and _sha(raw_pub.strip()) != _sha(emb_pub.strip()):
        reasons.append(
            "Bundled public_key.pem does not match explicitly supplied --pubkey."
        )
    try:
        key.verify(sig_bytes, manifest_bytes)
        checks["bundle_ed25519_valid"] = True
    except InvalidSignature:
        reasons.append(
            "Ed25519 signature.ed25519 verification failed for manifest.json."
        )

    decl = obj.get("bundle_files_sha256")
    files_ok = isinstance(decl, dict) and bool(decl)
    if not files_ok:
        reasons.append("manifest.json missing bundle_files_sha256 map.")
    else:
        for fn, exp in decl.items():
            if fn not in file_map:
                reasons.append(f"Declared bundle file missing from archive: {fn}")
                files_ok = False
            elif _sha(file_map[fn]) != str(exp):
                reasons.append(f"SHA-256 mismatch for bundled file '{fn}'.")
                files_ok = False
    checks["bundle_files_sha256_valid"] = files_ok

    try:
        rec = _d.AttestationLedgerRecord(**obj["attestation_record"])
        seq, ch = int(obj["seq"]), obj.get("chain_hashes") or {}
        if (
            _al.compute_manifest_sha256(
                _d.ComplianceAttestationManifest(**rec.model_dump(include=_M_KEYS))
            )
            == rec.manifest_sha256
            == ch.get("manifest_sha256")
        ):
            checks["manifest_sha256_valid"] = True
        else:
            reasons.append("Canonical ComplianceAttestationManifest SHA-256 mismatch.")
        if (
            _al.compute_chain_hash(
                seq=seq,
                **rec.model_dump(include=_C_KEYS),
                citation_span_ids=sorted(set(rec.citation_span_ids)),
            )
            == rec.chain_hash
            == ch.get("chain_hash")
        ):
            checks["chain_hash_valid"] = True
        else:
            reasons.append("AttestationLedgerRecord chain_hash mismatch.")
        key.verify(
            base64.b64decode(rec.signature_b64, validate=True),
            _al.build_chain_tip_signing_message(
                seq=seq,
                manifest_id=rec.manifest_id,
                manifest_sha256=rec.manifest_sha256,
                chain_hash=rec.chain_hash,
            ),
        )
        checks["ledger_tip_signature_valid"] = True
    except (KeyError, ValueError, TypeError, InvalidSignature) as exc:
        reasons.append(f"Ledger record cryptographic verification failed: {exc}")

    try:
        so = json.loads(snap_bytes.decode("utf-8"))
        spans, exp_d = so.get("source_spans"), obj.get("statutory_source_span_digests")
        if not isinstance(spans, list) or not isinstance(exp_d, dict):
            raise TypeError("Missing source_spans or statutory_source_span_digests.")
        seen, snap_ok = set[str](), True
        for sp in spans:
            sid, txt, dh = (
                str(sp.get("span_id") or ""),
                str(sp.get("text") or "").strip(),
                str(sp.get("content_sha256") or ""),
            )
            act = _sha(txt.encode("utf-8")) if txt else dh
            if act != dh:
                reasons.append(
                    f"Statutory SourceSpan '{sid}' verbatim text SHA-256 mismatch."
                )
                snap_ok = False
            if sid in exp_d and exp_d[sid] != act:
                reasons.append(
                    f"Statutory SourceSpan '{sid}' digest differs from manifest digest."
                )
                snap_ok = False
            seen.add(sid)
        for sid in exp_d:
            if sid not in seen:
                reasons.append(
                    f"Expected statutory SourceSpan '{sid}' missing from statutory_snapshot.json."
                )
                snap_ok = False
        checks["statutory_snapshot_valid"] = snap_ok
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
        reasons.append(f"Invalid statutory_snapshot.json: {exc}")

    merkle_info: dict[str, Any] = {"present": False, "verified": False}
    if "merkle_proof.json" in file_map:
        try:
            mp_obj = json.loads(file_map["merkle_proof.json"].decode("utf-8"))
            leaf_b = canonical_ledger_leaf_bytes(
                seq=int(obj["seq"]),
                manifest_id=rec.manifest_id,
                manifest_sha256=rec.manifest_sha256,
                chain_hash=rec.chain_hash,
            )
            m_ok, m_reasons = verify_merkle_proof_bundle(mp_obj, raw_pub, leaf_b)
            checks["merkle_inclusion_valid"] = m_ok
            reasons.extend(m_reasons)
            sth_obj = mp_obj.get("signed_tree_head") or {}
            merkle_info = {
                "present": True,
                "verified": m_ok,
                "root_hash_sha256": sth_obj.get("root_hash_sha256"),
                "leaf_index": mp_obj.get("leaf_index"),
                "tree_size": mp_obj.get("tree_size"),
            }
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            KeyError,
            ValueError,
            TypeError,
        ) as exc:
            checks["merkle_inclusion_valid"] = False
            reasons.append(f"Invalid merkle_proof.json: {exc}")

    verified = all(checks.values()) and not reasons
    return {
        "verified": verified,
        "status": "VERIFIED" if verified else "TAMPERED",
        "manifest_id": mid or None,
        "as_of_date": obj.get("as_of_date"),
        "checks": checks,
        "merkle": merkle_info,
        "reasons": reasons,
    }
