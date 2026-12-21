"""Tamper-evident attestation ledger (SQLite WAL / PostgreSQL + SHA-256 chain + Ed25519)."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from lexgraph_lah.config import settings
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.storage.sql import SQLAdapter
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary

GENESIS_CHAIN_HASH = "0" * 64
_ATT_RAW = (
    "seq manifest_id document_id input_doc_sha256 graph_state_hash as_of_date "
    "regimes_json territorial_scope is_verified_grounded retry_count "
    "estimated_cost_usd estimated_cost_myr total_tokens model_used trace_id "
    "citation_span_ids_json manifest_sha256 prev_chain_hash chain_hash "
    "signature_b64 signing_key_id signature_algorithm recorded_at telemetry_json"
)
_ATT_KEYS = tuple(_ATT_RAW.split())
_ATT_COLS, _ATT_PH = ", ".join(_ATT_KEYS), ", ".join("?" for _ in _ATT_KEYS)
_CHAIN_FIELDS = (
    "manifest_id",
    "manifest_sha256",
    "prev_chain_hash",
    "chain_hash",
    "signature_b64",
    "signing_key_id",
    "signature_algorithm",
)


@runtime_checkable
class AttestationSigner(Protocol):
    @property
    def key_id(self) -> str: ...
    @property
    def algorithm(self) -> str: ...
    def public_key_pem(self) -> str: ...
    def public_key_raw_bytes(self) -> bytes: ...
    def sign(self, message: bytes) -> bytes: ...
    def verify(self, message: bytes, signature: bytes) -> bool: ...


class Ed25519AttestationSigner:
    """Ed25519 signer backed by PEM, deterministic seed, or ephemeral keypair."""

    def __init__(
        self,
        *,
        private_key_pem: str | None = None,
        seed: str | None = None,
        key_id: str | None = None,
    ) -> None:
        raw_pem, raw_seed = (private_key_pem or "").strip(), (seed or "").strip()
        if raw_pem:
            loaded = serialization.load_pem_private_key(
                raw_pem.encode("utf-8"), password=None
            )
            if not isinstance(loaded, Ed25519PrivateKey):
                raise ValueError(
                    "ATTESTATION_ED25519_PRIVATE_KEY_PEM must be an Ed25519 key."
                )
            self._private_key = loaded
        elif raw_seed:
            self._private_key = Ed25519PrivateKey.from_private_bytes(
                hashlib.sha256(raw_seed.encode("utf-8")).digest()
            )
        else:
            self._private_key = Ed25519PrivateKey.generate()
        self._public_key: Ed25519PublicKey = self._private_key.public_key()
        self._key_id = (
            key_id or settings.attestation_ed25519_key_id or "lexgraph-ed25519-v1"
        ).strip()

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def algorithm(self) -> str:
        return "Ed25519"

    def public_key_raw_bytes(self) -> bytes:
        return self._public_key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def public_key_pem(self) -> str:
        return self._public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")

    def sign(self, message: bytes) -> bytes:
        return self._private_key.sign(message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        try:
            self._public_key.verify(signature, message)
            return True
        except InvalidSignature:
            return False


def build_chain_tip_signing_message(
    *, seq: int, manifest_id: str, manifest_sha256: str, chain_hash: str
) -> bytes:
    """Canonical byte payload signed by Ed25519 / KMS for each ledger chain tip."""
    return _rl.canonical_json(
        {
            "seq": seq,
            "manifest_id": manifest_id,
            "manifest_sha256": manifest_sha256,
            "chain_hash": chain_hash,
        }
    ).encode()


def _manifest_basis(m: _d.ComplianceAttestationManifest) -> dict[str, Any]:
    return {
        "document_id": m.document_id,
        "input_doc_sha256": m.input_doc_sha256,
        "graph_state_hash": m.graph_state_hash,
        "as_of_date": m.as_of_date.isoformat(),
        "regimes": m.regimes,
        "total_tokens": m.total_tokens,
    }


def compute_manifest_sha256(manifest: _d.ComplianceAttestationManifest) -> str:
    """Computes the canonical SHA-256 digest of a ComplianceAttestationManifest."""
    return _rl.sha256_hex(json.dumps(_manifest_basis(manifest), sort_keys=True))


def _canon_float(val: float) -> float:
    if not math.isfinite(f := float(val)):
        raise ValueError(f"Attestation float must be finite, got {val!r}")
    return 0.0 if f == 0.0 else f


def compute_chain_hash(**kw: Any) -> str:
    """Computes the append-only hash-chain link binding a ledger row to its predecessor."""
    d = dict(kw)
    d["as_of_date"] = d["as_of_date"].isoformat()
    d["estimated_cost_usd"] = _canon_float(d["estimated_cost_usd"])
    d["estimated_cost_myr"] = _canon_float(d["estimated_cost_myr"])
    return _rl.sha256_hex(json.dumps(d, sort_keys=True))


def _chain_hash_from_obj(
    seq: int, obj: Any, prev_hash: str, msha: str | None = None
) -> str:
    return compute_chain_hash(
        seq=seq,
        manifest_id=obj.manifest_id,
        document_id=obj.document_id,
        manifest_sha256=msha if msha is not None else obj.manifest_sha256,
        input_doc_sha256=obj.input_doc_sha256,
        graph_state_hash=obj.graph_state_hash,
        as_of_date=obj.as_of_date,
        regimes=obj.regimes,
        territorial_scope=obj.territorial_scope,
        is_verified_grounded=obj.is_verified_grounded,
        retry_count=obj.retry_count,
        estimated_cost_usd=obj.estimated_cost_usd,
        estimated_cost_myr=obj.estimated_cost_myr,
        total_tokens=obj.total_tokens,
        model_used=obj.model_used,
        citation_span_ids=sorted(set(obj.citation_span_ids)),
        prev_chain_hash=prev_hash,
    )


@runtime_checkable
class AttestationStorageBackend(Protocol):
    def init_schema(self) -> None: ...
    def get_by_manifest_id(self, manifest_id: str) -> dict[str, Any] | None: ...
    def get_tail_seq_and_hash(self) -> tuple[int, str] | None: ...
    def insert_row(self, row_data: dict[str, Any]) -> None: ...
    def list_rows(self) -> list[dict[str, Any]]: ...
    def clear(self) -> None: ...
    def close(self) -> None: ...


class _SQLAttestationBackend:
    _sql: SQLAdapter

    def _init_sql(self, adapter: SQLAdapter) -> None:
        self._sql, self._lock = adapter, adapter.lock

    @contextmanager
    def atomic_write_transaction(self) -> Iterator[None]:
        with self._sql.tx():
            yield

    def init_schema(self) -> None:
        self._sql.ensure_schema(
            ("attestations",),
            extra_columns={
                "attestations": (
                    ("signature_b64", "TEXT NOT NULL DEFAULT ''"),
                    ("signing_key_id", "TEXT NOT NULL DEFAULT ''"),
                    ("signature_algorithm", "TEXT NOT NULL DEFAULT 'Ed25519'"),
                    ("tenant_id", "TEXT NOT NULL DEFAULT 'default-tenant'"),
                )
            },
        )

    def get_by_manifest_id(self, manifest_id: str) -> dict[str, Any] | None:
        rows = self._sql.fetch_dicts(
            "SELECT * FROM attestations WHERE manifest_id = ?", (manifest_id,)
        )
        return rows[0] if rows else None

    def get_tail_seq_and_hash(self) -> tuple[int, str] | None:
        row = self._sql.fetchone(
            "SELECT seq, chain_hash FROM attestations ORDER BY seq DESC LIMIT 1"
        )
        if row is None:
            return None
        return (
            (int(row["seq"]), str(row["chain_hash"]))
            if isinstance(row, dict)
            else (int(row[0]), str(row[1]))
        )

    def insert_row(self, row_data: dict[str, Any]) -> None:
        with self._sql.tx():
            self._sql.execute(
                f"INSERT INTO attestations ({_ATT_COLS}) VALUES ({_ATT_PH})",
                tuple(row_data[k] for k in _ATT_KEYS),
            )

    def list_rows(self) -> list[dict[str, Any]]:
        return self._sql.fetch_dicts("SELECT * FROM attestations ORDER BY seq ASC")

    def clear(self) -> None:
        self._sql.delete_where("attestations")

    def close(self) -> None:
        self._sql.close()


class SQLiteAttestationBackend(_SQLAttestationBackend):
    """Thread-safe SQLite WAL storage backend for append-only attestation rows."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self._init_sql(SQLAdapter("sqlite", db_path=self.db_path, row_factory=True))
        assert self._sql._sqlite_conn is not None
        self.conn = self._sql._sqlite_conn


class PostgresAttestationBackend(_SQLAttestationBackend):
    """Multi-replica PostgreSQL storage backend for `AttestationLedger`."""

    def __init__(
        self, dsn: str, *, connection_factory: Callable[[], Any] | None = None
    ) -> None:
        self._dsn, self._connection_factory = dsn, connection_factory
        self._init_sql(
            SQLAdapter("postgres", dsn=dsn, connection_factory=connection_factory)
        )

    def _get_conn(self) -> Any:
        return self._sql.conn


def _apply_chain_fields(
    manifest: _d.ComplianceAttestationManifest, rec: _d.AttestationLedgerRecord
) -> None:
    for f in _CHAIN_FIELDS:
        setattr(manifest, f, getattr(rec, f))


class AttestationLedger:
    """Thread-safe append-only SHA-256 + Ed25519 attestation ledger."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        signer: AttestationSigner | None = None,
        backend: AttestationStorageBackend | None = None,
        postgres_dsn: str | None = None,
    ) -> None:
        self._db_path = str(db_path)
        self._signer: AttestationSigner = signer or Ed25519AttestationSigner(
            private_key_pem=settings.attestation_ed25519_private_key_pem or None,
            seed=settings.lexgraph_attestation_seed or None,
            key_id=settings.attestation_ed25519_key_id,
        )
        pg_active = postgres_dsn or (
            settings.attestation_backend.strip().lower() == "postgres"
            and settings.attestation_postgres_dsn.strip()
        )
        self._backend: AttestationStorageBackend = (
            backend
            if backend is not None
            else PostgresAttestationBackend(pg_active)
            if pg_active
            else SQLiteAttestationBackend(self._db_path)
        )
        self._lock = (
            self._backend._lock
            if isinstance(self._backend, SQLiteAttestationBackend)
            else threading.RLock()
        )
        self._conn: sqlite3.Connection | None = (
            self._backend.conn
            if isinstance(self._backend, SQLiteAttestationBackend)
            else None
        )
        self._backend.init_schema()

    @property
    def db_path(self) -> str:
        return self._db_path

    @property
    def signer(self) -> AttestationSigner:
        return self._signer

    def get_public_key_info(self) -> _d.AttestationPublicKeyResponse:
        raw_pub = self._signer.public_key_raw_bytes()
        return _d.AttestationPublicKeyResponse(
            key_id=self._signer.key_id,
            algorithm="Ed25519",
            public_key_pem=self._signer.public_key_pem(),
            public_key_b64=base64.b64encode(raw_pub).decode("ascii"),
            fingerprint_sha256=hashlib.sha256(raw_pub).hexdigest(),
        )

    def close(self) -> None:
        with self._lock:
            self._backend.close()

    def clear(self) -> None:
        with self._lock:
            self._backend.clear()

    @staticmethod
    def _row_to_record(row: dict[str, Any]) -> _d.AttestationLedgerRecord:
        return _d.AttestationLedgerRecord(
            manifest_id=str(row["manifest_id"]),
            document_id=str(row["document_id"]),
            input_doc_sha256=str(row["input_doc_sha256"]),
            graph_state_hash=str(row["graph_state_hash"]),
            as_of_date=date.fromisoformat(str(row["as_of_date"])),
            regimes=json.loads(str(row["regimes_json"])),
            territorial_scope=str(row["territorial_scope"]),
            is_verified_grounded=bool(row["is_verified_grounded"]),
            retry_count=int(row["retry_count"]),
            estimated_cost_usd=float(row["estimated_cost_usd"]),
            estimated_cost_myr=float(row["estimated_cost_myr"]),
            total_tokens=int(row["total_tokens"]),
            model_used=row.get("model_used"),
            trace_id=row.get("trace_id"),
            citation_span_ids=json.loads(str(row["citation_span_ids_json"])),
            manifest_sha256=str(row["manifest_sha256"]),
            prev_chain_hash=str(row["prev_chain_hash"]),
            chain_hash=str(row["chain_hash"]),
            signature_b64=str(row.get("signature_b64") or ""),
            signing_key_id=str(row.get("signing_key_id") or ""),
            signature_algorithm=str(row.get("signature_algorithm") or "Ed25519"),
            recorded_at=str(row["recorded_at"]),
            telemetry_snapshot=json.loads(str(row["telemetry_json"])),
        )

    def record(
        self,
        manifest: _d.ComplianceAttestationManifest,
        telemetry: _d.TelemetrySummary | None = None,
        *,
        tenant_id: str | None = None,
    ) -> _d.AttestationLedgerRecord:
        """Append a manifest + telemetry snapshot into the signed hash-chained ledger."""
        manifest.manifest_sha256 = msha = compute_manifest_sha256(manifest)
        mid = (
            manifest.manifest_id.strip()
            or f"ATT-{msha[:10].upper()}-{uuid.uuid4().hex[:6].upper()}"
        )
        model_used = manifest.model_used or (
            telemetry.model_name if telemetry else None
        )
        tel_dict: dict[str, Any] = (
            telemetry.model_dump(mode="json") if telemetry is not None else {}
        )
        tx_ctx: AbstractContextManager[None] = (
            self._backend.atomic_write_transaction()
            if isinstance(self._backend, SQLiteAttestationBackend)
            else nullcontext()
        )
        with self._lock, tx_ctx:
            if (existing := self._backend.get_by_manifest_id(mid)) is not None:
                rec = self._row_to_record(existing)
                if (
                    rec.manifest_sha256,
                    rec.input_doc_sha256,
                    rec.graph_state_hash,
                ) == (
                    msha,
                    manifest.input_doc_sha256,
                    manifest.graph_state_hash,
                ):
                    _apply_chain_fields(manifest, rec)
                    return rec
                raise ValueError(
                    f"Manifest ID collision for '{mid}' with differing digest."
                )
            tail = self._backend.get_tail_seq_and_hash()
            seq, prev_hash = (tail[0] + 1, tail[1]) if tail else (1, GENESIS_CHAIN_HASH)
            citations = sorted(set(manifest.citation_span_ids))
            prev_mid, prev_mu = manifest.manifest_id, manifest.model_used
            manifest.manifest_id, manifest.model_used = mid, model_used
            chain_hash = _chain_hash_from_obj(seq, manifest, prev_hash, msha=msha)
            manifest.manifest_id, manifest.model_used = prev_mid, prev_mu
            sig_b64 = base64.b64encode(
                self._signer.sign(
                    build_chain_tip_signing_message(
                        seq=seq,
                        manifest_id=mid,
                        manifest_sha256=msha,
                        chain_hash=chain_hash,
                    )
                )
            ).decode("ascii")
            self._backend.insert_row(
                {
                    "seq": seq,
                    "manifest_id": mid,
                    "document_id": manifest.document_id,
                    "input_doc_sha256": manifest.input_doc_sha256,
                    "graph_state_hash": manifest.graph_state_hash,
                    "as_of_date": manifest.as_of_date.isoformat(),
                    "regimes_json": json.dumps(manifest.regimes),
                    "territorial_scope": manifest.territorial_scope,
                    "is_verified_grounded": int(bool(manifest.is_verified_grounded)),
                    "retry_count": manifest.retry_count,
                    "estimated_cost_usd": manifest.estimated_cost_usd,
                    "estimated_cost_myr": manifest.estimated_cost_myr,
                    "total_tokens": manifest.total_tokens,
                    "model_used": model_used,
                    "trace_id": manifest.trace_id,
                    "citation_span_ids_json": json.dumps(citations),
                    "manifest_sha256": msha,
                    "prev_chain_hash": prev_hash,
                    "chain_hash": chain_hash,
                    "signature_b64": sig_b64,
                    "signing_key_id": self._signer.key_id,
                    "signature_algorithm": self._signer.algorithm,
                    "recorded_at": datetime.now(UTC).isoformat(),
                    "telemetry_json": json.dumps(tel_dict, sort_keys=True),
                }
            )
            inserted = self._backend.get_by_manifest_id(mid)
            assert inserted is not None
            eff_tid = tenant_id
            if eff_tid is None:
                from lexgraph_lah.security.auth import get_current_tenant_context

                ctx = get_current_tenant_context()
                eff_tid = ctx.tenant_id if ctx is not None else "default-tenant"
            if isinstance(self._backend, _SQLAttestationBackend) and eff_tid:
                with self._backend._sql.tx():
                    self._backend._sql.execute(
                        "UPDATE attestations SET tenant_id = ? WHERE manifest_id = ?",
                        (eff_tid, mid),
                    )
            rec = self._row_to_record(inserted)
            _apply_chain_fields(manifest, rec)
            return rec

    def list_rows_ordered(self) -> list[dict[str, Any]]:
        """Returns raw ledger rows ordered by seq ASC (for RFC 6962 Merkle proofs)."""
        with self._lock:
            return self._backend.list_rows()

    def get_record_tenant_id(self, manifest_id: str) -> str | None:
        """Returns owning tenant_id for a manifest, or None if absent."""
        with self._lock:
            row = self._backend.get_by_manifest_id(manifest_id)
            return str(row.get("tenant_id") or "default-tenant") if row else None

    def get(self, manifest_id: str) -> _d.AttestationLedgerRecord | None:
        with self._lock:
            row = self._backend.get_by_manifest_id(manifest_id)
            return self._row_to_record(row) if row is not None else None

    def get_with_seq(
        self, manifest_id: str
    ) -> tuple[int, _d.AttestationLedgerRecord] | None:
        with self._lock:
            row = self._backend.get_by_manifest_id(manifest_id)
            return (int(row["seq"]), self._row_to_record(row)) if row else None

    def list_records(self) -> list[_d.AttestationLedgerRecord]:
        with self._lock:
            return [self._row_to_record(r) for r in self._backend.list_rows()]

    def _verify_row_signature(self, seq: int, rec: _d.AttestationLedgerRecord) -> bool:
        if not rec.signature_b64:
            return False
        try:
            sig = base64.b64decode(rec.signature_b64, validate=True)
        except ValueError:
            return False
        return self._signer.verify(
            build_chain_tip_signing_message(
                seq=seq,
                manifest_id=rec.manifest_id,
                manifest_sha256=rec.manifest_sha256,
                chain_hash=rec.chain_hash,
            ),
            sig,
        )

    def verify(
        self,
        *,
        manifest_id: str | None = None,
        raw_text: str | None = None,
        expected_doc_sha256: str | None = None,
        manifest: _d.ComplianceAttestationManifest | None = None,
    ) -> _d.AttestationVerifyResponse:
        """Verify digest, manifest SHA-256, hash chain, and Ed25519 signature."""
        t0 = time.perf_counter()
        tid = (manifest_id or (manifest.manifest_id if manifest else "") or "").strip()
        with self._lock:
            rows = self._backend.list_rows()

        def _nf(ok: bool = True) -> _d.AttestationVerifyResponse:
            return _d.AttestationVerifyResponse(
                manifest_id=tid or "UNKNOWN",
                verified=False,
                status="NOT_FOUND",
                ledger_chain_valid=ok,
                tamper_reasons=[
                    f"Attestation manifest '{tid or 'UNKNOWN'}' was not found in the ledger."
                ],
                telemetry=compute_telemetry_summary(
                    0, 0, (time.perf_counter() - t0) * 1000.0, 0, False
                ),
            )

        if not rows or not tid:
            return _nf()
        chain_ok, exp_prev, exp_seq = True, GENESIS_CHAIN_HASH, 1
        target: _d.AttestationLedgerRecord | None = None
        t_chain = t_msha = t_sig = False
        reasons: list[str] = []
        for row in rows:
            rec, seq = self._row_to_record(row), int(row["seq"])
            re_msha = _rl.sha256_hex(
                json.dumps(
                    {
                        "document_id": rec.document_id,
                        "input_doc_sha256": rec.input_doc_sha256,
                        "graph_state_hash": rec.graph_state_hash,
                        "as_of_date": rec.as_of_date.isoformat(),
                        "regimes": rec.regimes,
                        "total_tokens": rec.total_tokens,
                    },
                    sort_keys=True,
                )
            )
            re_chain = _chain_hash_from_obj(seq, rec, exp_prev)
            row_ok = (
                seq == exp_seq
                and rec.prev_chain_hash == exp_prev
                and rec.manifest_sha256 == re_msha
                and rec.chain_hash == re_chain
            )
            if not row_ok:
                chain_ok = False
                reasons.append(
                    f"Ledger hash-chain integrity failure at sequence {seq} (manifest '{rec.manifest_id}')."
                )
            if not (sig_ok := self._verify_row_signature(seq, rec)):
                chain_ok = False
                reasons.append(
                    f"Asymmetric Ed25519 signature verification failed at sequence {seq} (manifest '{rec.manifest_id}')."
                )
            if rec.manifest_id == tid:
                target, t_chain, t_msha, t_sig = (
                    rec,
                    row_ok,
                    rec.manifest_sha256 == re_msha,
                    sig_ok,
                )
            exp_prev, exp_seq = rec.chain_hash, seq + 1

        if target is None:
            return _nf(chain_ok)
        dig_ok = True
        if raw_text is not None and _rl.sha256_hex(raw_text) != target.input_doc_sha256:
            dig_ok = False
            reasons.append(
                "Submitted document raw_text SHA-256 does not match attested input_doc_sha256."
            )
        if (
            expected_doc_sha256 is not None
            and expected_doc_sha256.strip().lower() != target.input_doc_sha256.lower()
        ):
            dig_ok = False
            reasons.append(
                "Provided expected_doc_sha256 does not match attested input_doc_sha256."
            )
        if manifest is not None:
            sub_sha = compute_manifest_sha256(manifest)
            if sub_sha != target.manifest_sha256 or (
                manifest.manifest_sha256 and manifest.manifest_sha256 != sub_sha
            ):
                t_msha = False
                reasons.append(
                    "Submitted manifest content or manifest_sha256 does not match ledger record."
                )
            mismatches = (
                (
                    (
                        manifest.document_id,
                        manifest.total_tokens,
                        manifest.retry_count,
                        manifest.model_used,
                    )
                    != (
                        target.document_id,
                        target.total_tokens,
                        target.retry_count,
                        target.model_used,
                    )
                    or abs(
                        float(manifest.estimated_cost_usd)
                        - float(target.estimated_cost_usd)
                    )
                    > 1e-12
                    or abs(
                        float(manifest.estimated_cost_myr)
                        - float(target.estimated_cost_myr)
                    )
                    > 1e-12,
                    "Submitted manifest identity or FinOps fields differ from attested record.",
                ),
                (
                    manifest.as_of_date != target.as_of_date,
                    "Submitted manifest as_of_date differs from attested statutory snapshot.",
                ),
                (
                    manifest.graph_state_hash != target.graph_state_hash,
                    "Submitted manifest graph_state_hash differs from attested statutory graph state.",
                ),
                (
                    manifest.regimes != target.regimes,
                    "Submitted manifest regimes differ from attested record.",
                ),
                (
                    manifest.territorial_scope != target.territorial_scope,
                    "Submitted manifest territorial_scope differs from attested record.",
                ),
                (
                    sorted(set(manifest.citation_span_ids))
                    != sorted(set(target.citation_span_ids)),
                    "Submitted manifest citation_span_ids differ from attested SourceSpan IDs.",
                ),
                (
                    manifest.is_verified_grounded != target.is_verified_grounded,
                    "Submitted manifest is_verified_grounded flag differs from attested record.",
                ),
            )
            for bad, msg in mismatches:
                if bad:
                    t_msha = False
                    reasons.append(msg)
            if manifest.input_doc_sha256 != target.input_doc_sha256:
                dig_ok = False
                reasons.append(
                    "Submitted manifest input_doc_sha256 differs from ledger record."
                )
            if manifest.chain_hash and manifest.chain_hash != target.chain_hash:
                t_chain = False
                reasons.append(
                    "Submitted manifest chain_hash does not match ledger chain_hash."
                )
            if (
                manifest.signature_b64
                and manifest.signature_b64 != target.signature_b64
            ):
                t_sig = False
                reasons.append(
                    "Submitted manifest Ed25519 signature differs from ledger signature."
                )
        verified = dig_ok and t_msha and t_chain and chain_ok and t_sig and not reasons
        return _d.AttestationVerifyResponse(
            manifest_id=target.manifest_id,
            verified=verified,
            status="VERIFIED" if verified else "TAMPERED",
            digest_matches=dig_ok,
            manifest_sha256_valid=t_msha,
            chain_link_valid=t_chain,
            ledger_chain_valid=chain_ok,
            signature_valid=t_sig,
            signing_key_id=target.signing_key_id or self._signer.key_id,
            signature_algorithm=target.signature_algorithm or self._signer.algorithm,
            tamper_reasons=reasons,
            record=target,
            telemetry=compute_telemetry_summary(
                0, 0, (time.perf_counter() - t0) * 1000.0, 0, verified
            ),
        )


default_attestation_ledger = AttestationLedger(db_path=settings.attestation_db_path)
