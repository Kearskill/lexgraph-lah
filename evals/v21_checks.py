"""Automaton, RFC 6962 Merkle, and LSP 3.17 checks for v2.1.0 benchmarks."""

from __future__ import annotations

from datetime import date, datetime

from lexgraph_lah.attestation.merkle import (
    compute_merkle_root,
    generate_consistency_proof,
    generate_inclusion_proof,
    merkle_leaf_hash,
    merkle_node_hash,
)
from lexgraph_lah.attestation.merkle_verify import (
    verify_consistency_proof,
    verify_inclusion_proof,
)
from lexgraph_lah.lsp.server import ContractLSPServer
from lexgraph_lah.runtime import (
    MYT_TZ,
    DuplicateObligationEventError,
    NonMonotonicClockError,
    ObligationEvent,
    apply_obligation_event,
    compile_obligations,
)


def eval_automaton(sub: str) -> tuple[bool, str]:
    rec = compile_obligations(
        document_id="B21-A",
        regimes=["BNM_RMIT", "ACT_854"],
        as_of_date=date(2026, 9, 1),
    )
    t0 = datetime(2026, 9, 1, 10, 0, tzinfo=MYT_TZ)
    inc, _ = apply_obligation_event(
        rec,
        ObligationEvent(event_id="E1", event_type="INCIDENT_DECLARED", occurred_at=t0),
    )
    if sub == "replay_guard":
        t1 = datetime(2026, 9, 1, 11, 0, tzinfo=MYT_TZ)
        try:
            apply_obligation_event(
                inc,
                ObligationEvent(event_id="E1", event_type="CLOCK_TICK", occurred_at=t1),
            )
            return False, "AUTO|REPLAY_FAIL"
        except DuplicateObligationEventError:
            return True, "AUTO|REPLAY_OK"
    if sub == "mono_clock":
        tb = datetime(2026, 9, 1, 9, 0, tzinfo=MYT_TZ)
        try:
            apply_obligation_event(
                inc,
                ObligationEvent(event_id="EB", event_type="CLOCK_TICK", occurred_at=tb),
            )
            return False, "AUTO|MONO_FAIL"
        except NonMonotonicClockError:
            return True, "AUTO|MONO_OK"
    ts = datetime(2026, 9, 1, 11, 10, tzinfo=MYT_TZ)
    ev = ObligationEvent(
        event_id="EL",
        event_type="EVIDENCE_ATTESTED",
        occurred_at=ts,
        target_obligation_ids=["INCIDENT_BNM_1H"],
    )
    r1, _ = apply_obligation_event(inc, ev)
    if sub == "det_updated":
        r2, _ = apply_obligation_event(inc, ev)
        return r1.updated_at == r2.updated_at, "AUTO|DET"
    if sub == "gaz_preserve":
        tg = datetime(2026, 9, 2, 9, 0, tzinfo=MYT_TZ)
        g, _ = apply_obligation_event(
            r1,
            ObligationEvent(
                event_id="EG",
                event_type="GAZETTE_APPLIED",
                occurred_at=tg,
                target_regimes=["BNM_RMIT"],
            ),
        )
        st = next(o for o in g.obligations if o.kind == "INCIDENT_BNM_1H").state
        return st == "BREACHED_LATE_ATTESTED", "AUTO|GAZ"
    st = next(o for o in r1.obligations if o.kind == "INCIDENT_BNM_1H").state
    return st == "BREACHED_LATE_ATTESTED", "AUTO|LATE"


def eval_merkle_lsp(sub: str) -> tuple[bool, str]:
    if sub == "domain_sep":
        p = b"a" * 64
        return merkle_leaf_hash(p) != merkle_node_hash(p[:32], p[32:]), "MK|SEP"
    if sub == "inc_tamper":
        ls = [f"l{i}".encode() for i in range(5)]
        rt = compute_merkle_root(ls).hex()
        pr = generate_inclusion_proof(2, ls)
        ok = verify_inclusion_proof(ls[2], 2, 5, pr, rt)
        bad = verify_inclusion_proof(b"XX", 2, 5, pr, rt)
        return ok and not bad, "MK|INC"
    if sub == "consistency":
        ls = [f"l{i}".encode() for i in range(7)]
        r3 = compute_merkle_root(ls[:3]).hex()
        r7 = compute_merkle_root(ls).hex()
        pr = generate_consistency_proof(3, 7, ls)
        return verify_consistency_proof(3, 7, r3, r7, pr), "MK|CON"
    srv = ContractLSPServer()
    doc = {
        "uri": "file:///b.txt",
        "text": 'Clause 1: "Vendor" means Co.\nClause 2: Clause 1 Vendor.\n',
    }
    srv.handle_message(
        {
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {"textDocument": doc},
        }
    )
    uri_p = {"textDocument": {"uri": "file:///b.txt"}}
    if sub == "codelens_def":
        cl, _ = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "textDocument/codeLens",
                "params": uri_p,
            }
        )
        pos = {"line": 1, "character": 12}
        df, _ = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/definition",
                "params": {**uri_p, "position": pos},
            }
        )
        return len(cl[0]["result"]) >= 2 and df[0]["result"]["range"]["start"][
            "line"
        ] == 0, "LSP|CL_DEF"
    srv.handle_message({"jsonrpc": "2.0", "id": 3, "method": "shutdown"})
    post, _ = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "textDocument/documentSymbol",
            "params": uri_p,
        }
    )
    return post[0]["error"]["code"] == -32600, "LSP|SHUT"
