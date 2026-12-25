"""Unit & backend differential tests for Phase 3 Malaysian ObligationAutomaton runtime."""

from __future__ import annotations

import sqlite3
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Self

import pytest

from lexgraph_lah.core.rules import roll_act_388_s54
from lexgraph_lah.runtime import (
    MALAYSIA_TERRITORIES,
    MYT_TZ,
    ConcurrencyConflictError,
    InMemoryObligationBackend,
    ObligationEvent,
    ObligationStore,
    PostgresObligationBackend,
    SQLiteObligationBackend,
    apply_obligation_event,
    compile_obligations,
    compute_statutory_deadline,
    export_obligations_ics,
    verify_obligation_receipt_chain,
)
from lexgraph_lah.runtime.catalog import OBLIGATION_CATALOG


class _PgSQLiteAdapterCursor:
    def __init__(self, cur: sqlite3.Cursor) -> None:
        self._cur = cur

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        return self._cur.execute(sql.replace("%s", "?"), params)

    def fetchone(self) -> Any:
        return self._cur.fetchone()

    def fetchall(self) -> list[Any]:
        return self._cur.fetchall()

    @property
    def rowcount(self) -> int:
        return self._cur.rowcount

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self._cur.close()


class _PgSQLiteAdapterConn:
    def __init__(self, path: str) -> None:
        self._conn = sqlite3.connect(path)

    def cursor(self) -> _PgSQLiteAdapterCursor:
        return _PgSQLiteAdapterCursor(self._conn.cursor())

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self._conn.close()


def test_16_territories_fri_sat_vs_sat_sun_and_exact_hour_clocks() -> None:
    assert len(MALAYSIA_TERRITORIES) == 16
    # 2026-08-31 is Monday (Merdeka Day!). Trigger 2026-08-29 + 2d = 2026-08-31 (Merdeka) -> 2026-09-01
    # Four days from 2026-08-24: holidays are not counted in so short a period (s. 54(1)(d)).
    # Tuesday 25 is Maulidur Rasul, and Friday 28 is the weekly holiday in Kelantan.
    trig = datetime(2026, 8, 24, 10, 30, tzinfo=MYT_TZ)
    kl_dl = compute_statutory_deadline(trig, amount=4, unit="days", territory="KL")
    kel_dl = compute_statutory_deadline(
        trig, amount=4, unit="days", territory="Kelantan"
    )
    joh_fri = compute_statutory_deadline(
        trig, amount=4, unit="days", territory="Johor", weekend_override="fri_sat"
    )
    assert kl_dl.effective_due_at.date() == date(2026, 8, 29)
    assert kl_dl.rollover_days == 1
    assert kel_dl.effective_due_at.date() == date(2026, 8, 30)
    assert kel_dl.rolled_over is True
    assert joh_fri.effective_due_at.date() == date(2026, 8, 30)

    # State-specific holiday: Sabah Kaamatan (2026-05-30/31) -> KL doesn't extend, Sabah does!
    sabah_trig = datetime(2026, 5, 29, 9, 0, tzinfo=MYT_TZ)
    sab_dl = compute_statutory_deadline(
        sabah_trig, amount=1, unit="days", territory="Sabah"
    )
    # 2026-05-30 (Sat + Kaamatan) & 2026-05-31 (Sun + Kaamatan + Wesak) & 2026-06-01 (Agong) -> 2026-06-02
    assert sab_dl.effective_due_at.date() == date(2026, 6, 2)
    assert sab_dl.rollover_days == 3

    # Exact wall-clock hour clocks (2h BNM, 6h NACSA, 72h PDPA) MUST NOT roll over on holidays!
    hol_trig = datetime(2026, 8, 30, 23, 30, tzinfo=MYT_TZ)
    hr_1 = compute_statutory_deadline(hol_trig, amount=1, unit="hours", territory="KL")
    hr_6 = compute_statutory_deadline(
        hol_trig, amount=6, unit="hours", territory="Kelantan"
    )
    hr_72 = compute_statutory_deadline(
        hol_trig, amount=72, unit="hours", territory="Sabah"
    )
    assert hr_1.effective_due_at == datetime(2026, 8, 31, 0, 30, tzinfo=MYT_TZ)
    assert hr_6.effective_due_at == datetime(2026, 8, 31, 5, 30, tzinfo=MYT_TZ)
    assert hr_72.effective_due_at == datetime(2026, 9, 2, 23, 30, tzinfo=MYT_TZ)
    assert hr_1.rolled_over is False and hr_72.rolled_over is False

    # Leap-year Feb 29 + 1 year -> Feb 28 (or rolled if weekend: 2025-02-28 is Friday; KL keeps Feb 28)
    leap_dl = compute_statutory_deadline(
        datetime(2024, 2, 29, 8, 0, tzinfo=MYT_TZ),
        amount=1,
        unit="years",
        territory="KL",
    )
    assert leap_dl.effective_due_at.date() == date(2025, 2, 28)


def test_a_legal_deadline_that_ends_on_a_saturday_is_not_extended() -> None:
    def due(day: date, territory: str) -> date:
        trigger = datetime(day.year, day.month, day.day, 9, 0, tzinfo=MYT_TZ)
        return compute_statutory_deadline(
            trigger, amount=30, unit="days", territory=territory
        ).effective_due_at.date()

    friday, saturday, sunday = (date(2026, 10, day) for day in (2, 3, 4))
    month = timedelta(days=30)
    assert due(saturday - month, "Selangor") == saturday
    assert due(sunday - month, "Selangor") == date(2026, 10, 5)
    assert due(friday - month, "Kedah") == saturday
    assert due(sunday - month, "Kedah") == sunday
    assert roll_act_388_s54(saturday - month, 30) == (saturday, saturday)
    assert roll_act_388_s54(sunday - month, 30) == (sunday, date(2026, 10, 5))
    # Up to six days: the Sunday in between is not counted.
    assert roll_act_388_s54(date(2026, 10, 1), 5)[1] == date(2026, 10, 7)


def test_every_duty_follows_its_events_and_reaches_the_calendar() -> None:
    rec = compile_obligations(
        document_id="CONTRACT-2026-MY",
        territory="Johor",
        weekend_override="fri_sat",
        as_of_date=date(2026, 8, 1),
        tenant_id="tenant-a",
        include_all_12=True,
    )
    assert len(rec.obligations) == len(OBLIGATION_CATALOG) == 10
    assert all(o.state == "DORMANT" for o in rec.obligations)

    # 1. CONTRACT_SIGNED: 2026-07-29 + 30 days is a Friday, here the weekly holiday.
    rec, r1 = apply_obligation_event(
        rec,
        ObligationEvent(
            event_id="EV-SIGN",
            event_type="CONTRACT_SIGNED",
            occurred_at=datetime(2026, 7, 29, 11, 0, tzinfo=MYT_TZ),
        ),
    )
    by_k = {o.kind: o for o in rec.obligations}
    assert by_k["EXECUTION_STAMP_SDSAS_30D"].state == "ACT_388_HOLIDAY_EXTENDED"
    assert by_k["NCII_ANNUAL_RISK_ASSESSMENT"].state == "ARMED"
    # Signing starts the stamp duty and the two NCII clocks, nothing else.
    assert len(r1.deltas) == 3

    # 2. INCIDENT_DECLARED
    rec, _ = apply_obligation_event(
        rec,
        ObligationEvent(
            event_id="EV-INC",
            event_type="INCIDENT_DECLARED",
            occurred_at=datetime(2026, 8, 10, 10, 0, tzinfo=MYT_TZ),
        ),
    )
    # 3. INVOICE_VALIDATED: 72 hours from then, the e-invoice can no longer be cancelled.
    rec, _ = apply_obligation_event(
        rec,
        ObligationEvent(
            event_id="EV-INV",
            event_type="INVOICE_VALIDATED",
            occurred_at=datetime(2026, 8, 10, 12, 0, tzinfo=MYT_TZ),
        ),
    )
    window = {o.kind: o for o in rec.obligations}["MYINVOIS_72H_CANCEL_WINDOW"]
    assert window.state == "ARMED"
    assert window.effective_due_at == datetime(2026, 8, 13, 12, 0, tzinfo=MYT_TZ)
    # 4. EVIDENCE_ATTESTED on the BNM notice before tick
    rec, _ = apply_obligation_event(
        rec,
        ObligationEvent(
            event_id="EV-ATT",
            event_type="EVIDENCE_ATTESTED",
            occurred_at=datetime(2026, 8, 10, 10, 40, tzinfo=MYT_TZ),
            target_obligation_ids=["INCIDENT_BNM_2H"],
        ),
    )
    # 5. CLOCK_TICK at +5h (NACSA 6H has 1h left = 16.6% <= 25% -> DUE_SOON; later tick at +8h -> BREACHED_OVERDUE)
    rec, _ = apply_obligation_event(
        rec,
        ObligationEvent(
            event_id="EV-TICK-1",
            event_type="CLOCK_TICK",
            occurred_at=datetime(2026, 8, 10, 15, 0, tzinfo=MYT_TZ),
        ),
    )
    assert {o.kind: o.state for o in rec.obligations}["INCIDENT_NACSA_6H"] == "DUE_SOON"
    rec, _ = apply_obligation_event(
        rec,
        ObligationEvent(
            event_id="EV-TICK-2",
            event_type="CLOCK_TICK",
            occurred_at=datetime(2026, 8, 10, 18, 0, tzinfo=MYT_TZ),
        ),
    )
    assert {o.kind: o.state for o in rec.obligations}[
        "INCIDENT_NACSA_6H"
    ] == "BREACHED_OVERDUE"
    # 6. GAZETTE_APPLIED: a new law replaces the duties under Act 378
    rec, _ = apply_obligation_event(
        rec,
        ObligationEvent(
            event_id="EV-GAZ",
            event_type="GAZETTE_APPLIED",
            occurred_at=datetime(2026, 8, 11, 9, 0, tzinfo=MYT_TZ),
            target_regimes=["ACT_378"],
            gazette_ref="P.U. (B) 999/2026",
        ),
    )
    by_k = {o.kind: o for o in rec.obligations}
    assert by_k["INCIDENT_BNM_2H"].state == "SATISFIED"
    assert by_k["EXECUTION_STAMP_SDSAS_30D"].state == "SUPERSEDED"
    assert by_k["NCII_ANNUAL_RISK_ASSESSMENT"].state == "ARMED"
    assert verify_obligation_receipt_chain(rec) is True

    # Tamper detection
    tampered = rec.model_copy(deep=True)
    tampered.receipts[0].event_id = "TAMPERED"
    assert verify_obligation_receipt_chain(tampered) is False

    # RFC 5545 .ics export verification
    ics = export_obligations_ics(rec)
    assert "\r\n" in ics
    assert "BEGIN:VTIMEZONE\r\nTZID:Asia/Kuala_Lumpur" in ics
    assert "BEGIN:VALARM" in ics
    for raw_ln in ics.split("\r\n"):
        assert len(raw_ln.encode("utf-8")) <= 75


def test_cas_concurrency_and_multi_backend_tenant_isolation(tmp_path: Path) -> None:
    pg_db = str(tmp_path / "pg_sim.db")
    sq_db = str(tmp_path / "wal.db")
    stores = [
        ObligationStore(backend=InMemoryObligationBackend()),
        ObligationStore(backend=SQLiteObligationBackend(sq_db)),
        ObligationStore(
            backend=PostgresObligationBackend(
                "mock://pg", connection_factory=lambda: _PgSQLiteAdapterConn(pg_db)
            )
        ),
    ]
    hashes: list[str] = []
    for st in stores:
        rec = compile_obligations(
            document_id="CAS-DOC",
            regimes=["ACT_378", "ACT_709"],
            territory="KL",
            as_of_date=date(2026, 9, 1),
            tenant_id="tenant-1",
            ledger_id="LEDGER-CAS-1",
        )
        st.save_ledger(rec)
        # Cross-tenant isolation
        assert st.get_ledger("LEDGER-CAS-1", tenant_id="tenant-2") is None
        assert st.list_ledgers(tenant_id="tenant-2") == []

        ev = ObligationEvent(
            event_id="EV-1",
            event_type="CONTRACT_SIGNED",
            occurred_at=datetime(2026, 9, 1, 9, 0, tzinfo=MYT_TZ),
        )
        upd, _ = st.apply_and_persist_event(
            "LEDGER-CAS-1", ev, tenant_id="tenant-1", expected_version=1
        )
        assert upd.version == 2
        hashes.append(upd.state_hash)

        with pytest.raises(ConcurrencyConflictError):
            st.apply_and_persist_event(
                "LEDGER-CAS-1", ev, tenant_id="tenant-1", expected_version=1
            )

    assert len(set(hashes)) == 1


def test_mutation_killing_automaton_delta_and_boundary_transitions() -> None:
    rec = compile_obligations(
        document_id="MUT-OBL",
        regimes=["ACT_378", "ACT_709", "ACT_854", "BNM_RMIT"],
        territory="W.P. Kuala Lumpur",
        ledger_id="L-MUT",
        include_all_12=True,
    )
    # 1. CONTRACT_SIGNED arms contractual obligations only & populates exact deltas
    signed, r_sign = apply_obligation_event(
        rec,
        ObligationEvent(
            event_id="EV-SIGN-1",
            event_type="CONTRACT_SIGNED",
            occurred_at=datetime(2026, 8, 24, 9, 0, tzinfo=MYT_TZ),
        ),
    )
    assert len(r_sign.deltas) >= 1 and all(
        d.from_state != d.to_state for d in r_sign.deltas
    )
    # Re-sending CONTRACT_SIGNED produces 0 deltas (ARMED does not re-arm)
    re_signed, r_sign2 = apply_obligation_event(
        signed,
        ObligationEvent(
            event_id="EV-SIGN-2",
            event_type="CONTRACT_SIGNED",
            occurred_at=datetime(2026, 8, 24, 9, 30, tzinfo=MYT_TZ),
        ),
    )
    assert r_sign2.deltas == []

    # 2. INCIDENT_DECLARED + CLOCK_TICK boundaries (ARMED >25% rem, DUE_SOON ==25% & exact due, OVERDUE > due)
    inc, _ = apply_obligation_event(
        re_signed,
        ObligationEvent(
            event_id="EV-INC",
            event_type="INCIDENT_DECLARED",
            occurred_at=datetime(2026, 8, 24, 10, 0, tzinfo=MYT_TZ),
        ),
    )
    t_early, _ = apply_obligation_event(
        inc,
        ObligationEvent(
            event_id="EV-EARLY",
            event_type="CLOCK_TICK",
            occurred_at=datetime(2026, 8, 24, 10, 30, tzinfo=MYT_TZ),
        ),
    )
    assert (
        next(o for o in t_early.obligations if o.kind == "INCIDENT_BNM_2H").state
        == "ARMED"
    )

    t_exact_quarter, _ = apply_obligation_event(
        t_early,
        ObligationEvent(
            event_id="EV-Q",
            event_type="CLOCK_TICK",
            occurred_at=datetime(2026, 8, 24, 11, 30, tzinfo=MYT_TZ),
        ),
    )
    assert (
        next(
            o for o in t_exact_quarter.obligations if o.kind == "INCIDENT_BNM_2H"
        ).state
        == "DUE_SOON"
    )

    t_exact_due, _ = apply_obligation_event(
        t_exact_quarter,
        ObligationEvent(
            event_id="EV-EXACT",
            event_type="CLOCK_TICK",
            occurred_at=datetime(2026, 8, 24, 12, 0, tzinfo=MYT_TZ),
        ),
    )
    assert (
        next(o for o in t_exact_due.obligations if o.kind == "INCIDENT_BNM_2H").state
        == "DUE_SOON"
    )

    # 3. EVIDENCE_ATTESTED on-time preserves explicit evidence_sha256 & GAZETTE_APPLIED ignores SATISFIED
    sat, r_sat = apply_obligation_event(
        t_exact_due,
        ObligationEvent(
            event_id="EV-EVD",
            event_type="EVIDENCE_ATTESTED",
            occurred_at=datetime(2026, 8, 24, 12, 0, tzinfo=MYT_TZ),
            target_obligation_ids=["INCIDENT_BNM_2H"],
            evidence_sha256="custom-digest-99",
        ),
    )
    assert len(r_sat.deltas) == 1
    bnm = next(o for o in sat.obligations if o.kind == "INCIDENT_BNM_2H")
    assert bnm.state == "SATISFIED" and bnm.evidence_sha256 == "custom-digest-99"
    assert bnm.late_by_seconds == 0

    # Late attestation after effective_due_at transitions to BREACHED_LATE_ATTESTED
    late, r_late = apply_obligation_event(
        t_exact_due,
        ObligationEvent(
            event_id="EV-EVD-LATE",
            event_type="EVIDENCE_ATTESTED",
            occurred_at=datetime(2026, 8, 24, 12, 5, tzinfo=MYT_TZ),
            target_obligation_ids=["INCIDENT_BNM_2H"],
            evidence_sha256="late-digest-100",
        ),
    )
    bnm_late = next(o for o in late.obligations if o.kind == "INCIDENT_BNM_2H")
    assert bnm_late.state == "BREACHED_LATE_ATTESTED"
    assert bnm_late.late_by_seconds == 300
    assert bnm_late.evidence_sha256 == "late-digest-100"
    assert r_late.deltas[0].late_by_seconds == 300

    # Non-matching target_obligation_ids with empty target_regimes must produce 0 deltas
    no_hit, r_no_hit = apply_obligation_event(
        sat,
        ObligationEvent(
            event_id="EV-GAZ-NONE",
            event_type="GAZETTE_APPLIED",
            occurred_at=datetime(2026, 8, 25, 9, 0, tzinfo=MYT_TZ),
            target_obligation_ids=["DOES_NOT_EXIST"],
            gazette_ref="P.U. (B) 99/2026",
        ),
    )
    assert r_no_hit.deltas == []

    gaz, _ = apply_obligation_event(
        no_hit,
        ObligationEvent(
            event_id="EV-GAZ-ALL",
            event_type="GAZETTE_APPLIED",
            occurred_at=datetime(2026, 8, 25, 10, 0, tzinfo=MYT_TZ),
            gazette_ref="P.U. (B) 100/2026",
        ),
    )
    assert (
        next(o for o in gaz.obligations if o.kind == "INCIDENT_BNM_2H").state
        == "SATISFIED"
    )
    assert (
        next(o for o in gaz.obligations if o.kind == "INCIDENT_NACSA_6H").state
        == "SUPERSEDED"
    )
    zero_dl = compute_statutory_deadline(
        datetime(2026, 9, 15, 9, 0, tzinfo=MYT_TZ), amount=0, unit="days"
    )
    assert zero_dl.effective_due_at.date() == date(2026, 9, 15)
    with pytest.raises(ValueError):
        compute_statutory_deadline(
            datetime(2026, 9, 15, 9, 0, tzinfo=MYT_TZ), amount=-1, unit="days"
        )

    from lexgraph_lah.runtime import NonMonotonicClockError

    eq_tick, _ = apply_obligation_event(
        gaz,
        ObligationEvent(
            event_id="EV-EQ-TS",
            event_type="CLOCK_TICK",
            occurred_at=datetime(2026, 8, 25, 10, 0, tzinfo=MYT_TZ),
        ),
    )
    assert eq_tick.version == gaz.version + 1
    with pytest.raises(NonMonotonicClockError):
        apply_obligation_event(
            eq_tick,
            ObligationEvent(
                event_id="EV-BACK-TS",
                event_type="CLOCK_TICK",
                occurred_at=datetime(2026, 8, 25, 9, 59, tzinfo=MYT_TZ),
            ),
        )
    re_inc, r_re_inc = apply_obligation_event(
        eq_tick,
        ObligationEvent(
            event_id="EV-RE-INC",
            event_type="INCIDENT_DECLARED",
            occurred_at=datetime(2026, 8, 25, 11, 0, tzinfo=MYT_TZ),
        ),
    )
    assert r_re_inc.deltas == [] and re_inc.version == eq_tick.version + 1
