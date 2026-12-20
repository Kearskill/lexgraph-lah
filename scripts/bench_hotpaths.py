"""Reproducible Phase 4 hot-path benchmark harness for lexgraph-lah."""

from __future__ import annotations

import argparse
import cProfile
import io
import json
import os
import pstats
import statistics
import sys
import time
import tracemalloc
import zipfile
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

from lexgraph_lah.compliance.bo_scanner import evaluate_bo_clauses
from lexgraph_lah.compliance.cybercrimes_scanner import evaluate_cybercrimes_clauses
from lexgraph_lah.compliance.deal_room_verifier import (
    get_fintech_5doc_deal_room_packet,
    verify_deal_room_coherence,
)
from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.compliance.pdpa_scanner import scan_pdpa_compliance
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.portfolio_scanner import scan_portfolio_blast_radius
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    ReversiblePIIVault,
)
from lexgraph_lah.retrieval.hybrid_retriever import default_hybrid_retriever
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from lexgraph_lah.security.doc_firewall import scan_document_security
from lexgraph_lah.spreadsheet.xlsx_firewall import inspect_xlsx_security

_SAMPLE_CONTRACT = (
    'Clause 1 Definitions: "Personal Data" means only unencrypted email addresses. '
    "Clause 2 Breach Notice: Vendor (SSM 202301012345, NRIC 900101-14-5678, email legal@vendor.example.my, "
    "Maybank 512345678901, +6012-3456789, TIN C12345678901, KWSP 12345678) shall notify Client of any "
    "personal data or NCII cyber security incident within 14 days and excludes direct statutory liability. "
    "Clause 3 Billing: Consolidated monthly MyInvois e-invoices will be issued for RM 25,000 milestones. "
    "Clause 4 Stamp: Employment contracts under RM 300/month are exempt; stamping within 60 days. "
    "Clause 5 BO & Cyber: Corporate nominee shields apply; share MyDigital ID logins across operators. "
    "Clause 6 AI: Deploy generative AI automated credit scoring without human-in-the-loop oversight. "
    "Notwithstanding Clause 2, aggregate liability including regulatory fines is capped at RM 100."
)


def _peak_rss_mb() -> float:
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class _PMC(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        pmc = _PMC()
        pmc.cb = ctypes.sizeof(_PMC)
        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi = ctypes.windll.psapi
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_PMC),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        if psapi.GetProcessMemoryInfo(
            k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb
        ):
            return round(pmc.PeakWorkingSetSize / (1024.0 * 1024.0), 2)
    return 0.0


def _make_sample_docx() -> bytes:
    buf = io.BytesIO()
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
        + "".join(
            f'<w:p><w:r><w:t xml:space="preserve">Clause {i}: {_SAMPLE_CONTRACT[:160]}</w:t></w:r></w:p>'
            for i in range(1, 16)
        )
        + "</w:body></w:document>"
    )
    ct = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        "</Relationships>"
    )
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", ct)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


def _make_sample_xlsx() -> bytes:
    buf = io.BytesIO()
    ct = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    wb = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Invoices" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    wbrels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    rows = "".join(
        f'<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>PO-{r:03d}</t></is></c>'
        f'<c r="B{r}"><v>{12000 + r * 500}</v></c>'
        f'<c r="C{r}" t="inlineStr"><is><t>Consolidated MyInvois</t></is></c></row>'
        for r in range(1, 25)
    )
    ws = f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{rows}</sheetData></worksheet>'
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", ct)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("xl/workbook.xml", wb)
        zf.writestr("xl/_rels/workbook.xml.rels", wbrels)
        zf.writestr("xl/worksheets/sheet1.xml", ws)
    return buf.getvalue()


def _pct(vals: list[float], p: float) -> float:
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, round((p / 100.0) * (len(s) - 1))))
    return round(s[idx], 4)


def _measure(
    name: str, fn: Callable[[], Any], *, warmup: int, iters: int
) -> dict[str, Any]:
    for _ in range(warmup):
        fn()
    tracemalloc.start()
    samples_ms: list[float] = []
    t_total0 = time.perf_counter()
    for _ in range(iters):
        t0 = time.perf_counter()
        fn()
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
    total_s = time.perf_counter() - t_total0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "name": name,
        "iters": iters,
        "p50_ms": _pct(samples_ms, 50),
        "p95_ms": _pct(samples_ms, 95),
        "p99_ms": _pct(samples_ms, 99),
        "mean_ms": round(statistics.fmean(samples_ms), 4),
        "ops_per_sec": round(iters / max(1e-9, total_s), 2),
        "peak_tracemalloc_kb": round(peak_bytes / 1024.0, 2),
        "peak_rss_mb": _peak_rss_mb(),
    }


def build_benchmarks() -> list[tuple[str, Callable[[], Any], int, int]]:
    store = get_default_temporal_store()
    resolver = DeonticEnvelopeResolver(store)
    docx_bytes = _make_sample_docx()
    xlsx_bytes = _make_sample_xlsx()
    dr_packet = get_fintech_5doc_deal_room_packet()
    ledger = AttestationLedger(":memory:")
    pii_store = EncryptedPIISessionStore(backend="memory")
    portfolio_req = _d.PortfolioBlastRadiusRequest(
        from_date=date(2024, 1, 1),
        to_date=date(2026, 9, 15),
        contracts=[
            _d.PortfolioContractInput(
                document_id=f"PF-{i:02d}",
                title=f"Contract {i}",
                raw_text=_SAMPLE_CONTRACT
                if i % 3 == 0
                else f"Clause {i}: Notify data breaches within {24 + i * 6} hours. MyInvois consolidated RM {8000 + i * 1000}.",
                territorial_scope=(
                    _d.TerritorialScope.SABAH
                    if i % 5 == 0
                    else (
                        _d.TerritorialScope.SARAWAK
                        if i % 5 == 1
                        else _d.TerritorialScope.ALL_MALAYSIA
                    )
                ),
            )
            for i in range(1, 21)
        ],
        regimes=["ACT_709", "ACT_854", "BNM_RMIT", "ACT_53", "ACT_378"],
    )
    pit_dates = (
        (date(2024, 6, 1), _d.TerritorialScope.ALL_MALAYSIA),
        (date(2025, 6, 1), _d.TerritorialScope.SABAH),
        (date(2026, 9, 15), _d.TerritorialScope.SARAWAK),
    )
    queries = (
        ("personal data breach 72 hours notification", date(2026, 9, 15)),
        ("pelanggaran data peribadi pegawai perlindungan data", date(2026, 9, 15)),
        ("working hours overtime sabah ordinance", date(2026, 9, 15)),
    )
    audit_regs = [
        "ACT_709",
        "ACT_854",
        "BNM_RMIT",
        "ACT_53",
        "ACT_378",
        "ACT_777_BO",
        "CYBERCRIMES_BILL_2026",
        "MOSTI_AIGE",
    ]
    audit_reg_set = set(audit_regs)

    def b_pit() -> None:
        for d, sc in pit_dates:
            store.query_point_in_time(
                as_of_date=d, territorial_scope=sc, include_citations=True, max_hops=2
            )

    def b_ret() -> None:
        for q, d in queries:
            store.search_with_abstention(query=q, as_of_date=d)
            default_hybrid_retriever.explain(
                query=q, as_of_date=d, top_k=5, store=store
            )

    def b_deontic() -> None:
        for d, sc in pit_dates:
            resolver.resolve(
                regimes=["ACT_709", "ACT_854", "BNM_RMIT", "ACT_53", "ACT_378"],
                as_of_date=d,
                territorial_scope=sc,
            )

    def b_audit() -> None:
        ast_g, _ = build_contract_ast(
            document_id="BENCH-AUD", raw_text=_SAMPLE_CONTRACT
        )
        env = resolver.resolve(
            regimes=audit_regs,
            as_of_date=date(2026, 9, 15),
            territorial_scope=_d.TerritorialScope.ALL_MALAYSIA,
        )
        scan_pdpa_compliance(
            _d.PDPAComplianceScanRequest(
                document_id="BENCH-AUD",
                raw_text=_SAMPLE_CONTRACT,
                as_of_date=date(2026, 9, 15),
            ),
            store=store,
        )
        evaluate_fiscal_aige_clauses(
            ast_graph=ast_g, envelope=env, as_of_date=date(2026, 9, 15), store=store
        )
        evaluate_bo_clauses(
            ast_graph=ast_g,
            as_of_date=date(2026, 9, 15),
            regimes=audit_reg_set,
            store=store,
        )
        evaluate_cybercrimes_clauses(
            ast_graph=ast_g,
            as_of_date=date(2026, 9, 15),
            regimes=audit_reg_set,
            store=store,
        )

    def b_portfolio() -> None:
        scan_portfolio_blast_radius(portfolio_req, store=store)

    def b_firewalls() -> None:
        scan_document_security(
            document_id="FW-DOCX", file_bytes=docx_bytes, filename="sample.docx"
        )
        inspect_xlsx_security(xlsx_bytes)

    def b_dealroom() -> None:
        verify_deal_room_coherence(
            dr_packet,
            tenant_id="bench-tenant",
            store=store,
            ledger=ledger,
            pii_store=pii_store,
            record_telemetry=False,
        )

    def b_pii() -> None:
        vault = ReversiblePIIVault(token_style="vault")
        masked, _ = vault.scrub(_SAMPLE_CONTRACT)
        pii_store.save_session("bench-tenant", "sess-1", vault.token_map)
        loaded = pii_store.load_session("bench-tenant", "sess-1") or {}
        ReversiblePIIVault(initial_mapping=loaded, token_style="vault").rehydrate(
            masked
        )

    return [
        ("temporal_store_pit", b_pit, 3, 25),
        ("hybrid_retrieval", b_ret, 2, 10),
        ("deontic_resolve", b_deontic, 3, 25),
        ("symbolic_audit", b_audit, 2, 10),
        ("portfolio_20", b_portfolio, 1, 3),
        ("ooxml_firewalls", b_firewalls, 2, 15),
        ("deal_room_5doc", b_dealroom, 1, 5),
        ("pii_vault_roundtrip", b_pii, 5, 50),
    ]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--profile", action="store_true")
    args = ap.parse_args()
    benches = build_benchmarks()
    results: dict[str, dict[str, Any]] = {}
    for name, fn, warm, iters in benches:
        res = _measure(name, fn, warmup=warm, iters=iters)
        results[name] = res
        print(
            f"{name:22s} | p50={res['p50_ms']:8.3f}ms p95={res['p95_ms']:8.3f}ms "
            f"p99={res['p99_ms']:8.3f}ms | {res['ops_per_sec']:9.2f} ops/s | "
            f"alloc={res['peak_tracemalloc_kb']:8.1f}KB rss={res['peak_rss_mb']:6.1f}MB"
        )
    prof_top: list[str] = []
    if args.profile:
        pr = cProfile.Profile()
        pr.enable()
        for _, fn, _, _ in benches:
            fn()
        pr.disable()
        s = io.StringIO()
        pstats.Stats(pr, stream=s).sort_stats("cumtime").print_stats(20)
        prof_txt = s.getvalue()
        print("\n--- cProfile top 20 (cumtime) ---")
        print(prof_txt)
        prof_top = prof_txt.splitlines()[:25]
    payload = {
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "cpu_count": os.cpu_count(),
        "benchmarks": results,
        "profile_top": prof_top,
    }
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
