"""Bilingual (EN + BM) Hybrid Statutory Retriever: BM25F + Vector/Subword + RRF (k=60)."""

from __future__ import annotations

import functools
import hashlib
import logging
import math
import operator
import re
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Sequence
from datetime import date
from typing import TYPE_CHECKING, Any, ClassVar, Literal, Protocol, runtime_checkable
from urllib.parse import urlparse

import httpx

from lexgraph_lah.config import settings
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.core.clock import today
from lexgraph_lah.graph.bilingual_router import (
    normalize_and_expand_query,
    phrase_re,
    phrase_translations,
)
from lexgraph_lah.graph.citations import QuestionCitation, topic_of
from lexgraph_lah.graph.reranker import (
    AUTHORITY_WEIGHTS,
    content_tokens,
    filter_by_territorial_scope,
)
from lexgraph_lah.ingestion.text_canonicalizer import is_malay
from lexgraph_lah.schemas import domain as _d

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_LOG = logging.getLogger(__name__)
_EXTERNAL_RETRY_SECONDS = 60.0
TerritorialTierLiteral = Literal["Sabah", "Sarawak", "Labuan", "Peninsular", "Federal"]
_STOPWORDS_RAW = "a ada adalah an and are as at atau bagi bahawa be boleh by can dalam dan dari daripada dengan di do does for from how if in ini into is it its itu jika juga ke kepada kerana lah may must of oleh on or our pada sebagai secara serta shall should supaya that the their this tidak to under untuk was were what when where which who why will with within without yang"
_STOPWORDS: set[str] = set(_STOPWORDS_RAW.split())


def _parse_root_tbl(tbl: str) -> dict[str, str]:
    return {w: root for root, ws in _rl.parse_dsl_rows(tbl, 2) for w in ws.split()}


_BM_ROOT_EXCEPTIONS = _parse_root_tbl(
    """
pindah|pemindahan memindahkan dipindahkan perpindahan
proses|pemprosesan memproses diproses pemproses
kawal|pengawalan mengawal dikawal pengawal
lantik|pelantikan melantik dilantik
dedah|pendedahan mendedahkan didedahkan terdedah
beritahu|pemberitahuan memberitahu diberitahu
kira|pengiraan mengira dikira
bayar|pembayaran membayar dibayar bayaran
simpan|penyimpanan menyimpan disimpan simpanan
lindung|perlindungan pelindungan melindungi dilindungi
langgar|pelanggaran melanggar dilanggar
lesen|pelesenan melesenkan dilesenkan
daftar|pendaftaran mendaftar didaftarkan didaftar
guna|penggunaan menggunakan digunakan pengguna
hantar|penghantaran menghantar dihantar
setuju|persetujuan bersetuju disetujui
izin|keizinan mengizinkan diizinkan
bocor|kebocoran membocorkan
selamat|keselamatan
wajib|kewajipan mewajibkan diwajibkan
larang|larangan melarang dilarang
kecuali|pengecualian mengecualikan dikecualikan
selaras|penyelarasan menyelaraskan
pantau|pemantauan memantau dipantau
audit|pengauditan mengaudit diaudit
sah|pengesahan mengesahkan disahkan
had|pengehadan mengehadkan dihadkan
mansuh|pemansuhan memansuhkan dimansuhkan
atur|peraturan pengaturan
dakwa|pendakwaan
sumber|penyumberan
kerap|kekerapan
telus|ketelusan
tanggungjawab|kebertanggungjawaban
accountab|akauntabiliti
pinjam|peminjaman meminjam
credit|kredit
installment|ansuran
interest|faedah
satu|disatukan penyatuan menyatukan
patuh|pematuhan mematuhi ketidakpatuhan
penalti|penalti
sekat|sekatan menyekat
"""
)
_EN_STEM_OVERRIDES = _parse_root_tbl(
    """
notifi|notifications notification notifying notify notified
transfer|transferring transferred transfers
replicat|replicated replication replicating
telemetri|telemetry
automat|automated automatically automation
algorithm|algorithmic algorithms
score|scoring scored
split|splitting
defer|deferred deferral
discretion|discretionary
installment|installments instalments instalment
processor|processors
process|processing processed
controller|controllers
outsourc|outsourced outsourcing
subcontract|subcontractors subcontractor
subprocessor|subprocessors
penalti|penalties penalty
liabil|liabilities liability
invoic|invoices invoicing invoiced
consolid|consolidated consolidation
unstamp|unstamped
stamp|stamping stamped
safeguard|safeguards
biometr|biometric biometrics
employe|employees
employ|employers employment
overtim|overtime
jurisdict|jurisdictions jurisdiction
exclus|exclusions exclusion
exempt|exemptions exemption
licens|licensing licensed licensing_regime
audit|auditing audits audited
encrypt|encryption encrypted
cryptograph|cryptographic
crossborder|cross-border crossborder
retain|retention retained retaining retains
domin|dominant dominance
"""
)
_EN_STEM_VALS = frozenset(_EN_STEM_OVERRIDES.values())
_CIRCUM_RAW = "memper:kan memper:i diper:kan diper:i meng:kan meny:kan mem:kan men:kan me:kan ber:an ter:an ke:an pem:an pen:an peng:an peny:an per:an pe:an di:kan di:i me:i men:i mem:i meng:i meny:i"
_BM_CIRCUMFIXES = tuple((p, s) for t in _CIRCUM_RAW.split() for p, s in (t.split(":"),))
_BM_PRE_RAW = "memper diper meng meny mem men me ber ter di pe ke"
_BM_SUF_RAW = "kan nya lah an i"
_BM_PREFIXES, _BM_SUFFIXES = tuple(_BM_PRE_RAW.split()), tuple(_BM_SUF_RAW.split())
_CONCEPT_CLUSTERS = tuple(
    (cid, tuple(nids.split(",")), tuple(ph.split(";")), exp)
    for cid, nids, ph, exp in _rl.parse_dsl_rows(
        """
CONCEPT_CROSS_BORDER_TRANSFER|PDPA-2010-SEC-129,PDPD-CBPDT|follow-the-sun;follow the sun;telemetry replication;global telemetry;regional support hub;regional support hubs;overseas hub;overseas support;offshore mirror;mirroring customer;mirroring logs;cross-border;outside malaysia;luar malaysia;hab sokongan serantau;salinan data luar negara;pemindahan rentas sempadan;replikasi telemetri;singapore hub;foreign data center;foreign cloud|crossborder transfer outside malaysia section 129 cbpdt adequacy telemetry replication overseas hub
CONCEPT_AI_GOVERNANCE_HITL|MOSTI-AIGE|automated customer risk scoring;automated risk scoring;without manual review;no manual review;without human;human-in-the-loop;human on the loop;human-on-the-loop;algorithmic decision;autonomous scoring;black-box scoring;auto-scoring;tanpa semakan manusia;penilaian risiko automatik;tadbir urus ai;prinsip ai bertanggungjawab;aige;keputusan automatik|aige mosti ai governance ethics human-in-the-loop automated customer risk scoring manual review audit trail
CONCEPT_BNPL_DEFERRED_CREDIT|ACT-873-SEC-3,ACT-873-SEC-40,ACT-873-SEC-77,SKP-CS-18|discretionary deferred fee splitting;deferred fee splitting;fee splitting;split-pay;split payment;pay in 4;pay later;bnpl;buy now pay later;deferred installment;installment plan;bayaran tangguh;ansuran tertangguh;beli sekarang bayar kemudian;kredit pengguna;skp;non-bank credit|consumer credit act 873 bnpl deferred fee splitting skp licensing
CONCEPT_FLAT_RATE_INTEREST|SKP-CS-18,ACT-212-SEC-14,BNM-PF|flat-rate interest;flat rate interest;flat-rate financing;flat rate charge;rule-of-78;rule of 78;sum of digits;peraturan 78;caj rata;kadar rata|rule of 78 flat rate interest reducing balance effective interest rate
CONCEPT_DATA_BREACH_SLA|PDPA-2010-SEC-12B,PDPD-DBN,PUA-220,CSA-2024-SEC-23,BNM-BCM|breach notification;data breach;cyber security incident;security incident;unauthorized access;data exposure;exfiltration;kebocoran data;insiden siber;pencerobohan data;pemberitahuan insiden;72 hours;72 jam;6 hours;6 jam;2 hours;2 jam;14 days;14 hari;notis insiden;notify affected|breach notification incident reporting 72 hours 7 days 6 hours 2 hours pdpa section 12b act 854 bnm business continuity management
CONCEPT_PROCESSOR_SECURITY_DUTY|PDPA-2010-SEC-9|bear zero statutory liability;waives statutory liability;disclaims all security responsibility;processor exclusion;tiada liabiliti berkanun;pengecualian liabiliti pemproses;technical and organizational safeguards;encryption safeguards;pemproses data;kawalan keselamatan|data processor direct statutory security obligation section 9 pdpa act 709 liability safeguards
CONCEPT_DPO_APPOINTMENT|PDPA-2010-SEC-12A,JPDP-CIRC-01,PDPD-DPO|data protection officer;dpo;pegawai perlindungan data;ppd;privacy lead;pelantikan pegawai perlindungan|data protection officer dpo section 12a pdpa act 709
CONCEPT_BNM_OUTSOURCING_BYOK|BNM-OUTSOURCING,BNM-RMIT|cryptographic key ownership;encryption key custody;byok;vendor holds all keys;sub-contractor without prior approval;sub-processor appointment without consent;waives regulator inspection;right to audit;regulator audit access;penyumberan luar;kunci penyulitan;hak audit pengawal selia|bnm outsourcing rmit cryptographic key ownership byok sub-contractor prior notice regulator audit rights
CONCEPT_STAMP_DUTY|ACT-378|stamp duty;duti setem;unstamped agreement;tidak bersetem;admissibility in court;self-assessment stamp;stsds;sdsas;30 days stamping;rm3,000 monthly salary;rm300 employment threshold;taksir sendiri setem|stamp act 1949 act 378 self-assessment 30 days section 35A section 52 inadmissibility employment rm3000
CONCEPT_MYINVOIS_EINVOICE|ACT-53-MYINVOIS-10K,ACT-53-SEC-82C,ACT-53-EINV-72H|consolidated e-invoice;monthly consolidated;lump sum monthly;lump sum receipt;bundling single invoices;bundle single transactions;exceeding rm10,000;over rm10,000;lebih rm10,000;rm10,000;rm 10,000;rm10000;gabung invois;gabung semua invois;invois bulanan;e-invois disatukan;bil bulanan;self-billed import;myinvois;lhdn;72-hour cancellation|income tax act 53 section 82c myinvois lhdn consolidated e-invoice over rm10000 72 hours invois bulanan
CONCEPT_PUBLIC_VENDOR_DATA_SHARING|ACT-864|public sector vendor;government agency dataset;ministry portal contractor;data sharing act;akta perkongsian data;vendor agensi awam|data sharing act 2025 act 864 section 17 public sector contractor vendor
CONCEPT_ONLINE_SAFETY|ACT-866,PUA-465,PUA-244|online safety;keselamatan dalam talian;act 866;akta 866;under-16;under 16;bawah 16;age verification;pengesahan umur;harmful content;kandungan memudaratkan;social media;media sosial;child protection code;kod perlindungan kanak-kanak|online safety act 2025 act 866 licensed applications service provider harmful content report child protection code age verification 16 online safety plan
CONCEPT_LABOUR_TERRITORIAL|EA-1955,SABAH-CAP67,SARAWAK-CAP76,LABUAN-FSA|overtime multiplier;working hours;shift hours;kerja lebih masa;waktu bekerja;sabah labour;sarawak labour;labuan offshore|employment working hours overtime rates sabah cap 67 sarawak cap 76 labuan act 704 peninsular act 265
CONCEPT_GIG_WORKERS_ACT872|ACT-872|gig workers;pekerja gig;act 872;akta 872;perkeso;algorithmic deactivation;penyahaktifan algoritma;gig workers tribunal;tribunal pekerja gig;service agreement schedule;jadual perjanjian perkhidmatan|gig workers act 872 perkeso remittance algorithmic deactivation tribunal waiver service agreement schedule
CONCEPT_GOVERNMENT_PROCUREMENT_ACT882|ACT-882|government procurement;perolehan kerajaan;act 882;akta 882;procurement appeal tribunal;tribunal rayuan perolehan|government procurement act 882 transfer of contract approval procurement appeal tribunal
CONCEPT_LANGUAGE_OF_LAWS|ACT-32|act 32;akta 32;national language act;akta bahasa kebangsaan;national language text;authoritative text;teks sahih;language version;versi bahasa;teks bahasa kebangsaan|national language acts 1963/67 act 32 section 6 authoritative text of laws national language english prescribed
CONCEPT_COMPUTATION_OF_TIME|ACT-388|act 388;akta 388;interpretation acts;akta tafsiran;computation of time;computing time;pengiraan masa;weekly holiday;kelepasan mingguan|interpretation acts 1948 and 1967 act 388 section 54 computation of time weekly holiday public holiday
CONCEPT_CONTRACT_LIMITS|ACT-136|liquidated damages;ganti rugi jumlah tertentu;penalty clause;fasal penalti;restraint of trade;sekatan perdagangan;non-compete;non-competition;tidak bersaing;restraint of legal proceedings;sekatan prosiding;unlawful object;tujuan yang menyalahi undang-undang;remote and indirect loss|contracts act 1950 act 136 section 75 section 74 section 28 section 29 section 24 reasonable compensation restraint of trade
CONCEPT_MULE_ACCOUNT|ACT-574-SEC-424|mule account;akaun keldai;rent out bank account;lend bank account;payment instrument of another|penal code act 574 section 424a 424b 424c bank account payment instrument without lawful authority
CONCEPT_ACT777_BO|ACT-777,SSM-BO,SSM-PD-7,SSM-PD-9|beneficial owner;pemunya benefisial;act 777;akta 777;act a1701;e-bos;ebos;nominee shield;penama korporat;mbrs;pd 7/2021|companies act 2016 act 777 division 8a act a1701 beneficial ownership ssm e-bos 14 days 7 years retention nominee disclosure
CONCEPT_COMPUTER_CRIMES|ACT-563,ACT-889|computer crimes act;act 563;akta 563;jenayah komputer;cybercrimes act;cybercrimes bill;cybercrimes 2026;act 889;akta 889;jenayah siber;mydigital id;hacking;hacked;menggodam;shared password;sharing passwords;share passwords;kongsi kata laluan;access without authority;unauthorised access to a computer;unauthorized access to a computer;capaian tanpa kuasa;digital evidence;bukti digital|computer crimes act 1997 act 563 sections 3 6 access without authority password wrongful communication cybercrimes act 2026 act 889
""",
        4,
    )
)
_FOREIGN_RAW = "state of delaware|delaware llc|delaware law|laws of new york|aaa arbitration|united kingdom residents|uk gdpr|uk information commissioner|data protection act 2018|california consumer privacy act|ccpa|eu gdpr|irish data protection commission|tokyo weather|weather forecast for tokyo|nasi lemak sambal|office pantry|espresso beans|singapore employment act|laws of singapore|courts of singapore|raffles place|sgd|european union|eu ai act|brussels|gdpr|uk ico|united kingdom|england and wales|australian privacy act|japan appi|hong kong pdpo|french labour|german federal data protection|state of california|tokyo|pcpd|app 8"
_MY_NEXUS_RAW = "malaysia|kuala lumpur|putrajaya|cyberjaya|penang|johor|sabah|sarawak|labuan|peninsular|ringgit|myr|mykad|nric|ssm|lhdn|myinvois|bnm|bank negara|nacsa|pdpd|mcmc|skp|mosti|aige|act 709|akta 709|act 854|akta 854|act 873|akta 873|act 378|akta 378|act 53|akta 53|act 265|cap. 67|cap. 76|pdpa|rmit|rm |rm10|rm3|perkeso|pekerja gig|gig workers|act 872|act 882|perolehan kerajaan|government procurement|procurement appeal tribunal|act 777|akta 777|a1701|e-bos|pemunya benefisial|beneficial owner|mydigital id|cybercrimes act|cybercrimes bill|jenayah siber|act 889|akta 889|act 563|akta 563|act 866|akta 866"
_FOREIGN_LAW_MARKERS = tuple(_FOREIGN_RAW.split("|"))
_MALAYSIAN_NEXUS_MARKERS = tuple(_MY_NEXUS_RAW.split("|"))
_LIGATURE_MAP = str.maketrans(
    {
        "\ufb00": "ff",
        "\ufb01": "fi",
        "\ufb02": "fl",
        "\ufb03": "ffi",
        "\ufb04": "ffl",
        "\u2013": "-",
        "\u2014": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
    }
)
_SPACED_LETTERS_RE = re.compile(r"\b(?:[A-Za-z]\s+){2,}[A-Za-z]\b")
_WS_RE = re.compile(r"\s+")
_MIXED_AD_RE = re.compile(
    r"\b(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]+\b"
)
_OCR_NUM_RE = re.compile(r"[0-9OlI]+")
_TOKEN_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_RM_COMMA_RE = re.compile(r"\brm\s*([0-9]{1,3}(?:,[0-9]{3})+)\b")
_SEC_REF_RE = re.compile(r"\b(?:section|seksyen|sec\.?|s\.?)\s*([0-9]+[a-z]?)\b")
_RN_FIXES = tuple(
    (re.compile(p, re.IGNORECASE), r)
    for p, r in (
        (r"\brnandatory\b", "mandatory"),
        (r"\brnalaysia\b", "malaysia"),
        (r"\binforrnation\b", "information"),
        (r"\bcorncern", "concern"),
    )
)
_OCR_WORDS_RAW = "sectlon compllance llablllty llability notlfication notlflcatlon prlvacy lnformation lnvoice lnvolce malaysla lncldent lncident m1nutes"
_OCR_ALPHA_WORDS = set(_OCR_WORDS_RAW.split())
_EXCL_LEVELS = frozenset(
    (
        _d.HierarchyLevel.ACT,
        _d.HierarchyLevel.PART,
        _d.HierarchyLevel.CHAPTER,
        _d.HierarchyLevel.PROVISO,
        _d.HierarchyLevel.ILLUSTRATION,
        _d.HierarchyLevel.CASE,
    )
)


def normalize_ocr_text(text: str) -> str:
    """Repairs ligatures, spaced letters, alpha-digit swaps, and rn->m OCR artifacts."""
    cl = _SPACED_LETTERS_RE.sub(
        lambda m: _WS_RE.sub("", m.group(0)), text.translate(_LIGATURE_MAP)
    )

    def _fix(m: re.Match[str]) -> str:
        w = m.group(0)
        if _OCR_NUM_RE.fullmatch(w):
            return (
                w.replace("O", "0")
                .replace("o", "0")
                .replace("I", "1")
                .replace("l", "1")
            )
        if re.fullmatch(r"[A-Za-z]+\d+", w):
            c = w.replace("0", "o").replace("1", "i")
            return c if c.lower() in _OCR_ALPHA_WORDS else w
        if sum(1 for c in w if c.isalpha()) >= 2:
            f = w.replace("0", "o").replace("1", "l")
            return (
                w.replace("0", "o").replace("1", "i")
                if f.lower() in _OCR_ALPHA_WORDS
                else f
            )
        return w

    cl = _MIXED_AD_RE.sub(_fix, cl)
    for pat, repl in _RN_FIXES:
        cl = pat.sub(repl, cl)
    return cl


@functools.lru_cache(maxsize=16384)
def stem_bm_token(tok: str) -> str:
    low = tok.lower().strip("._-")
    if len(low) <= 2:
        return low
    if low in _BM_ROOT_EXCEPTIONS:
        return _BM_ROOT_EXCEPTIONS[low]
    if low in _EN_STEM_OVERRIDES:
        return _EN_STEM_OVERRIDES[low]
    for p, s in _BM_CIRCUMFIXES:
        if (
            low.startswith(p)
            and low.endswith(s)
            and len(core := low[len(p) : len(low) - len(s)]) >= 4
        ):
            return _BM_ROOT_EXCEPTIONS.get(core, core)
    for p in _BM_PREFIXES:
        if low.startswith(p) and len(low) - len(p) >= 4:
            if (cand := low[len(p) :]) in _BM_ROOT_EXCEPTIONS:
                return _BM_ROOT_EXCEPTIONS[cand]
            for s in _BM_SUFFIXES:
                if cand.endswith(s) and len(cand) - len(s) >= 4:
                    return cand[: len(cand) - len(s)]
            return cand
    for s in _BM_SUFFIXES:
        if low.endswith(s) and len(low) - len(s) >= 4:
            return low[: len(low) - len(s)]
    if len(low) >= 6 and low.endswith("ies"):
        return low[:-3] + "i"
    if len(low) >= 6 and low.endswith("ing"):
        return low[:-3]
    if len(low) >= 5 and low.endswith("ed"):
        return low[:-2]
    return (
        low[:-1]
        if len(low) >= 5 and low.endswith("s") and not low.endswith("ss")
        else low
    )


def tokenize_bilingual(text: str, *, include_stems: bool = True) -> list[str]:
    norm = normalize_ocr_text(text).lower()
    out: list[str] = []
    for raw in _TOKEN_RE.findall(norm):
        if len(cl := raw.strip("-")) < 2 or cl in _STOPWORDS:
            continue
        out.append(cl)
        if "-" in cl:
            for part in cl.split("-"):
                if len(part) >= 2 and part not in _STOPWORDS:
                    out.append(part)
                    if include_stems and (stp := stem_bm_token(part)) != part:
                        out.append(stp)
        if include_stems:
            if (st := stem_bm_token(cl)) and st != cl:
                out.append(st)
            if (
                "l" in cl
                and (sa := stem_bm_token(cl.replace("l", "i"))) != st
                and sa in _EN_STEM_VALS
            ):
                out.append(sa)
    if include_stems:
        out.extend(
            f"rm{m.group(1).replace(',', '')}" for m in _RM_COMMA_RE.finditer(norm)
        )
        out.extend(f"sec{m.group(1)}" for m in _SEC_REF_RE.finditer(norm))
    return out


def _detect_concept_clusters(text: str) -> list[str]:
    norm = normalize_ocr_text(text).lower()
    return [
        tag for tag, _, trigs, _ in _CONCEPT_CLUSTERS if any(tr in norm for tr in trigs)
    ]


def _synonyms_for_node(node: _d.StatutoryNode) -> str:
    nu = node.node_id.upper()
    ex = [
        p
        for tag, pfxs, trs, syn in _CONCEPT_CLUSTERS
        if any(nu.startswith(x) for x in pfxs)
        for p in (tag.lower(), syn, *trs)
    ]
    if node.regime_code:
        ex.append(node.regime_code.lower().replace("_", " "))
    return " ".join(ex)


def _node_obligations_text(node: _d.StatutoryNode) -> str:
    return " ".join(
        f"{c.regime_id} {c.modality} {c.metric_key} {c.operator} {c.threshold_value} {c.unit} {c.recipient or ''} {c.notice_stage or ''} {c.description}"
        for c in node.deontic_constraints
    )


def resolve_territorial_tier(node: _d.StatutoryNode) -> TerritorialTierLiteral:
    sc = set(node.territorial_scope)
    if _d.TerritorialScope.ALL_MALAYSIA in sc:
        return "Federal"
    for enum_v, lbl in (
        (_d.TerritorialScope.SABAH, "Sabah"),
        (_d.TerritorialScope.SARAWAK, "Sarawak"),
        (_d.TerritorialScope.LABUAN, "Labuan"),
        (_d.TerritorialScope.PENINSULAR_MALAYSIA, "Peninsular"),
    ):
        if enum_v in sc:
            return lbl  # type: ignore[return-value]
    return "Federal"


@runtime_checkable
class EmbeddingProvider(Protocol):
    @property
    def provider_name(self) -> str: ...
    @property
    def dimensions(self) -> int: ...
    def embed_texts(self, texts: list[str]) -> list[list[float]]: ...
    def embed_query(self, query: str) -> list[float]: ...


@functools.lru_cache(maxsize=32768)
def _hash_feature(feature: str, dim: int) -> tuple[int, float]:
    dg = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(dg[:4], "little") % dim, (1.0 if (dg[4] & 1) == 0 else -1.0)


def _l2_norm(vec: list[float]) -> list[float]:
    return (
        [v * (1.0 / math.sqrt(sq)) for v in vec]
        if (sq := sum(v * v for v in vec)) > 0.0
        else vec
    )


class DeterministicSubwordEmbedder:
    """Zero-network deterministic hashed subword + bilingual concept embedder."""

    def __init__(self, dimensions: int = 256) -> None:
        self._dim = max(32, int(dimensions))

    @property
    def provider_name(self) -> str:
        return "subword-deterministic-v1"

    @property
    def dimensions(self) -> int:
        return self._dim

    def _embed_single(self, text: str) -> list[float]:
        vec = [0.0] * self._dim

        def _add(feat: str, w: float) -> None:
            i, s = _hash_feature(feat, self._dim)
            vec[i] += s * w

        norm = normalize_ocr_text(text).lower()
        toks = tokenize_bilingual(norm, include_stems=True)
        for tok in toks:
            _add(f"w:{tok}", 1.5)
            pad = f"<{tok}>"
            for n in (3, 4):
                for i in range(max(0, len(pad) - n + 1)):
                    _add(f"c{n}:{pad[i : i + n]}", 0.45)
        for i in range(len(toks) - 1):
            _add(f"bg:{toks[i]}_{toks[i + 1]}", 1.1)
        for tag in _detect_concept_clusters(norm):
            _add(f"concept:{tag}", 4.5)
        return _l2_norm(vec)

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        return [self._embed_single(t) for t in texts]

    def embed_query(self, query: str) -> list[float]:
        return self._embed_single(query)


class LiveHTTPEmbeddingAdapter:
    """Production HTTP embedding adapter for OpenAI-compatible and Gemini endpoints."""

    def __init__(
        self,
        *,
        api_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        dimensions: int | None = None,
        timeout_seconds: float | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._api_url = (api_url or settings.embedding_api_url or "").strip()
        p = urlparse(self._api_url)
        if p.scheme.lower() not in {"http", "https"} or not p.netloc:
            raise ValueError(
                f"LiveHTTPEmbeddingAdapter requires a valid http/https EMBEDDING_API_URL; got {self._api_url!r}."
            )
        self._api_key = (
            settings.embedding_api_key if api_key is None else api_key
        ).strip()
        self._model = (
            model or settings.embedding_model or "text-embedding-004"
        ).strip()
        self._dim = int(dimensions or settings.embedding_dim or 256)
        self._timeout = float(
            timeout_seconds or settings.embedding_timeout_seconds or 10.0
        )
        self._transport = transport

    @property
    def provider_name(self) -> str:
        return f"http:{self._model}"

    @property
    def dimensions(self) -> int:
        return self._dim

    def _post_json(self, payload: dict[str, Any]) -> dict[str, Any]:
        hdrs = {
            "Content-Type": "application/json",
            **(
                {
                    "Authorization": f"Bearer {self._api_key}",
                    "x-goog-api-key": self._api_key,
                }
                if self._api_key
                else {}
            ),
        }
        kw: dict[str, Any] = {
            "timeout": self._timeout,
            "follow_redirects": False,
            **({"transport": self._transport} if self._transport is not None else {}),
        }
        with httpx.Client(**kw) as cli:
            resp = cli.post(self._api_url, json=payload, headers=hdrs)
            resp.raise_for_status()
            if not isinstance(parsed := resp.json(), dict):
                raise TypeError("Embedding endpoint returned non-object JSON payload.")
            return parsed

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        lu = self._api_url.lower()
        if (
            "generativelanguage" in lu
            or ":embedcontent" in lu
            or ":batchembedcontents" in lu
        ):
            if ":batchembedcontents" in lu:
                return [
                    _l2_norm([float(x) for x in it.get("values", [])])
                    for it in self._post_json(
                        {
                            "requests": [
                                {
                                    "model": f"models/{self._model}",
                                    "content": {"parts": [{"text": t}]},
                                }
                                for t in texts
                            ]
                        }
                    ).get("embeddings")
                    or []
                ]
            return [
                _l2_norm(
                    [
                        float(x)
                        for x in self._post_json(
                            {
                                "model": f"models/{self._model}",
                                "content": {"parts": [{"text": t}]},
                            }
                        )
                        .get("embedding", {})
                        .get("values", [])
                    ]
                )
                for t in texts
            ]
        rows = sorted(
            self._post_json({"model": self._model, "input": texts}).get("data") or [],
            key=lambda r: int(r.get("index", 0)),
        )
        return [_l2_norm([float(x) for x in it.get("embedding", [])]) for it in rows]

    def embed_query(self, query: str) -> list[float]:
        return res[0] if (res := self.embed_texts([query])) else [0.0] * self._dim


def build_embedding_provider(
    provider: str | None = None,
    *,
    api_url: str | None = None,
    api_key: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> EmbeddingProvider:
    ch = (provider or settings.embedding_provider or "subword").strip().lower()
    if ch in {"subword", "deterministic", "memory", "offline"}:
        return DeterministicSubwordEmbedder(dimensions=settings.embedding_dim)
    if ch in {"http", "live", "openai", "gemini"}:
        return LiveHTTPEmbeddingAdapter(
            api_url=api_url, api_key=api_key, transport=transport
        )
    raise ValueError(
        f"Unsupported EMBEDDING_PROVIDER={ch!r}; expected 'subword' or 'http'."
    )


def _cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(map(operator.mul, a, b))
    return max(0.0, min(1.0, dot)) if math.isfinite(dot) else 0.0


_EXPLAIN_CACHE_LOCK = threading.RLock()
_EXPLAIN_CACHE: dict[tuple[Any, ...], _d.RetrievalExplainResponse] = {}


_BM25_CACHE_LOCK = threading.RLock()
_NODE_BM25_FIELDS_CACHE: dict[
    Any, tuple[dict[str, Counter[str]], dict[str, int], frozenset[str]]
] = {}
_BM25_SNAPSHOT_CACHE: dict[Any, BM25FIndex] = {}
_SHARED_SUBWORD_VEC_CACHE: dict[Any, tuple[float, ...]] = {}


def _constraint_sig(n: _d.StatutoryNode) -> tuple[tuple[str, str, str, str], ...]:
    return tuple(
        sorted(
            (c.metric_key, c.operator, str(c.threshold_value), c.modality)
            for c in n.deontic_constraints
        )
    )


def _node_content_key(
    n: _d.StatutoryNode, pt: _d.StatutoryNode | None
) -> tuple[Any, ...]:
    return (
        n.node_id,
        n.content_hash,
        pt.content_hash if pt else "",
        n.act_name,
        n.section_code,
        n.gazette_ref or "",
        _constraint_sig(n),
    )


class BM25FIndex:
    _UNKNOWN_WORD_WEIGHT: ClassVar[float] = 4.0  # that of a word in about 4 provisions
    FIELD_WEIGHTS: ClassVar[dict[str, float]] = {
        "title": 2.0,
        "section": 2.5,
        "text_en": 1.5,
        "text_bm": 1.5,
        "obligations": 1.8,
        "synonyms": 1.6,
    }
    FIELD_B: ClassVar[dict[str, float]] = {
        "title": 0.50,
        "section": 0.30,
        "text_en": 0.75,
        "text_bm": 0.75,
        "obligations": 0.50,
        "synonyms": 0.50,
    }

    def __init__(
        self,
        nodes: list[_d.StatutoryNode],
        *,
        node_lookup: dict[str, _d.StatutoryNode] | None = None,
        k1: float = 1.2,
    ) -> None:
        self._k1, self._nodes = k1, nodes
        lk = node_lookup or {n.node_id: n for n in nodes}
        self._doc_fields, self._field_lens, self._doc_vocab = (
            dict[str, dict[str, Counter[str]]](),
            dict[str, dict[str, int]](),
            dict[str, frozenset[str]](),
        )
        ftot, df = defaultdict[str, int](int), Counter[str]()
        for n in nodes:
            pt = lk.get(n.translation_node_id) if n.translation_node_id else None
            ck = _node_content_key(n, pt)
            if (cached := _NODE_BM25_FIELDS_CACHE.get(ck)) is None:
                en_t, bm_t = (
                    (n.text, pt.text if pt else "")
                    if n.normalized_language == "en"
                    else (pt.text if pt else "", n.text)
                )
                raw = {
                    "title": f"{n.act_name} {n.act_number} {n.gazette_ref or ''} {n.case_citation or ''}",
                    "section": f"{n.section_code} {n.subsection_code or ''} {n.node_id}",
                    "text_en": en_t,
                    "text_bm": bm_t,
                    "obligations": _node_obligations_text(n),
                    "synonyms": _synonyms_for_node(n),
                }
                df_d, lf_d, vac = (
                    dict[str, Counter[str]](),
                    dict[str, int](),
                    set[str](),
                )
                for fn, rv in raw.items():
                    toks = tokenize_bilingual(rv, include_stems=True)
                    df_d[fn], lf_d[fn] = (cnt := Counter(toks)), max(1, len(toks))
                    vac.update(cnt)
                cached = (df_d, lf_d, frozenset(vac))
                if len(_NODE_BM25_FIELDS_CACHE) >= 4096:
                    _NODE_BM25_FIELDS_CACHE.clear()
                _NODE_BM25_FIELDS_CACHE[ck] = cached
            df_d, lf_d, dvoc = cached
            (
                self._doc_fields[n.node_id],
                self._field_lens[n.node_id],
                self._doc_vocab[n.node_id],
            ) = df_d, lf_d, dvoc
            for fn in self.FIELD_WEIGHTS:
                ftot[fn] += lf_d[fn]
            for term in dvoc:
                df[term] += 1
        nd = max(1, len(nodes))
        self._avg_lens = {
            fn: max(1.0, ftot[fn] / float(nd)) for fn in self.FIELD_WEIGHTS
        }
        self._idf = {
            t: math.log(1.0 + (nd - f + 0.5) / (f + 0.5)) for t, f in df.items()
        }
        post_tmp: dict[str, list[tuple[str, float, tuple[str, ...]]]] = defaultdict(
            list
        )
        k1 = self._k1
        for n in nodes:
            nid = n.node_id
            df_d, lf_d = self._doc_fields[nid], self._field_lens[nid]
            for term in self._doc_vocab[nid]:
                ptf = 0.0
                mfs: list[str] = []
                for fn, w in self.FIELD_WEIGHTS.items():
                    if (tf := df_d[fn].get(term, 0)) > 0:
                        mfs.append(fn)
                        b = self.FIELD_B[fn]
                        ptf += w * (
                            tf / (1.0 - b + b * (lf_d[fn] / self._avg_lens[fn]))
                        )
                if ptf > 0.0:
                    post_tmp[term].append((nid, ptf / (k1 + ptf), tuple(mfs)))
        self._postings: dict[str, tuple[tuple[str, float, tuple[str, ...]], ...]] = {
            t: tuple(v) for t, v in post_tmp.items()
        }

    def score_all(
        self, query_tokens: list[str], node_ids: list[str]
    ) -> tuple[dict[str, float], dict[str, list[str]]]:
        tots: dict[str, float] = dict.fromkeys(node_ids, 0.0)
        mfs_map: dict[str, set[str]] = {nid: set() for nid in node_ids}
        idf_get = self._idf.get
        post_get = self._postings.get
        for t in dict.fromkeys(query_tokens):
            if (idf := idf_get(t, 0.0)) <= 0.0:
                continue
            if (plist := post_get(t)) is None:
                continue
            for nid, norm_tf, fns in plist:
                if nid in tots:
                    tots[nid] += idf * norm_tf
                    mfs_map[nid].update(fns)
        return (
            {nid: round(v, 4) for nid, v in tots.items()},
            {nid: sorted(fs) for nid, fs in mfs_map.items()},
        )

    def coverage(self, topic: str) -> dict[str, float]:
        """Share of a topic's words, rare ones counting more, that each provision uses.

        A provision may use the word itself or a translation of the phrase it is in.
        """
        phrases = phrase_translations(topic.lower())
        words: list[tuple[float, list[frozenset[str]]]] = []
        for word in dict.fromkeys(content_tokens(topic)):
            forms = tokenize_bilingual(word, include_stems=True)
            weight = max(
                (self._idf[t] for t in forms if t in self._idf),
                default=self._UNKNOWN_WORD_WEIGHT,
            )
            ways = [frozenset({t}) for t in forms] + [
                frozenset(tokenize_bilingual(t, include_stems=False))
                for phrase, translations in phrases
                if any(phrase_re(part).fullmatch(word) for part in phrase.split())
                for t in translations
            ]
            words.append((weight, ways))
        if not words:
            return dict.fromkeys(self._doc_vocab, 1.0)
        total = sum(w for w, _ in words)
        return {
            nid: sum(w for w, ways in words if any(way <= voc for way in ways)) / total
            for nid, voc in self._doc_vocab.items()
        }

    def score_node(
        self, node_id: str, query_tokens: list[str]
    ) -> tuple[float, list[str]]:
        if (df_d := self._doc_fields.get(node_id)) is None or (
            lf_d := self._field_lens.get(node_id)
        ) is None:
            return 0.0, []
        tot, mfs = 0.0, set[str]()
        for t in dict.fromkeys(query_tokens):
            if (idf := self._idf.get(t, 0.0)) <= 0.0:
                continue
            ptf = 0.0
            for fn, w in self.FIELD_WEIGHTS.items():
                if (tf := df_d[fn].get(t, 0)) > 0:
                    mfs.add(fn)
                    b = self.FIELD_B[fn]
                    ptf += w * (tf / (1.0 - b + b * (lf_d[fn] / self._avg_lens[fn])))
            if ptf > 0.0:
                tot += idf * (ptf / (self._k1 + ptf))
        return round(tot, 4), sorted(mfs)


def _node_embedding_text(
    n: _d.StatutoryNode, *, node_lookup: dict[str, _d.StatutoryNode]
) -> str:
    pt = node_lookup.get(n.translation_node_id) if n.translation_node_id else None
    return " ".join(
        (
            n.act_name,
            n.act_number,
            n.section_code,
            n.text,
            pt.text if pt else "",
            _node_obligations_text(n),
            _synonyms_for_node(n),
        )
    )


def _has_exclusive_foreign_law_signal(query: str) -> bool:
    norm = normalize_ocr_text(query).lower()
    return any(m in norm for m in _FOREIGN_LAW_MARKERS) and not any(
        m in norm for m in _MALAYSIAN_NEXUS_MARKERS
    )


class HybridStatutoryRetriever:
    """BM25F + subword/dense cosine + 1-hop graph boost fused via RRF (k=60)."""

    def __init__(
        self,
        *,
        store: TemporalGraphStore | None = None,
        embedder: EmbeddingProvider | None = None,
        rrf_k: int = 60,
    ) -> None:
        self._store = store
        self._embedder = (
            embedder if embedder is not None else build_embedding_provider()
        )
        self._offline_embedder = DeterministicSubwordEmbedder(settings.embedding_dim)
        self._skip_external_until = 0.0
        self._rrf_k = max(1, int(rrf_k))
        self._doc_vec_cache: dict[tuple[str, str, str], Sequence[float]] = {}

    def _get_store(self) -> TemporalGraphStore:
        if self._store is None:
            from lexgraph_lah.graph.temporal_store import get_default_temporal_store

            self._store = get_default_temporal_store()
        return self._store

    def _skey(
        self,
        n: _d.StatutoryNode,
        lk: dict[str, _d.StatutoryNode],
        embedder: EmbeddingProvider,
    ) -> tuple[Any, ...]:
        return (
            embedder.provider_name,
            embedder.dimensions,
            *_node_content_key(
                n, lk.get(n.translation_node_id) if n.translation_node_id else None
            ),
        )

    def _put_vec(
        self,
        ik: tuple[str, str, str],
        vec: tuple[float, ...],
        sk: tuple[Any, ...] | None,
    ) -> None:
        if len(self._doc_vec_cache) >= 4096:
            self._doc_vec_cache.clear()
        self._doc_vec_cache[ik] = vec
        if sk is not None:
            if len(_SHARED_SUBWORD_VEC_CACHE) >= 4096:
                _SHARED_SUBWORD_VEC_CACHE.clear()
            _SHARED_SUBWORD_VEC_CACHE[sk] = vec

    def _node_vectors(
        self,
        nodes: list[_d.StatutoryNode],
        node_lookup: dict[str, _d.StatutoryNode],
        embedder: EmbeddingProvider,
    ) -> dict[str, Sequence[float]]:
        use_sh = embedder.provider_name == "subword-deterministic-v1"
        out: dict[str, Sequence[float]] = {}
        missing: list[_d.StatutoryNode] = []
        for n in nodes:
            ik = (embedder.provider_name, n.node_id, n.content_hash)
            if (cv := self._doc_vec_cache.get(ik)) is not None:
                out[n.node_id] = cv
            elif use_sh and (
                sv := _SHARED_SUBWORD_VEC_CACHE.get(
                    self._skey(n, node_lookup, embedder)
                )
            ):
                self._put_vec(ik, sv, None)
                out[n.node_id] = sv
            else:
                missing.append(n)
        if missing:
            texts = [_node_embedding_text(n, node_lookup=node_lookup) for n in missing]
            # A short reply raises here, and explain() then ranks offline.
            for n, v in zip(missing, embedder.embed_texts(texts), strict=True):
                self._put_vec(
                    (embedder.provider_name, n.node_id, n.content_hash),
                    vec := tuple(v),
                    self._skey(n, node_lookup, embedder) if use_sh else None,
                )
                out[n.node_id] = vec
        return out

    def _embed(
        self,
        text: str,
        nodes: list[_d.StatutoryNode],
        node_lookup: dict[str, _d.StatutoryNode],
    ) -> tuple[EmbeddingProvider, list[float], dict[str, Sequence[float]]]:
        """Embeds a text and the provisions to compare it with, using one provider for all.

        If an external service fails, the offline embedder takes over for a minute.
        """
        external = not isinstance(self._embedder, DeterministicSubwordEmbedder)
        if not external or time.monotonic() >= self._skip_external_until:
            try:
                vectors = self._node_vectors(nodes, node_lookup, self._embedder)
                return self._embedder, self._embedder.embed_query(text), vectors
            except (httpx.HTTPError, ValueError, TypeError) as exc:
                if not external:
                    raise
                _LOG.warning(
                    "Embedding service %s failed (%s). Ranking with the offline embedder for %.0f s.",
                    self._embedder.provider_name,
                    type(exc).__name__,
                    _EXTERNAL_RETRY_SECONDS,
                )
                self._skip_external_until = time.monotonic() + _EXTERNAL_RETRY_SECONDS
        offline = self._offline_embedder
        vectors = self._node_vectors(nodes, node_lookup, offline)
        return offline, offline.embed_query(text), vectors

    def explain(
        self,
        *,
        query: str,
        as_of_date: date | None = None,
        territorial_scope: _d.TerritorialScope | str | None = None,
        top_k: int = 5,
        abstention_threshold: float | None = None,
        regimes: list[str] | None = None,
        candidate_nodes: list[_d.StatutoryNode] | None = None,
        store: TemporalGraphStore | None = None,
        enable_temporal_filter: bool = True,
        enable_rrf_dense: bool = True,
        is_question: bool = True,
        both_languages: bool = False,
    ) -> _d.RetrievalExplainResponse:
        """Ranks the provisions in force on a date against a question or a passage.

        A question that cites an Act or a section is answered from that Act or section only.
        Pass is_question=False for contract text, which may cite one law and concern another.
        A question gets each provision once, in its own language, unless both_languages is set.
        With enable_rrf_dense=False it is a plain BM25 baseline, used to measure the rest.
        """
        st, ed = store or self._get_store(), as_of_date or today()
        clean_query = normalize_ocr_text(query) if enable_rrf_dense else query
        # "The Singapore Employment Act" is not Act 265, although the title matches.
        is_for = _has_exclusive_foreign_law_signal(query)
        citation = QuestionCitation.parse(
            clean_query if is_question and enable_rrf_dense and not is_for else ""
        )
        thr = (
            settings.abstention_threshold
            if abstention_threshold is None
            else float(abstention_threshold)
        )
        sv = (
            territorial_scope.value
            if isinstance(territorial_scope, _d.TerritorialScope)
            else territorial_scope
        )
        nlook = rn if isinstance(rn := getattr(st, "_nodes", None), dict) else st.nodes
        nregs = (
            frozenset(r.strip().upper() for r in regimes if r.strip())
            if regimes
            else frozenset()
        )
        eck: tuple[Any, ...] | None = None
        if candidate_nodes is None and isinstance(rn, dict):
            eck = (
                id(st),
                getattr(st, "_mutation_version", 0),
                len(rn),
                len(getattr(st, "_edges", ())),
                self._embedder.provider_name,
                self._rrf_k,
                query,
                ed,
                sv,
                top_k,
                thr,
                tuple(sorted(nregs)),
                enable_temporal_filter,
                enable_rrf_dense,
                is_question,
                both_languages,
            )
            with _EXPLAIN_CACHE_LOCK:
                if (ehit := _EXPLAIN_CACHE.get(eck)) is not None:
                    return _d.RetrievalExplainResponse.model_construct(
                        query=ehit.query,
                        detected_language=ehit.detected_language,
                        as_of_date=ehit.as_of_date,
                        territorial_scope=ehit.territorial_scope,
                        abstention_threshold=ehit.abstention_threshold,
                        is_abstained=ehit.is_abstained,
                        abstention_reason=ehit.abstention_reason,
                        max_score=ehit.max_score,
                        embedding_provider=ehit.embedding_provider,
                        rrf_k=ehit.rrf_k,
                        candidates=list(ehit.candidates),
                    )
        nq, dl, et = normalize_and_expand_query(clean_query)
        if enable_temporal_filter:
            valid = (
                filter_by_territorial_scope(
                    [
                        n
                        for n in candidate_nodes
                        if (
                            st._is_node_valid_on(n, ed)
                            if hasattr(st, "_is_node_valid_on")
                            else n.is_active_on(ed)
                        )
                    ],
                    territorial_scope,
                )
                if candidate_nodes is not None
                else st.query_point_in_time(
                    as_of_date=ed,
                    include_citations=True,
                    include_translations=True,
                    territorial_scope=territorial_scope,
                )
            )
        else:
            valid = filter_by_territorial_scope(
                list(candidate_nodes)
                if candidate_nodes is not None
                else [
                    n for n in nlook.values() if n.hierarchy_level not in _EXCL_LEVELS
                ],
                territorial_scope,
            )
        if nregs:
            valid = [n for n in valid if n.regime_code.upper() in nregs]
        if not valid:
            return _d.RetrievalExplainResponse(
                query=query,
                detected_language=dl,
                as_of_date=ed,
                territorial_scope=sv,
                abstention_threshold=thr,
                is_abstained=True,
                abstention_reason=f"ABSTAINED: Zero statutory provisions active on {ed.isoformat()} for territorial_scope={territorial_scope!r}.",
                max_score=0.0,
                embedding_provider=self._embedder.provider_name,
                rrf_k=self._rrf_k,
                candidates=[],
            )
        skey = tuple(
            sorted(
                (
                    n.node_id,
                    n.version,
                    n.content_hash,
                    n.act_name,
                    n.act_number,
                    n.section_code,
                    n.language,
                    _constraint_sig(n),
                    nlook[n.translation_node_id].content_hash
                    if n.translation_node_id and n.translation_node_id in nlook
                    else "",
                )
                for n in valid
            )
        )
        with _BM25_CACHE_LOCK:
            idx = _BM25_SNAPSHOT_CACHE.get(skey)
        if idx is None:
            built = BM25FIndex(valid, node_lookup=nlook)
            with _BM25_CACHE_LOCK:
                if (idx := _BM25_SNAPSHOT_CACHE.get(skey)) is None:
                    if len(_BM25_SNAPSHOT_CACHE) >= 64:
                        _BM25_SNAPSHOT_CACHE.pop(next(iter(_BM25_SNAPSHOT_CACHE)))
                    _BM25_SNAPSHOT_CACHE[skey] = idx = built
        embedder, qv = self._embedder, list[float]()
        node_vecs: dict[str, Sequence[float]] = {}
        if enable_rrf_dense:
            qc = set(_detect_concept_clusters(query))
            qf = " ".join((query, nq, " ".join(et), " ".join(c.lower() for c in qc)))
            qt = tokenize_bilingual(qf, include_stems=True)
            embedder, qv, node_vecs = self._embed(qf, valid, nlook)
        else:
            qc, qt = set[str](), tokenize_bilingual(query, include_stems=False)
        bm_sc, mf_map = idx.score_all(qt, [n.node_id for n in valid])
        vec_sc = {
            n.node_id: (
                round(_cosine_similarity(qv, node_vecs[n.node_id]), 4)
                if enable_rrf_dense
                else 0.0
            )
            for n in valid
        }
        _rank = lambda sc_m, min_v: {
            nid: i
            for i, nid in enumerate(
                sorted(
                    (n.node_id for n in valid if sc_m[n.node_id] > min_v),
                    key=lambda x: (
                        -sc_m[x],
                        int(nlook[x].authority_tier) if x in nlook else 9,
                        x,
                    ),
                ),
                1,
            )
        }
        bm_r, vec_r = (
            _rank(bm_sc, 0.0),
            (_rank(vec_sc, 0.08) if enable_rrf_dense else {}),
        )
        k, vids = self._rrf_k, {n.node_id for n in valid}
        prelim = {
            nid: (1.0 / (k + bm_r[nid]) if nid in bm_r else 0.0)
            + (1.0 / (k + vec_r[nid]) if nid in vec_r else 0.0)
            for nid in vids
        }
        seeds = [
            nid
            for nid, sc in sorted(prelim.items(), key=lambda x: (-x[1], x[0]))[:3]
            if sc > 0.0
        ]
        n_best: dict[str, int] = {}
        if enable_rrf_dense:
            allow = {
                _d.TemporalEdgeType.CITES,
                _d.TemporalEdgeType.HAS_TRANSLATION,
                _d.TemporalEdgeType.BM_EN_EQUIVALENT,
                _d.TemporalEdgeType.AMENDS,
            }

            def _rec(e: Any, o: str, sr: int) -> None:
                if (
                    e.edge_type in allow
                    and (not enable_temporal_filter or e.effective_date <= ed)
                    and o in vids
                    and ((p := n_best.get(o)) is None or sr < p)
                ):
                    n_best[o] = sr

            es, et_, ei = (
                getattr(st, "_edges_by_source", None),
                getattr(st, "_edges_by_target", None),
                getattr(st, "_ensure_edge_indexes", None),
            )
            if callable(ei) and isinstance(es, dict) and isinstance(et_, dict):
                ei()
                for sr, sid in enumerate(seeds, 1):
                    for e in es.get(sid, ()):
                        if e.target_id != sid:
                            _rec(e, e.target_id, sr)
                    for e in et_.get(sid, ()):
                        if e.source_id != sid:
                            _rec(e, e.source_id, sr)
            else:
                for sr, sid in enumerate(seeds, 1):
                    for e in st.edges:
                        o = (
                            e.target_id
                            if e.source_id == sid
                            else (e.source_id if e.target_id == sid else "")
                        )
                        if o and o != sid:
                            _rec(e, o, sr)
        f_pen, max_rrf, platt_d = (
            (0.42 if is_for else 1.0),
            2.0 / (k + 1.0),
            2.5 / (k + 1.0),
        )
        rqt = (
            frozenset(tokenize_bilingual(query, include_stems=True))
            if enable_rrf_dense
            else frozenset()
        )
        rqd = max(1, len(rqt))
        cited_ids = {n.node_id for n in valid if citation.is_exactly(n)}
        # Every provision of a cited Act matches its name, so only the topic tells them apart.
        topic = topic_of(clean_query) if citation.acts else ""
        covered = idx.coverage(topic) if citation.acts else {}
        if citation.topic_acts and covered:
            # "PDPA and stamp duty on data processing agreements" asks the PDPA about data
            # processing agreements, not about stamp duty.
            own_topic = idx.coverage(topic_of(clean_query, citation.topic_acts))
            covered |= {
                n.node_id: own_topic[n.node_id]
                for n in valid
                if citation.act_of(n) not in citation.topic_acts
            }
        if content_tokens(topic) and (cited_ids or len(citation.acts) > 1):
            # After the cited section, offer the Acts' other sections on the same topic.
            citation = citation._replace(sections=frozenset())
        entries: list[
            tuple[_d.StatutoryNode, float, float, float, float, float, float]
        ] = []
        for n in valid:
            if citation.rules_out(n):
                continue
            nid, bs, vs = n.node_id, bm_sc[n.node_id], vec_sc[n.node_id]
            br, vr, gb = (
                (1.0 / (k + bm_r[nid]) if nid in bm_r else 0.0),
                (1.0 / (k + vec_r[nid]) if nid in vec_r else 0.0),
                (0.5 / (k + n_best[nid]) if nid in n_best else 0.0),
            )
            if (trrf := round(br + vr + gb, 6)) <= 0.0:
                continue
            aw, nu = AUTHORITY_WEIGHTS.get(n.authority_tier, 0.70), nid.upper()
            chit = (
                1.0
                if enable_rrf_dense
                and qc
                and any(
                    t in qc and any(nu.startswith(p) for p in ps)
                    for t, ps, _, _ in _CONCEPT_CLUSTERS
                )
                else 0.0
            )
            ev_b = (
                (
                    0.34 * (bs / (bs + 6.0) if bs > 0 else 0.0)
                    + 0.32 * vs
                    + 0.14 * min(1.0, (br + vr + gb) / platt_d)
                    + 0.12 * (len(rqt & idx._doc_vocab.get(nid, frozenset())) / rqd)
                    + 0.14 * chit
                    + 0.04 * aw
                )
                if enable_rrf_dense
                else (
                    0.48 * (bs / (bs + 4.5) if bs > 0 else 0.0)
                    + 0.16 * min(1.0, (br + vr) / max_rrf)
                    + 0.08 * aw
                )
                * f_pen
            )
            entries.append((n, bs, vs, gb, trrf, chit, ev_b))
        top_ev = sorted(
            (
                (n.node_id, n.translation_node_id, eb)
                for n, _, _, _, _, _, eb in entries
            ),
            key=lambda x: (-x[2], x[0]),
        )[:4]
        cands: list[_d.RetrievalExplainCandidate] = []
        for n, bs, vs, gb, trrf, chit, eb in entries:
            nid = n.node_id
            if enable_rrf_dense:
                bo = next(
                    (
                        oe
                        for oid, op, oe in top_ev
                        if oid != nid and oid != n.translation_node_id and op != nid
                    ),
                    0.0,
                )
                z = (
                    14.0
                    * (eb + 0.08 * max(0.0, min(1.0, (eb - bo) / max(eb, 1e-6))) - 0.44)
                    - (7.0 if is_for else 0.0)
                    - (3.0 if bs < 4.5 and vs < 0.32 and chit == 0.0 else 0.0)
                )
                cal = round(max(0.005, min(0.995, 1.0 / (1.0 + math.exp(-z)))), 4)
            else:
                cal = round(
                    max(0.0, min(0.99, eb * (0.65 if bs < 2.2 and vs < 0.35 else 1.0))),
                    4,
                )
            if nid in cited_ids:
                cal = 0.99
            elif covered:
                z = 12.0 * (covered[nid] - 0.38)
                cal = round(min(0.99, 1.0 / (1.0 + math.exp(-z))), 4)
            cands.append(
                _d.RetrievalExplainCandidate(
                    node_id=nid,
                    act_name=n.act_name,
                    act_number=n.act_number,
                    section_code=n.section_code,
                    language=n.language,
                    bm25_score=bs,
                    vector_score=vs,
                    graph_boost_score=round(gb, 6),
                    rrf_score=trrf,
                    calibrated_score=cal,
                    temporal_valid=True
                    if enable_temporal_filter
                    else st._is_node_valid_on(n, ed),
                    territorial_tier=resolve_territorial_tier(n),
                    authority_tier=int(n.authority_tier),
                    matched_fields=mf_map[nid],
                    source_span_ids=[sp.span_id for sp in n.source_spans],
                )
            )
        ranked = sorted(
            cands,
            key=lambda c: (
                c.node_id not in cited_ids,
                -c.calibrated_score if covered else 0.0,
                -c.rrf_score,
                -c.calibrated_score,
                c.authority_tier,
                c.node_id,
            ),
        )
        if len(citation.acts | citation.topic_acts) > 1:
            # A question about two Acts gets the best of each before the second best of one.
            seen = Counter[str]()
            place: dict[str, int] = {}
            for c in ranked:
                act = citation.act_of(nlook[c.node_id])
                place[c.node_id] = seen[act]
                seen[act] += 1
            ranked.sort(key=lambda c: place[c.node_id])
        top = ranked[: max(1, top_k)]
        msc = max((c.calibrated_score for c in top), default=0.0)
        ab = not top or msc < thr
        if is_question and not both_languages:
            malay = is_malay(clean_query)
            found: dict[str, list[_d.RetrievalExplainCandidate]] = {}
            for c in ranked:
                found.setdefault(c.node_id.removesuffix("-BM"), []).append(c)
            for versions in found.values():
                versions.sort(key=lambda c: c.node_id.endswith("-BM") != malay)
            others = [c for versions in found.values() for c in versions[1:]]
            top = [versions[0] for versions in found.values()] + others
            top = top[: max(1, top_k)]
        if citation.acts and not cands:
            reason = f"ABSTAINED: The corpus holds no provision in force on {ed.isoformat()} that matches the Act or section cited."
        else:
            reason = f"ABSTAINED: Hybrid BM25F+Vector+RRF max calibrated score {msc:.4f} is below abstention threshold {thr:.2f}."
        resp = _d.RetrievalExplainResponse(
            query=query,
            detected_language=dl,
            as_of_date=ed,
            territorial_scope=sv,
            abstention_threshold=thr,
            is_abstained=ab,
            abstention_reason=reason if ab else None,
            max_score=round(msc, 4),
            embedding_provider=embedder.provider_name,
            rrf_k=k,
            candidates=top,
        )
        if eck is not None and embedder is self._embedder:
            with _EXPLAIN_CACHE_LOCK:
                if len(_EXPLAIN_CACHE) >= 512:
                    _EXPLAIN_CACHE.pop(next(iter(_EXPLAIN_CACHE)))
                _EXPLAIN_CACHE[eck] = resp
        return resp


default_hybrid_retriever = HybridStatutoryRetriever()
