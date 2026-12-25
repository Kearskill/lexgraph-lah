import hashlib
import json
from datetime import date
from functools import lru_cache

from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.schemas import domain as _d

_REGIMES_RAW = (
    "ACT_709 ACT_854 BNM_RMIT ACT_265 SABAH_CAP67 SARAWAK_CAP76 ACT_704 ACT_136 "
    "ACT_658 ACT_864 ACT_866 ACT_872 ACT_873 ACT_877 ACT_882 ACT_562 ACT_563 "
    "ACT_378 ACT_53 MOSTI_AIGE ACT_694 ACT_712 ACT_758 ACT_599 ACT_777_BO "
    "ACT_889"
)
ALL_SUPPORTED_REGIMES: tuple[str, ...] = tuple(_REGIMES_RAW.split())
# In the corpus and the search, but without rules for contracts.
SEARCH_ONLY_REGIMES = ("ACT_32", "ACT_388", "ACT_574", "FEDERAL_CONSTITUTION")
_REGIME_ALIAS_TABLE = """
ACT_709|act_709;act 709;act709;pdpa;pdpa 2010;personal data protection act 2010;akta 709;p.u.(b) 522/2024;p.u. (b) 522/2024;cbpdt
ACT_854|act_854;act 854;act854;csa;csa 2024;cyber security act 2024;akta 854;p.u.(a) 220/2024;p.u. (a) 220/2024;p.u.(a) 219/2024;p.u. (a) 219/2024;p.u.(a) 221/2024;p.u. (a) 221/2024;p.u.(a) 222/2024;p.u. (a) 222/2024;p.u.(a) 47/2025;p.u. (a) 47/2025
BNM_RMIT|bnm_rmit;bnm rmit;rmit;bnm;bnm/rh/pd 028-98;bnm outsourcing;bnm/rh/pd 028-93;bnm business continuity management;bnm/rh/pd 028-126
ACT_265|act_265;act 265;act265;ea 1955;employment act 1955;akta 265;akta kerja 1955
SABAH_CAP67|sabah_cap67;sabah cap 67;sabah cap. 67;cap. 67;cap 67;sabah labour ordinance;ordinan buruh sabah
SARAWAK_CAP76|sarawak_cap76;sarawak cap 76;sarawak cap. 76;cap. 76;cap 76;sarawak labour ordinance;ordinan buruh sarawak
ACT_704|act_704;act 704;akta 704;labuan fsa
ACT_136|act_136;act 136;act136;akta 136;contracts act;contracts act 1950;akta kontrak 1950
ACT_658|act_658;act 658;act658;eca;eca 2006;electronic commerce act 2006;akta 658;akta perdagangan elektronik 2006
ACT_864|act_864;act 864;act864;akta 864;data sharing act;data sharing act 2025;akta perkongsian data 2025
ACT_866|act_866;act 866;act866;akta 866;onsa;online safety act;online safety act 2025;akta keselamatan dalam talian 2025
ACT_873|act_873;act 873;act873;akta 873;skp;bnpl;consumer credit act;consumer credit act 2025;akta kredit pengguna 2025;act 212;akta 212;hire-purchase act;hire-purchase act 1967;akta sewa beli 1967;act a1783;bnm/rh/pd 028-130
ACT_562|act_562;act 562;act562;akta 562;dsa 1997;digital signature act 1997;akta tandatangan digital 1997
ACT_563|act_563;act 563;act563;akta 563;cca 1997;computer crimes act 1997;akta jenayah komputer 1997
ACT_378|act_378;act 378;act378;akta 378;stamp act;stamp act 1949;akta setem;akta setem 1949;stsds;sdsas;stamp duty;duti setem
ACT_53|act_53;act 53;act53;akta 53;income tax act 1967;akta cukai pendapatan 1967;myinvois;e-invoice;e-invoicing;s. 82c;82c
MOSTI_AIGE|mosti_aige;mosti aige;aige;mosti;ai governance;ai ethics
ACT_872|act_872;act 872;act872;akta 872;gig workers;gig workers act;pekerja gig;perkeso gig
ACT_882|act_882;act 882;act882;akta 882;government procurement;perolehan kerajaan;procurement appeal tribunal
ACT_877|act_877;act 877;act877;akta 877;cross-border insolvency;cross border insolvency;insolvensi rentas sempadan;p.u. (b) 311/2026;p.u.(b) 311/2026;p.u. (a) 299/2026;p.u.(a) 299/2026;comi
ACT_694|act_694;act 694;act694;akta 694;macc;sprm;s. 17a;section 17a;t.r.u.s.t.;adequate procedures;p.u. (b) 247/2020
ACT_712|act_712;act 712;act712;akta 712;competition act;competition act 2010;akta persaingan 2010;mycc
ACT_758|act_758;act 758;act758;akta 758;fsa;fsa 2013;financial services act;financial services act 2013;akta perkhidmatan kewangan 2013;banking secrecy;schedule 11
ACT_599|act_599;act 599;act599;akta 599;cpa;cpa 1999;consumer protection act;consumer protection act 1999;akta perlindungan pengguna 1999;part iiia;unfair contract terms
ACT_777_BO|act_777_bo;act_777;act 777;act777;akta 777;act a1701;a1701;companies act 2016;akta syarikat 2016;division 8a;beneficial ownership;beneficial owner;pemunya benefisial;e-bos;ebos;pd 7/2021
ACT_889|act_889;act 889;act889;akta 889;cybercrimes act;cybercrimes act 2026;akta jenayah siber;akta jenayah siber 2026;cybercrimes_bill_2026;cybercrimes bill 2026;cybercrimes bill;cybercrime bill;cybercrimes 2026;ruu jenayah siber;jenayah siber 2026;mydigital id
"""
_REGIME_ALIASES = {
    a: c
    for ln in _REGIME_ALIAS_TABLE.strip().splitlines()
    for c, al in [ln.split("|", 1)]
    for a in al.split(";")
}
_COND_RANK = {
    "consent_or_adequacy_required": 2,
    "consent_only": 1,
}
_REGIME_SUBSTR_DSL = """
ACT_864|864;data sharing;perkongsian data
ACT_866|866;online safety;keselamatan dalam talian;onsa
ACT_873|873;consumer credit;kredit pengguna;bnpl;skp;act 212;akta 212;hire-purchase;hire purchase;sewa beli;a1783;028-130
ACT_562|562;digital signature;tandatangan digital
ACT_889|889;cybercrime;jenayah siber;mydigital id
ACT_777_BO|777;a1701;companies act;akta syarikat;division 8a;beneficial owner;pemunya benefisial;e-bos;ebos;pd 7/2021;pd 9/2024;118/2024
ACT_563|563;computer crimes;jenayah komputer
ACT_378|378;stamp act;akta setem;stsds;sdsas;stamp duty
ACT_53|act 53;act_53;akta 53;income tax;cukai pendapatan;myinvois;82c;120(1)(d)
MOSTI_AIGE|aige;mosti;ai governance
ACT_872|872;gig worker;pekerja gig
ACT_694|694;macc;sprm;17a;rasuah;corruption;bribery;t.r.u.s.t;247/2020
ACT_712|712;competition;persaingan;mycc;bid rigging;bid-rigging;410/2010;490/2026
ACT_758|758;financial services act;perkhidmatan kewangan;banking secrecy;kerahsiaan perbankan;schedule 11;jadual 11;276/2013
ACT_712|713;act a1800;act a1801;a1800;a1801;competition amendment 2026
ACT_599|599;consumer protection;perlindungan pengguna;part iiia;bahagian iiia;unfair contract;terma tidak adil;48/2011
ACT_877|877;insolvency;insolvensi;311/2026;299/2026;comi
ACT_882|882;government procurement;perolehan kerajaan;procurement appeal tribunal
ACT_854|854;219/2024;220/2024;221/2024;222/2024;47/2025;cyber
BNM_RMIT|rmit;bnm
ACT_709|709;pdpa;data peribadi;522/2024;cbpdt
ACT_658|658;electronic commerce;perdagangan elektronik
SABAH_CAP67|sabah;cap. 67;cap 67
SARAWAK_CAP76|sarawak;cap. 76;cap 76
ACT_265|265;employment act;akta kerja
ACT_704|704;labuan
ACT_136|136;contracts act;akta kontrak
"""
_REGIME_SUBSTR = tuple(
    (c, tuple(k.split(";")))
    for ln in _REGIME_SUBSTR_DSL.strip().splitlines()
    for c, k in [ln.split("|", 1)]
)
_GROUP_ALIASES: dict[str, tuple[str, ...]] = {
    "labour": ("ACT_265", "SABAH_CAP67", "SARAWAK_CAP76"),
    "employment": ("ACT_265", "SABAH_CAP67", "SARAWAK_CAP76"),
    "east_malaysia_labour": ("ACT_265", "SABAH_CAP67", "SARAWAK_CAP76"),
    "labour_ordinance": ("ACT_265", "SABAH_CAP67", "SARAWAK_CAP76"),
    "territorial": ("ACT_265", "SABAH_CAP67", "SARAWAK_CAP76", "ACT_704", "ACT_136"),
    "5_territory": ("ACT_265", "SABAH_CAP67", "SARAWAK_CAP76", "ACT_704", "ACT_136"),
    "all_territories": (
        "ACT_265",
        "SABAH_CAP67",
        "SARAWAK_CAP76",
        "ACT_704",
        "ACT_136",
    ),
    "all": ALL_SUPPORTED_REGIMES,
}


@lru_cache(maxsize=512)
def normalize_regime_key(raw: str) -> str:
    c = raw.strip().lower()
    if c in _REGIME_ALIASES:
        return _REGIME_ALIASES[c]
    return (
        "ACT_758"
        if c == "fsa"
        else next(
            (code for code, kws in _REGIME_SUBSTR if any(k in c for k in kws)),
            raw.strip().upper().replace(" ", "_"),
        )
    )


def normalize_regimes(regimes: list[str] | None) -> list[str]:
    if not regimes:
        return ["ACT_709"]
    seen, out = set[str](), list[str]()
    for it in regimes:
        c = it.strip().lower()
        for code in _GROUP_ALIASES.get(c) or (normalize_regime_key(it),):
            if code and code not in seen:
                seen.add(code)
                out.append(code)
    return out or ["ACT_709"]


class UnknownLawError(ValueError):
    """Someone named a law that is not in the corpus."""


def named_regimes(names: list[str]) -> list[str]:
    """The codes of the laws that a user named for a check.

    An unknown name, such as a typo, is refused: a check against no law finds nothing,
    and that looks like a pass.
    """
    known = {*ALL_SUPPORTED_REGIMES, *SEARCH_ONLY_REGIMES}
    for name in names:
        if name.strip() and not known.issuperset(normalize_regimes([name])):
            raise UnknownLawError(
                f"'{name.strip()[:60]}' is not a known law. "
                f"Use one of: {', '.join(ALL_SUPPORTED_REGIMES)}."
            )
    return normalize_regimes([n for n in names if n.strip()])


@lru_cache(maxsize=512)
def _infer_regime_cached(
    rc: str | None, nid: str, name: str, num: str, gaz: str | None
) -> str:
    return normalize_regime_key(rc if rc else f"{nid} {name} {num} {gaz or ''}".lower())


def infer_node_regime(node: _d.StatutoryNode) -> str:
    return _infer_regime_cached(
        node.regime_code, node.node_id, node.act_name, node.act_number, node.gazette_ref
    )


def _scope_matches(
    scopes: list[_d.TerritorialScope], target: _d.TerritorialScope
) -> bool:
    return (
        target == _d.TerritorialScope.ALL_MALAYSIA
        or target in scopes
        or _d.TerritorialScope.ALL_MALAYSIA in scopes
    )


def _constraint_rank_key(
    cand: _d.RegimeConstraintCandidate,
) -> tuple[int, float, int, str]:
    c, tier, val = (
        cand.constraint,
        int(cand.authority_tier),
        cand.constraint.threshold_value,
    )
    mr = {
        "PRE_COMMENCEMENT_ADVISORY": 3,
        "VOLUNTARY_GUIDELINE": 2,
        "PERMISSION": 1,
    }.get(c.modality, 0)
    if (
        c.operator == "<="
        and isinstance(val, (int, float))
        and not isinstance(val, bool)
    ):
        return (mr, float(val), tier, cand.node_id)
    if (
        c.operator == ">="
        and isinstance(val, (int, float))
        and not isinstance(val, bool)
    ):
        return (mr, -float(val), tier, cand.node_id)
    if isinstance(val, bool) and c.operator != "FORBIDDEN_CLAUSE":
        return (mr, 0.0 if val else 1.0, tier, cand.node_id)
    if isinstance(val, str) and c.operator != "FORBIDDEN_CLAUSE":
        return (mr, -float(_COND_RANK.get(val, 1)), tier, cand.node_id)
    return (mr, 0.0, tier, cand.node_id)


def _fmt_bound(c: _d.DeonticConstraint) -> str:
    return (
        f"FORBIDDEN({c.threshold_value})"
        if c.operator == "FORBIDDEN_CLAUSE"
        else f"{c.operator} {c.threshold_value}{' ' + c.unit if c.unit else ''}".strip()
    )


def _clone_envelope(env: _d.CompositeDeonticEnvelope) -> _d.CompositeDeonticEnvelope:
    """Fast shallow structural clone isolating mutable containers without copy.deepcopy."""
    return _d.CompositeDeonticEnvelope.model_construct(
        as_of_date=env.as_of_date,
        territorial_scope=env.territorial_scope,
        regimes_evaluated=list(env.regimes_evaluated),
        active_node_ids=list(env.active_node_ids),
        pending_commencement_node_ids=list(env.pending_commencement_node_ids),
        resolved_bounds=dict(env.resolved_bounds),
        pre_commencement_advisories=dict(env.pre_commencement_advisories),
        recipient_obligations=dict(env.recipient_obligations),
        inter_regime_conflicts=list(env.inter_regime_conflicts),
        envelope_hash=env.envelope_hash,
    )


class DeonticEnvelopeResolver:
    """Zero-token O(V + E) Multi-Regime Deontic Conflict Solver."""

    def __init__(self, store: TemporalGraphStore | None = None) -> None:
        self._store = store or get_default_temporal_store()

    def filter_active_nodes_for_regimes(
        self,
        regimes: list[str] | None,
        as_of_date: date,
        territorial_scope: _d.TerritorialScope | str | None = None,
        act_filter: str | None = None,
    ) -> list[_d.StatutoryNode]:
        active = self._store.query_point_in_time(
            as_of_date=as_of_date,
            act_name=act_filter,
            include_citations=True,
            include_translations=True,
            territorial_scope=territorial_scope,
        )
        if not regimes:
            return active
        tset = set(normalize_regimes(regimes))
        return [n for n in active if infer_node_regime(n) in tset]

    def resolve(
        self,
        regimes: list[str] | None,
        as_of_date: date,
        territorial_scope: _d.TerritorialScope | str | None = None,
    ) -> _d.CompositeDeonticEnvelope:
        tregs = normalize_regimes(regimes)
        sc = (
            territorial_scope
            if isinstance(territorial_scope, _d.TerritorialScope)
            else (
                _d.TerritorialScope(territorial_scope)
                if territorial_scope
                else _d.TerritorialScope.ALL_MALAYSIA
            )
        )
        cache, lock = (
            getattr(self._store, "_envelope_cache", None),
            getattr(self._store, "_cache_lock", None),
        )
        ck: tuple[object, ...] | None = None
        if cache is not None and lock is not None:
            rn, re_l = (
                getattr(self._store, "_nodes", None),
                getattr(self._store, "_edges", None),
            )
            ck = (
                getattr(self._store, "_mutation_version", 0),
                len(rn) if rn is not None else -1,
                len(re_l) if re_l is not None else -1,
                tuple(tregs),
                as_of_date,
                sc,
            )
            with lock:
                if (hit := cache.get(ck)) is not None:
                    return _clone_envelope(hit)
        active = self.filter_active_nodes_for_regimes(tregs, as_of_date, sc)
        tset = set(tregs)

        def _collect(
            nodes: list[_d.StatutoryNode], ov_mod: str | None = None
        ) -> tuple[
            dict[str, list[_d.RegimeConstraintCandidate]],
            dict[str, list[_d.RegimeConstraintCandidate]],
            list[str],
        ]:
            nids, bm, br, seen, all_ids = (
                list[str](),
                dict[str, list[_d.RegimeConstraintCandidate]](),
                dict[str, list[_d.RegimeConstraintCandidate]](),
                set[tuple[str, str, str, str, str, str]](),
                {n.node_id for n in nodes},
            )
            for n in nodes:
                rid = infer_node_regime(n)
                if rid not in tset:
                    continue
                nids.append(n.node_id)
                if not n.deontic_constraints or (
                    n.normalized_language == "ms" and n.translation_node_id in all_ids
                ):
                    continue
                for c in n.deontic_constraints:
                    if not _scope_matches(c.territorial_scope, sc):
                        continue
                    dk = (
                        rid,
                        n.act_number,
                        n.section_code,
                        c.metric_key,
                        c.recipient or "",
                        c.notice_stage or "",
                    )
                    if dk in seen:
                        continue
                    seen.add(dk)
                    ec = (
                        c.model_copy(update={"modality": ov_mod})
                        if ov_mod is not None
                        else c
                    )
                    cand = _d.RegimeConstraintCandidate(
                        regime_id=rid,
                        node_id=n.node_id,
                        act_name=n.act_name,
                        act_number=n.act_number,
                        section_code=n.section_code,
                        gazette_ref=n.gazette_ref,
                        authority_tier=n.authority_tier,
                        constraint=ec,
                    )
                    bm.setdefault(ec.metric_key, []).append(cand)
                    if ec.recipient and ov_mod is None:
                        br.setdefault(
                            f"{ec.recipient}:{ec.notice_stage or ec.metric_key}", []
                        ).append(cand)
            return bm, br, nids

        cbm, r_cands, _ = _collect(active)
        pend_n = (
            self._store.query_pending_commencement(
                as_of_date=as_of_date, territorial_scope=sc, include_translations=True
            )
            if hasattr(self._store, "query_pending_commencement")
            else []
        )
        pbm, _, pend_ids = _collect(pend_n, "PRE_COMMENCEMENT_ADVISORY")
        bounds, recips, conflicts = (
            dict[str, _d.ResolvedMetricBound](),
            dict[str, _d.RecipientNoticeObligation](),
            list[_d.InterRegimeConflictDelta](),
        )
        for mk in sorted(cbm):
            cs = sorted(cbm[mk], key=_constraint_rank_key)
            w, wc = cs[0], cs[0].constraint
            bounds[mk] = _d.ResolvedMetricBound(
                metric_key=mk,
                modality=wc.modality,
                operator=wc.operator,
                strictest_value=wc.threshold_value,
                unit=wc.unit,
                dominating_regime=w.regime_id,
                dominating_node_id=w.node_id,
                dominating_citation=w.citation,
                provenance_chain=cs,
            )
            seen_r = {w.regime_id}
            for o in cs[1:]:
                if (
                    o.regime_id not in seen_r
                    and o.constraint.threshold_value != wc.threshold_value
                ):
                    seen_r.add(o.regime_id)
                    conflicts.append(
                        _d.InterRegimeConflictDelta(
                            metric_key=mk,
                            winning_regime=w.regime_id,
                            winning_node_id=w.node_id,
                            winning_bound=wc.threshold_value,
                            superseded_regime=o.regime_id,
                            superseded_node_id=o.node_id,
                            superseded_bound=o.constraint.threshold_value,
                            delta_summary=f"{w.regime_id} ({w.node_id}: {_fmt_bound(wc)}) overrides looser {o.regime_id} ({o.node_id}: {_fmt_bound(o.constraint)}) for '{mk}'.",
                        )
                    )
        advs: dict[str, _d.ResolvedMetricBound] = {}
        for mk in sorted(pbm):
            pcs = sorted(pbm[mk], key=_constraint_rank_key)
            pw = pcs[0]
            ab = _d.ResolvedMetricBound(
                metric_key=mk,
                modality="PRE_COMMENCEMENT_ADVISORY",
                operator=pw.constraint.operator,
                strictest_value=pw.constraint.threshold_value,
                unit=pw.constraint.unit,
                dominating_regime=pw.regime_id,
                dominating_node_id=pw.node_id,
                dominating_citation=pw.citation,
                provenance_chain=pcs,
            )
            advs[mk] = ab
            bounds.setdefault(mk, ab)
        for rk in sorted(r_cands):
            rw = min(r_cands[rk], key=_constraint_rank_key)
            rc = rw.constraint
            recips[rk] = _d.RecipientNoticeObligation(
                recipient=rc.recipient or rk.split(":", 1)[0],
                notice_stage=rc.notice_stage or rc.metric_key,
                regime_id=rw.regime_id,
                node_id=rw.node_id,
                citation=rw.citation,
                metric_key=rc.metric_key,
                operator=rc.operator,
                threshold_value=rc.threshold_value,
                unit=rc.unit,
                description=rc.description,
            )
        basis = {
            "as_of_date": as_of_date.isoformat(),
            "territorial_scope": sc.value,
            "regimes": sorted(tregs),
            "bounds": {
                k: {
                    "val": v.strictest_value,
                    "op": v.operator,
                    "mod": v.modality,
                    "unit": v.unit,
                    "node": v.dominating_node_id,
                }
                for k, v in bounds.items()
            },
            "recipient_obligations": {
                k: {
                    "val": v.threshold_value,
                    "op": v.operator,
                    "metric": v.metric_key,
                    "unit": v.unit,
                    "node": v.node_id,
                }
                for k, v in recips.items()
            },
            "pending_commencement_node_ids": sorted(pend_ids),
            "pre_commencement_advisories": {
                k: {
                    "val": v.strictest_value,
                    "op": v.operator,
                    "mod": v.modality,
                    "unit": v.unit,
                    "node": v.dominating_node_id,
                }
                for k, v in advs.items()
            },
        }
        res = _d.CompositeDeonticEnvelope(
            as_of_date=as_of_date,
            territorial_scope=sc,
            regimes_evaluated=tregs,
            active_node_ids=sorted({n.node_id for n in active}),
            pending_commencement_node_ids=sorted(pend_ids),
            resolved_bounds=bounds,
            pre_commencement_advisories=advs,
            recipient_obligations=recips,
            inter_regime_conflicts=conflicts,
            envelope_hash=hashlib.sha256(
                json.dumps(basis, sort_keys=True).encode("utf-8")
            ).hexdigest(),
        )
        if cache is not None and lock is not None and ck is not None:
            with lock:
                if len(cache) >= 256:
                    cache.clear()
                cache[ck] = _clone_envelope(res)
            return _clone_envelope(res)
        return res
