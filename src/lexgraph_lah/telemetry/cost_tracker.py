"""Model pricing catalog, BNM FX adapter, FinOps telemetry, and tenant budget tracker."""

from __future__ import annotations

import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any, Literal

import httpx

from lexgraph_lah.config import settings
from lexgraph_lah.schemas.domain import TelemetrySummary, TenantFinOpsUsageResponse

LogicalModelTier = Literal["fast_tier", "reasoning_tier"]
BudgetPolicy = Literal["deterministic_fallback", "reject_429"]
_OFFLINE_GEMINI_KEYS = frozenset(
    {"mock-key-for-ci", "mock-ci-key-zero-cost", "your_key_here", ""}
)


class BudgetExceededError(RuntimeError):
    """Raised when a compliance run exceeds the configured FinOps USD or MYR cost ceiling."""


@dataclass(frozen=True, slots=True)
class ModelPricing:
    """Per-1M-token USD pricing entry for a Gemini model tier."""

    model_name: str
    input_cost_per_1m_usd: float
    output_cost_per_1m_usd: float
    cached_input_cost_per_1m_usd: float


MODEL_PRICING_CATALOG: dict[str, ModelPricing] = {
    n: ModelPricing(n, i, o, c)
    for n, i, o, c in (
        ("gemini-3.5-flash-lite", 0.30, 2.50, 0.03),
        ("gemini-3.8-flash", 1.50, 7.50, 0.15),
        ("gemini-2.5-flash-lite", 0.10, 0.40, 0.01),
        ("gemini-4-hydrogen", 0.50, 2.50, 0.05),
        ("gemini-4-neon", 3.00, 15.00, 0.15),
    )
}
# A price that holds up to and including a day, before the one in the catalog
_PRICES_UNTIL = {
    "gemini-3.8-flash": (
        date(2026, 12, 31),
        ModelPricing("gemini-3.8-flash", 0.75, 3.75, 0.075),
    )
}
# Google retired these on 1 December 2026 and lets the other model answer their calls.
_ANSWERED_BY = {
    "gemini-2.5-flash": "gemini-3.5-flash-lite",
    "gemini-2.5-pro": "gemini-3.8-flash",
}


def resolve_logical_tier(model_or_tier: str | None) -> LogicalModelTier:
    """Maps a logical tier or legacy alias to `'fast_tier'` or `'reasoning_tier'`."""
    low = (model_or_tier or "").strip().lower()
    return (
        "reasoning_tier"
        if low
        in {
            "reasoning_tier",
            "gemini-4-neon",
            "gemini-2.5-pro",
            settings.complex_model_name.lower(),
            settings.lexgraph_model_reasoning.lower(),
        }
        else "fast_tier"
    )


def _has_live_key() -> bool:
    return settings.gemini_api_key.strip() not in _OFFLINE_GEMINI_KEYS


def resolve_provider_model_id(
    selected_model: str | None, *, mode: Literal["mock", "live"] | None = None
) -> str:
    """Resolves a logical tier or legacy alias to the active Gemini provider model ID."""
    raw = (selected_model or settings.model_name).strip()
    if not (_has_live_key() if mode is None else mode == "live"):
        return {
            "fast_tier": settings.fast_model_name,
            "reasoning_tier": settings.complex_model_name,
        }.get(raw, raw)
    if raw in {"fast_tier", settings.fast_model_name, "gemini-4-hydrogen"}:
        return settings.lexgraph_model_fast
    if raw in {"reasoning_tier", settings.complex_model_name, "gemini-4-neon"}:
        return settings.lexgraph_model_reasoning
    return raw


def model_on_record(selected: str | None, tokens: int) -> str | None:
    """What a signed record names as the model: without a key, none was asked."""
    return selected if tokens or _has_live_key() else "deterministic-rules-zero-token"


def get_model_pricing(model_name: str | None) -> ModelPricing:
    """The price of the model that a name or tier stands for, else the one in the settings."""
    used = resolve_provider_model_id(model_name) if model_name else ""
    used = _ANSWERED_BY.get(used, used)
    if used in _PRICES_UNTIL:
        last_day, price = _PRICES_UNTIL[used]
        if datetime.now(UTC).date() <= last_day:
            return price
    return MODEL_PRICING_CATALOG.get(used) or ModelPricing(
        model_name or settings.model_name,
        settings.input_cost_per_1m_usd,
        settings.output_cost_per_1m_usd,
        settings.cached_input_cost_per_1m_usd,
    )


def select_model_tier(
    *,
    retry_count: int = 0,
    regimes: list[str] | None = None,
    cross_clause_anomaly_count: int = 0,
    security_finding_count: int = 0,
) -> tuple[str, str]:
    """Deterministically selects fast or complex LLM tier for an audit pass."""
    rs = [
        lbl
        for cond, lbl in (
            (retry_count > 0, f"counterfactual_retry:{retry_count}"),
            (
                cross_clause_anomaly_count > 0,
                f"cross_clause_anomalies:{cross_clause_anomaly_count}",
            ),
            (bool(regimes and len(regimes) >= 2), f"multi_regime:{len(regimes or ())}"),
            (security_finding_count > 0, f"security_findings:{security_finding_count}"),
        )
        if cond
    ]
    return (
        (settings.complex_model_name, ";".join(rs))
        if rs
        else (settings.fast_model_name, "single_regime_fast_path")
    )


select_model_for_audit = select_model_tier


def _default_fx_rate() -> float:
    return float(
        settings.lexgraph_usd_myr_fallback
        if settings.lexgraph_usd_myr_fallback is not None
        else settings.usd_to_myr_rate
    )


def _parse_bnm_usd_rate(payload: dict[str, Any]) -> float:
    data = payload.get("data")
    entries = (
        [e for e in data if isinstance(e, dict)]
        if isinstance(data, list)
        else ([data] if isinstance(data, dict) else None)
    )
    if entries is None:
        raise TypeError("BNM exchange-rate response missing 'data' object/list.")
    tgt = next(
        (
            e
            for e in entries
            if str(e.get("currency_code") or "").strip().upper() == "USD"
        ),
        entries[0] if len(entries) == 1 else None,
    )
    if tgt is None:
        raise ValueError("BNM exchange-rate payload contained no USD entry.")
    unit, rb = float(tgt.get("unit") or 1.0), tgt.get("rate")
    raw_mid = rb.get("middle_rate") if isinstance(rb, dict) else tgt.get("middle_rate")
    if raw_mid is None:
        raise ValueError("BNM USD entry missing 'middle_rate'.")
    parsed = float(raw_mid) / (unit if unit > 0 else 1.0)
    if parsed <= 0:
        raise ValueError(f"Invalid non-positive BNM FX rate: {parsed}")
    return round(parsed, 4)


class BNMFXRateProvider:
    """Async Bank Negara Malaysia OpenAPI USD/MYR rate adapter with TTL cache."""

    def __init__(
        self,
        *,
        api_url: str | None = None,
        cache_ttl_seconds: int | None = None,
        fetcher: Callable[[str], Awaitable[dict[str, Any]]] | None = None,
        enabled: bool | None = None,
    ) -> None:
        self._api_url, self._cache_ttl_seconds = api_url, cache_ttl_seconds
        self._fetcher, self._enabled = fetcher, enabled
        self._lock = threading.RLock()
        self._cached_rate: float | None = None
        self._cached_at_monotonic = 0.0

    def clear_cache(self) -> None:
        with self._lock:
            self._cached_rate, self._cached_at_monotonic = None, 0.0

    def _fallback_rate(self) -> float:
        return _default_fx_rate()

    async def get_usd_to_myr_rate(
        self, *, force_refresh: bool = False
    ) -> tuple[float, str]:
        ttl = max(
            1,
            int(
                self._cache_ttl_seconds
                if self._cache_ttl_seconds is not None
                else settings.bnm_fx_cache_ttl_seconds
            ),
        )
        enabled = (
            self._enabled
            if self._enabled is not None
            else (settings.bnm_fx_enabled or self._fetcher is not None)
        )
        if not enabled:
            return _default_fx_rate(), "fallback"
        now_m = time.monotonic()
        if not force_refresh:
            with self._lock:
                if (
                    self._cached_rate is not None
                    and (now_m - self._cached_at_monotonic) < ttl
                ):
                    return self._cached_rate, "bnm_cache"
        url = (self._api_url or settings.bnm_fx_api_url).strip()
        try:
            if self._fetcher is not None:
                payload = await self._fetcher(url)
            else:
                async with httpx.AsyncClient(timeout=5.0) as client:
                    resp = await client.get(
                        url, headers={"Accept": "application/vnd.BNM.API.v1+json"}
                    )
                    resp.raise_for_status()
                    payload = resp.json()
            rate = _parse_bnm_usd_rate(payload)
            with self._lock:
                self._cached_rate, self._cached_at_monotonic = rate, time.monotonic()
            return rate, "bnm_live"
        except (httpx.HTTPError, OSError, TimeoutError, ValueError, TypeError):
            with self._lock:
                if self._cached_rate is not None:
                    return self._cached_rate, "bnm_cache"
            return _default_fx_rate(), "fallback"


default_bnm_fx_provider = BNMFXRateProvider()


def compute_telemetry_summary(
    prompt_tokens: int,
    completion_tokens: int,
    latency_ms: float,
    retry_count: int,
    is_verified_grounded: bool,
    input_cost_per_1m_usd: float | None = None,
    output_cost_per_1m_usd: float | None = None,
    usd_to_myr_rate: float | None = None,
    trace_id: str | None = None,
    *,
    cached_prompt_tokens: int = 0,
    cached_input_cost_per_1m_usd: float | None = None,
    model_name: str | None = None,
    cache_hit: bool = False,
) -> TelemetrySummary:
    """Deterministically compute USD and MYR token costs for FinOps reporting."""
    p = get_model_pricing(model_name)
    in_r = (
        p.input_cost_per_1m_usd
        if input_cost_per_1m_usd is None
        else input_cost_per_1m_usd
    )
    out_r = (
        p.output_cost_per_1m_usd
        if output_cost_per_1m_usd is None
        else output_cost_per_1m_usd
    )
    c_r = (
        p.cached_input_cost_per_1m_usd
        if cached_input_cost_per_1m_usd is None
        else cached_input_cost_per_1m_usd
    )
    fx = settings.usd_to_myr_rate if usd_to_myr_rate is None else usd_to_myr_rate
    sp, scomp = max(0, prompt_tokens), max(0, completion_tokens)
    sc = min(sp, max(0, cached_prompt_tokens))
    usd = ((sp - sc) * in_r + sc * c_r + scomp * out_r) / 1_000_000.0
    return TelemetrySummary(
        prompt_tokens=sp,
        cached_prompt_tokens=sc,
        completion_tokens=scomp,
        total_tokens=sp + scomp,
        estimated_cost_usd=round(usd, 6),
        estimated_cost_myr=round(usd * fx, 6),
        latency_ms=round(max(0.0, latency_ms), 2),
        retry_count=max(0, retry_count),
        is_verified_grounded=is_verified_grounded,
        model_name=model_name,
        trace_id=trace_id,
        cache_hit=cache_hit,
    )


@dataclass(slots=True)
class _TenantMonthBucket:
    total_runs: int = 0
    cache_hit_runs: int = 0
    deterministic_fallback_runs: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cumulative_cost_usd: float = 0.0
    cumulative_cost_myr: float = 0.0
    fx_rate_used: float = 4.40
    fx_rate_source: str = "fallback"


class TenantFinOpsBudgetTracker:
    """Thread-safe per-tenant cumulative USD/MYR FinOps ledger & monthly circuit-breaker."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._buckets: dict[tuple[str, str], _TenantMonthBucket] = {}

    @staticmethod
    def current_billing_month() -> str:
        return datetime.now(UTC).strftime("%Y-%m")

    def reset(self, tenant_id: str | None = None) -> None:
        with self._lock:
            if tenant_id is None:
                self._buckets.clear()
            else:
                for k in [k for k in self._buckets if k[0] == tenant_id]:
                    del self._buckets[k]

    def record_usage(
        self,
        *,
        tenant_id: str,
        telemetry: TelemetrySummary,
        billing_month: str | None = None,
        cache_hit: bool = False,
        deterministic_fallback: bool = False,
        fx_rate_used: float | None = None,
        fx_rate_source: str = "fallback",
    ) -> TenantFinOpsUsageResponse:
        month = billing_month or self.current_billing_month()
        rate = float(fx_rate_used if fx_rate_used is not None else _default_fx_rate())
        myr = (
            telemetry.estimated_cost_myr
            if fx_rate_used is None
            else round(telemetry.estimated_cost_usd * rate, 6)
        )
        with self._lock:
            b = self._buckets.setdefault(
                (tenant_id, month),
                _TenantMonthBucket(fx_rate_used=rate, fx_rate_source=fx_rate_source),
            )
            b.total_runs += 1
            b.cache_hit_runs += int(cache_hit or telemetry.cache_hit)
            b.deterministic_fallback_runs += int(deterministic_fallback)
            b.prompt_tokens += max(0, telemetry.prompt_tokens)
            b.completion_tokens += max(0, telemetry.completion_tokens)
            b.total_tokens += max(0, telemetry.total_tokens)
            b.cumulative_cost_usd = round(
                b.cumulative_cost_usd + telemetry.estimated_cost_usd, 6
            )
            b.cumulative_cost_myr = round(b.cumulative_cost_myr + myr, 6)
            b.fx_rate_used, b.fx_rate_source = rate, fx_rate_source
        return self.get_usage(tenant_id=tenant_id, billing_month=month)

    def check_budget(
        self,
        tenant_id: str,
        *,
        billing_month: str | None = None,
        budget_myr: float | None = None,
        policy: BudgetPolicy | None = None,
    ) -> tuple[bool, BudgetPolicy, TenantFinOpsUsageResponse]:
        u = self.get_usage(
            tenant_id=tenant_id,
            billing_month=billing_month,
            budget_myr=budget_myr,
            policy=policy,
        )
        return u.budget_exceeded, u.budget_policy, u

    def get_usage(
        self,
        tenant_id: str,
        *,
        billing_month: str | None = None,
        budget_myr: float | None = None,
        policy: BudgetPolicy | None = None,
    ) -> TenantFinOpsUsageResponse:
        month = billing_month or self.current_billing_month()
        cfg = float(
            settings.lexgraph_tenant_monthly_budget_myr
            if budget_myr is None
            else budget_myr
        )
        rp = settings.lexgraph_budget_exceeded_policy if policy is None else policy
        ep: BudgetPolicy = (
            "reject_429"
            if str(rp).strip().lower() == "reject_429"
            else "deterministic_fallback"
        )
        with self._lock:
            b = self._buckets.get((tenant_id, month)) or _TenantMonthBucket(
                fx_rate_used=_default_fx_rate()
            )
            return TenantFinOpsUsageResponse(
                tenant_id=tenant_id,
                billing_month=month,
                total_runs=b.total_runs,
                cache_hit_runs=b.cache_hit_runs,
                deterministic_fallback_runs=b.deterministic_fallback_runs,
                prompt_tokens=b.prompt_tokens,
                completion_tokens=b.completion_tokens,
                total_tokens=b.total_tokens,
                cumulative_cost_usd=b.cumulative_cost_usd,
                cumulative_cost_myr=b.cumulative_cost_myr,
                monthly_budget_myr=round(max(0.0, cfg), 6),
                remaining_budget_myr=round(max(0.0, cfg - b.cumulative_cost_myr), 6)
                if cfg > 0.0
                else None,
                budget_exceeded=cfg > 0.0 and b.cumulative_cost_myr >= cfg,
                budget_policy=ep,
                fx_rate_used=b.fx_rate_used,
                fx_rate_source=b.fx_rate_source,
            )


default_tenant_budget_tracker = TenantFinOpsBudgetTracker()


def assert_within_budget(
    telemetry: TelemetrySummary, max_cost_usd: float = 0.005, max_tokens: int = 15_000
) -> None:
    """FinOps SLA guardrail raising BudgetExceededError if cost or token ceiling breaches."""
    if telemetry.estimated_cost_usd > max_cost_usd:
        raise BudgetExceededError(
            f"FinOps SLA breach: run cost ${telemetry.estimated_cost_usd:.6f} USD exceeded ceiling ${max_cost_usd:.6f} USD."
        )
    if telemetry.total_tokens > max_tokens:
        raise BudgetExceededError(
            f"FinOps SLA breach: total tokens ({telemetry.total_tokens}) exceeded ceiling ({max_tokens})."
        )
