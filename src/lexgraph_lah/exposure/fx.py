"""Deterministic Decimal FX conversion reusing cached BNM rates with zero I/O."""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal, InvalidOperation

from lexgraph_lah.exposure.models import CurrencyCode
from lexgraph_lah.telemetry.cost_tracker import default_bnm_fx_provider

CENT = Decimal("0.01")

DEFAULT_FX_RATES_TO_MYR: dict[str, Decimal] = {
    "MYR": Decimal("1.00"),
    "USD": Decimal("4.40"),
    "SGD": Decimal("3.30"),
    "EUR": Decimal("4.75"),
    "GBP": Decimal("5.55"),
}


def quantize_myr(value: Decimal) -> Decimal:
    """Rounds a Decimal monetary value to 2 decimal places using ROUND_HALF_UP."""
    try:
        return value.quantize(CENT, rounding=ROUND_HALF_UP)
    except InvalidOperation:
        raise ValueError(f"The amount {value:.2E} is too large to work with.") from None


def resolve_fx_rates(
    fx_overrides: dict[str, Decimal] | None = None,
) -> tuple[dict[str, Decimal], str]:
    """Resolves deterministic FX cross-rates to MYR using cached BNM USD rate if warm."""
    rates = dict(DEFAULT_FX_RATES_TO_MYR)
    cached_usd = getattr(default_bnm_fx_provider, "_cached_rate", None)
    if cached_usd is not None:
        rates["USD"] = Decimal(str(cached_usd))
        source = "bnm_cache"
    else:
        fb = default_bnm_fx_provider._fallback_rate()
        rates["USD"] = Decimal(str(fb))
        source = "fallback"

    if fx_overrides:
        applied = False
        for k, v in fx_overrides.items():
            code = k.strip().upper()
            dec_v = Decimal(str(v))
            if code in rates and dec_v.is_finite() and dec_v > Decimal(0):
                rates[code] = dec_v
                applied = True
        if applied:
            source = "override"
    return rates, source


def convert_to_myr(
    amount: Decimal,
    currency: CurrencyCode,
    rates: dict[str, Decimal],
) -> Decimal:
    """Converts `amount` in `currency` to exact quantized MYR."""
    rate = rates.get(currency, DEFAULT_FX_RATES_TO_MYR.get(currency, Decimal("1.00")))
    return quantize_myr(amount * rate)
