"""SSRF-hardened dual-signed outbound webhook delivery for portfolio jobs."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import socket
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal

import httpx

from lexgraph_lah.config import settings
from lexgraph_lah.schemas.domain import WebhookDeliveryStatus
from lexgraph_lah.security.attestation_ledger import (
    AttestationSigner,
    default_attestation_ledger,
)

DNSResolver = Callable[[str, int], list[str]]
_BLOCKED_RAW = (
    "localhost localhost.localdomain ip6-localhost ip6-loopback "
    "metadata.google.internal metadata.goog"
)
_BLOCKED_HOSTS = frozenset(_BLOCKED_RAW.split())
_IP_RULES = (
    ("is_loopback", "Loopback address"),
    ("is_link_local", "Link-local / cloud metadata address"),
    ("is_private", "RFC1918 / private IP address"),
    ("is_multicast", "Multicast IP address"),
    ("is_reserved", "Reserved IP address"),
    ("is_unspecified", "Unspecified IP address"),
    ("is_site_local", "Site-local IP address"),
)
# A name can stand for many addresses. No more than these are tried.
_MOST_ADDRESSES = 4


class SSRFViolationError(ValueError):
    """Raised when a webhook URL targets a prohibited internal/insecure host."""


def _default_dns_resolver(host: str, port: int) -> list[str]:
    ips: list[str] = []
    for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        if (
            info[4]
            and isinstance(info[4][0], str)
            and (ip := info[4][0].split("%", 1)[0]) not in ips
        ):
            ips.append(ip)
    return ips


def _is_forbidden_ip(ip_str: str) -> str | None:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return f"Invalid IP address '{ip_str}'."
    if isinstance(ip, ipaddress.IPv6Address):
        ip = ip.ipv4_mapped or ip.sixtofour or ip
    for attr, lbl in _IP_RULES:
        if getattr(ip, attr, False):
            return f"{lbl} '{ip}' is blocked by SSRF guard."
    return (
        None
        if ip.is_global
        else f"Non-global IP address '{ip}' is blocked by SSRF guard."
    )


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _host_name(url: httpx.URL) -> str:
    """The host in the form in which it is looked up and certified."""
    return url.raw_host.decode("ascii").strip().lower().rstrip(".")


def _post_to_checked_address(
    client: httpx.Client,
    webhook_url: str,
    addresses: list[str],
    body: bytes,
    headers: dict[str, str],
) -> httpx.Response:
    """Posts to an address that was checked, under the name of the host in the URL.

    The server's certificate has to be for that name.
    """
    url = httpx.URL(webhook_url.strip())
    failure: httpx.TransportError = httpx.ConnectError("No address to connect to.")
    for address in addresses[:_MOST_ADDRESSES]:
        try:
            return client.post(
                url.copy_with(host=address),
                content=body,
                headers={**headers, "Host": url.netloc.decode("ascii")},
                extensions={"sni_hostname": _host_name(url)},
            )
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            failure = exc
    raise failure


def validate_webhook_url_ssrf(
    url: str,
    *,
    dns_resolver: DNSResolver | None = None,
    is_production: bool | None = None,
) -> list[str]:
    """Checks a webhook URL and every address that its host name stands for.

    Returns these addresses. Connect to one of them and not to the name, which can stand
    for another address when it is looked up again (DNS rebinding).
    """
    if not (raw := (url or "").strip()):
        raise SSRFViolationError("Webhook URL cannot be empty.")
    sc = raw.split("://", 1)[0].lower() if "://" in raw else "none"
    if sc not in {"http", "https"}:
        raise SSRFViolationError(
            f"Unsupported webhook URL scheme '{sc}'; only http/https allowed."
        )
    try:
        p = httpx.URL(raw)
    except httpx.InvalidURL as exc:
        raise SSRFViolationError(f"Webhook URL is not valid: {exc}") from exc
    if p.port is not None and not 0 < p.port < 65536:
        raise SSRFViolationError(f"Webhook URL has an invalid port: {p.port}.")
    if (
        settings.is_production if is_production is None else is_production
    ) and sc != "https":
        raise SSRFViolationError(
            "Non-HTTPS webhook URL is rejected in production (ENV=production)."
        )
    if p.username or p.password:
        raise SSRFViolationError("Embedded credentials in webhook URL are prohibited.")
    if not (host := _host_name(p)):
        raise SSRFViolationError("Webhook URL missing hostname.")
    if host in _BLOCKED_HOSTS or host.endswith((".localhost", ".internal")):
        raise SSRFViolationError(f"Webhook hostname '{host}' is blocked by SSRF guard.")
    if _is_ip_address(host):
        if err := _is_forbidden_ip(host):
            raise SSRFViolationError(err)
        return [host]
    try:
        res = (dns_resolver or _default_dns_resolver)(
            host, p.port or (443 if sc == "https" else 80)
        )
    except (OSError, UnicodeError) as exc:
        raise SSRFViolationError(
            f"DNS resolution failed for webhook host '{host}': {exc}"
        ) from exc
    if not res:
        raise SSRFViolationError(
            f"Webhook host '{host}' resolved to zero IP addresses."
        )
    for ip_s in res:
        if err := _is_forbidden_ip(ip_s):
            raise SSRFViolationError(
                f"Webhook host '{host}' resolved to forbidden IP '{ip_s}': {err}"
            )
    return res


def sign_webhook_payload(
    payload_bytes: bytes,
    *,
    hmac_secret: str | None = None,
    signer: AttestationSigner | None = None,
) -> tuple[str, str]:
    sec = (
        settings.portfolio_webhook_hmac_secret if hmac_secret is None else hmac_secret
    ).encode("utf-8")
    sh = "sha256=" + hmac.new(sec, payload_bytes, hashlib.sha256).hexdigest()
    se = base64.b64encode(
        (signer or default_attestation_ledger.signer).sign(payload_bytes)
    ).decode("ascii")
    return sh, se


def deliver_signed_webhook(
    *,
    webhook_url: str,
    payload: dict[str, Any],
    hmac_secret: str | None = None,
    signer: AttestationSigner | None = None,
    dns_resolver: DNSResolver | None = None,
    transport: httpx.BaseTransport | None = None,
    max_attempts: int | None = None,
    backoff_base_seconds: float | None = None,
    timeout_seconds: float | None = None,
    is_production: bool | None = None,
) -> WebhookDeliveryStatus:
    """Delivers a dual-signed webhook with pre-attempt SSRF checks and backoff."""
    lim = max(
        1,
        int(
            settings.portfolio_webhook_max_attempts
            if max_attempts is None
            else max_attempts
        ),
    )
    bo = max(
        0.0,
        float(
            settings.portfolio_webhook_backoff_base_seconds
            if backoff_base_seconds is None
            else backoff_base_seconds
        ),
    )
    to = max(
        0.5,
        float(
            settings.portfolio_webhook_timeout_seconds
            if timeout_seconds is None
            else timeout_seconds
        ),
    )
    pb = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    ).encode("utf-8")
    sg = signer or default_attestation_ledger.signer
    sh, se = sign_webhook_payload(pb, hmac_secret=hmac_secret, signer=sg)
    hdrs = {
        "Content-Type": "application/json",
        "X-LexGraph-Signature-256": sh,
        "X-LexGraph-Ed25519": se,
        "X-LexGraph-Signing-Key-Id": sg.key_id,
    }

    def _st(
        st: Literal["PENDING", "DELIVERED", "FAILED", "BLOCKED_SSRF"],
        att: int,
        hs: int | None,
        err: str | None,
        dl: str | None = None,
    ) -> WebhookDeliveryStatus:
        return WebhookDeliveryStatus(
            webhook_url=webhook_url,
            status=st,
            attempts=att,
            last_http_status=hs,
            last_error=err,
            delivered_at=dl,
            signature_hmac_256=sh,
            signature_ed25519=se,
        )

    last_s: int | None = None
    last_e: str | None = None
    # With a transport of its own, the client does not use a proxy named in the
    # environment. A proxy would look the host name up again.
    with httpx.Client(
        transport=transport or httpx.HTTPTransport(), timeout=to, follow_redirects=False
    ) as cli:
        for att in range(1, lim + 1):
            try:
                addresses = validate_webhook_url_ssrf(
                    webhook_url, dns_resolver=dns_resolver, is_production=is_production
                )
            except SSRFViolationError as exc:
                return _st("BLOCKED_SSRF", att, last_s, str(exc))
            try:
                resp = _post_to_checked_address(cli, webhook_url, addresses, pb, hdrs)
                last_s = resp.status_code
                if resp.is_success:
                    now = datetime.now(UTC).isoformat()
                    return _st("DELIVERED", att, last_s, None, now)
                last_e = f"HTTP {last_s}"
                if resp.is_redirect:
                    last_e += " (redirects are not followed)"
            except (httpx.HTTPError, OSError, TimeoutError) as exc:
                last_e = str(exc)
            if att < lim and bo > 0.0:
                time.sleep(bo * (2 ** (att - 1)))
    return _st("FAILED", lim, last_s, last_e or "Webhook delivery exhausted retries.")
