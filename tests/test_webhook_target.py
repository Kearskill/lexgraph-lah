"""A webhook goes to the address that was checked, and to no other."""

from __future__ import annotations

import datetime as dt
import ssl
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from lexgraph_lah.schemas.domain import WebhookDeliveryStatus
from lexgraph_lah.security import webhooks
from lexgraph_lah.security.webhooks import (
    SSRFViolationError,
    deliver_signed_webhook,
    validate_webhook_url_ssrf,
)

_PUBLIC, _OTHER_PUBLIC = "93.184.216.34", "93.184.216.35"
_NAME = "hooks.example.test"


def _deliver(
    url: str,
    answers: list[list[str]],
    handler: Callable[[httpx.Request], httpx.Response] | None = None,
    attempts: int = 1,
) -> WebhookDeliveryStatus:
    """Delivers to a name that stands for another list of addresses at each lookup."""
    lookups = iter(answers)
    return deliver_signed_webhook(
        webhook_url=url,
        payload={"event": "test"},
        dns_resolver=lambda _host, _port: next(lookups),
        transport=httpx.MockTransport(handler) if handler else None,
        max_attempts=attempts,
        backoff_base_seconds=0.0,
    )


def test_the_request_goes_to_the_address_that_was_checked() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(503)

    # The second lookup of the name gives an address inside the network.
    url = "https://Hooks.Example.test:8443/a?b=c"
    status = _deliver(url, [[_PUBLIC], ["127.0.0.1"]], handler, attempts=3)
    assert status.status == "BLOCKED_SSRF"
    assert status.attempts == 2
    (request,) = seen
    assert str(request.url) == f"https://{_PUBLIC}:8443/a?b=c"
    assert request.headers["host"] == f"{_NAME}:8443"
    assert request.extensions["sni_hostname"] == _NAME


def test_the_next_address_is_tried_when_one_cannot_be_reached() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == _PUBLIC:
            raise httpx.ConnectError("refused")
        return httpx.Response(200)

    status = _deliver(f"https://{_NAME}/", [[_PUBLIC, _OTHER_PUBLIC]], handler)
    assert (status.status, status.last_http_status) == ("DELIVERED", 200)
    status = _deliver(f"https://{_NAME}/", [[_PUBLIC]], handler)
    assert (status.status, status.last_error) == ("FAILED", "refused")


def test_a_redirect_is_not_followed() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/"})

    status = _deliver(f"https://{_NAME}/", [[_PUBLIC]] * 2, handler, attempts=2)
    assert status.status == "FAILED"
    assert status.last_error == "HTTP 302 (redirects are not followed)"
    assert seen == [_PUBLIC, _PUBLIC]


@pytest.mark.parametrize(
    ("url", "why"),
    [
        ("http://127.0.0.1/", "Loopback"),
        ("http://10.0.0.5:8080/", "private"),
        ("http://[2002:7f00:1::1]/", "Loopback"),
        ("http://[fec0::1]/", "Site-local"),
        ("https://hooks.example.test:99999/", "port"),
        ("https://hooks.example.test:x/", "not valid"),
        ("https:///path", "hostname"),
        ("hooks.example.test/path", "scheme"),
        ("ftp://hooks.example.test/", "scheme"),
        ("", "empty"),
    ],
)
def test_a_url_that_is_not_allowed_is_refused_whatever_the_name_server_says(
    url: str, why: str
) -> None:
    with pytest.raises(SSRFViolationError, match=why):
        validate_webhook_url_ssrf(url, dns_resolver=lambda _h, _p: [_PUBLIC])


def test_a_name_that_cannot_be_looked_up_is_refused() -> None:
    with pytest.raises(SSRFViolationError, match="DNS resolution failed"):
        validate_webhook_url_ssrf(f"https://{'a' * 70}.example.test/")


@contextmanager
def _local_https_server(folder: Path) -> Iterator[tuple[int, list[str]]]:
    """A server with a certificate for `_NAME`. Notes the names it is asked for."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _NAME)])
    now = dt.datetime.now(dt.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(_NAME)]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    (folder / "cert.pem").write_bytes(
        certificate.public_bytes(serialization.Encoding.PEM)
    )
    (folder / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    asked_for: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["Content-Length"]))
            asked_for.append(f"Host {self.headers['Host']}")
            self.send_response(204)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "cert.pem", folder / "key.pem")
    context.sni_callback = lambda _socket, name, _context: asked_for.append(
        f"TLS {name}"
    )
    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port, asked_for
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_the_certificate_is_checked_for_the_name_and_no_proxy_is_used(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    guard = webhooks._is_forbidden_ip
    monkeypatch.setattr(
        webhooks,
        "_is_forbidden_ip",
        lambda ip: None if ip == "127.0.0.1" else guard(ip),
    )
    # A proxy would look the name up again. Nothing listens here.
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "cert.pem"))
    with _local_https_server(tmp_path) as (port, asked_for):
        good = _deliver(f"https://{_NAME}:{port}/", [["127.0.0.1"]])
        assert (good.status, good.last_error) == ("DELIVERED", None)
        assert asked_for == [f"TLS {_NAME}", f"Host {_NAME}:{port}"]
        other = _deliver(f"https://other.example.test:{port}/", [["127.0.0.1"]])
        assert other.status == "FAILED"
        assert "certificate" in str(other.last_error).lower()
