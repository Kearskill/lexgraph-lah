"""A key or token with a mistake in it is refused, with the reason."""

from __future__ import annotations

import json
import logging
import time
from typing import Any

import pytest
from fastapi.testclient import TestClient

from lexgraph_lah.config import settings
from lexgraph_lah.main import app
from lexgraph_lah.security.auth import (
    JWTValidationError,
    create_jwt_token,
    hash_api_key,
    read_api_keys,
    verify_jwt_token,
)

_SECRET = "a-secret-for-tests"
_CHECK = {"document_id": "DOC", "raw_text": "Report a data breach within 24 hours."}


def _token(**claims: Any) -> str:
    return create_jwt_token({"tenant_id": "tenant-a", **claims}, secret=_SECRET)


@pytest.mark.parametrize(
    ("claims", "why"),
    [
        ({"exp": None}, "no expiry"),
        ({"exp": "soon"}, "'exp' claim must be a number"),
        ({"exp": float("nan")}, "'exp' claim must be a number"),
        ({"exp": float("inf")}, "'exp' claim must be a number"),
        ({"exp": 10**400}, "'exp' claim must be a number"),
        ({"exp": 1}, "expired"),
        ({"nbf": time.time() + 3600}, "not yet valid"),
    ],
)
def test_a_token_that_does_not_end_is_refused(claims: dict[str, Any], why: str) -> None:
    with pytest.raises(JWTValidationError, match=why):
        verify_jwt_token(_token(**claims), secret=_SECRET)


def test_a_token_is_only_as_strong_as_its_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "auth_mode", "jwt")
    monkeypatch.setattr(settings, "jwt_secret", _SECRET)
    client = TestClient(app)

    def check(**claims: Any) -> tuple[int, str]:
        bearer = {"Authorization": f"Bearer {_token(**claims)}"}
        answer = client.post("/compliance/check", headers=bearer, json=_CHECK)
        return answer.status_code, str(answer.json().get("detail"))

    assert check()[0] == check(role="Auditor")[0] == 200
    assert check(role="viewer")[0] == 403
    status, why = check(role="viewr")
    assert status == 403
    assert "unknown role 'viewr'. Use one of: admin, auditor, viewer." in why
    status, why = check(exp=None)
    assert status == 401
    assert "no expiry" in why


@pytest.mark.parametrize("compact", [True, False])
def test_a_key_with_a_mistyped_role_is_not_an_auditor(
    monkeypatch: pytest.MonkeyPatch, compact: bool
) -> None:
    roles = {"key-one": "viewr", "key-two": "viewer", "key-three": ""}
    monkeypatch.setattr(settings, "auth_mode", "api_key")
    if compact:
        keys = ",".join(f"{key}:tenant-a:{role}" for key, role in roles.items())
        monkeypatch.setattr(settings, "lexgraph_api_keys", keys)
    else:
        by_digest = {
            hash_api_key(key): {"tenant_id": "tenant-a", "role": role}
            for key, role in roles.items()
        }
        monkeypatch.setattr(settings, "auth_api_keys_json", json.dumps(by_digest))
    client = TestClient(app)

    def ask(method: str, path: str, key: str) -> tuple[int, str]:
        body = _CHECK if method == "POST" else None
        answer = client.request(method, path, headers={"X-API-Key": key}, json=body)
        return answer.status_code, answer.text

    for method, path in (("POST", "/compliance/check"), ("GET", "/regulations")):
        status, why = ask(method, path, "key-one")
        assert status == 403
        assert "unknown role 'viewr'. Use one of: admin, auditor, viewer." in why
    assert ask("POST", "/compliance/check", "key-two")[0] == 403
    assert ask("POST", "/compliance/check", "key-three")[0] == 200


def test_mistakes_in_the_list_of_keys_are_logged_at_the_start(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    keys = "good-key:tenant-a:admin, bad-key:tenant-b:owner, lonely-key"
    monkeypatch.setattr(settings, "lexgraph_api_keys", keys)
    with caplog.at_level(logging.ERROR), TestClient(app):
        pass
    said = "\n".join(caplog.messages)
    assert "entry 2 (tenant 'tenant-b') is refused: unknown role 'owner'" in said
    assert "entry 3 has no key or no tenant and is ignored." in said
    assert "-key" not in said, "the log must not give away a key"


def test_a_list_of_keys_that_cannot_be_read_is_reported() -> None:
    keys, (problem,) = read_api_keys('{"abc": {"tenant_id": "tenant-a"}')
    assert keys == {}
    assert "cannot be read" in problem
    assert read_api_keys("") == ({}, [])
