"""Satori's security callback service as the public name of the verification oracle (``pyspector.verify.callbacks``)."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from pyspector.verify import callbacks

TOKEN = "0123456789abcdef0123456789abcdef"
HOST = TOKEN + ".callback.satori.ci"


class _Response:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body, self.status = body, status

    def read(self, *_size):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.mark.parametrize("url,host", [
    ("https://%s" % HOST, HOST),
    ("https://%s/" % HOST.upper(), HOST),
    ("https://%s:443" % HOST, HOST),
    ("http://%s" % HOST, None),                         # only the TLS endpoint Satori serves
    ("https://abc123.callback.satori.ci", None),        # Satori's tokens are 32 hexadecimal digits
    ("https://%s.evil.example" % HOST, None),
    ("https://%s/path" % HOST, None),
    ("https://%s:8443" % HOST, None),
    ("", None),
    ("not a url", None),
])
def test_only_a_registered_satori_callback_url_names_a_host(url, host):
    assert callbacks.host_of(url) == host


def test_a_callback_host_carries_its_registered_token():
    assert callbacks.is_callback_host(HOST) and callbacks.callback_token(HOST) == TOKEN
    assert not callbacks.is_callback_host("oracle") and callbacks.callback_token("oracle") == ""


def test_register_asks_satoris_api_as_the_account_and_returns_the_host_and_its_expiry():
    sent = []

    def opener(request):
        sent.append(request)
        return _Response(json.dumps({"token": TOKEN, "url": "https://%s" % HOST,
                                     "expires_at": "2026-12-12T01:15:00Z"}).encode())

    host, expires = callbacks.register("account-token", "12", opener=opener)
    assert host == HOST
    assert expires == datetime(2026, 12, 12, 1, 15, tzinfo=timezone.utc).timestamp()
    request = sent[0]
    assert request.full_url == "https://api-v2.satori.ci/callbacks" and request.get_method() == "POST"
    headers = {k.lower(): v for k, v in request.header_items()}
    assert headers["authorization"] == "Bearer account-token" and headers["x-satori-organization"] == "12"


@pytest.mark.parametrize("payload", [{"url": "https://evil.example"}, {"url": "http://%s" % HOST}, {"token": TOKEN},
                                     [HOST]])
def test_register_refuses_an_answer_that_is_not_a_callback_url(payload):
    with pytest.raises(callbacks.CallbackError):
        callbacks.register("t", opener=lambda _request: _Response(json.dumps(payload).encode()))


def test_register_reports_a_network_failure_as_a_callback_error():
    def down(_request):
        raise OSError("network down")

    with pytest.raises(callbacks.CallbackError, match="OSError"):
        callbacks.register("t", opener=down)


def test_leases_keep_a_host_while_it_stays_valid_and_register_another_before_it_expires():
    now = [1000.0]
    issued = []

    def register_one():
        issued.append(now[0])
        return "%032x.callback.satori.ci" % len(issued), now[0] + 900

    leases = callbacks.CallbackLeases(register_one, clock=lambda: now[0], min_remaining_s=600)
    first = leases.host()
    now[0] += 299                                        # 601 s left: sandboxes keep starting on it
    assert leases.host() == first
    now[0] += 2                                          # 599 s left: a new registration
    second = leases.host()
    assert second != first and leases.registered == 2 and callbacks.is_callback_host(second)


def test_a_failed_registration_leaves_sandboxes_with_the_private_name_for_a_while():
    now = [0.0]
    calls = []

    def register_one():
        calls.append(now[0])
        if len(calls) == 1:
            raise callbacks.CallbackError("402 payment required")
        return HOST, now[0] + 900

    leases = callbacks.CallbackLeases(register_one, clock=lambda: now[0], retry_s=300)
    assert leases.host() is None and "402" in (leases.last_error or "")
    now[0] = 100
    assert leases.host() is None and len(calls) == 1
    now[0] = 301
    assert leases.host() == HOST and len(calls) == 2


def test_an_installed_provider_names_the_oracle_else_the_configured_url(monkeypatch):
    other = "f" * 32 + ".callback.satori.ci"
    monkeypatch.setenv("PYSPECTOR_VERIFY_CALLBACK_URL", "https://%s" % HOST)
    try:
        callbacks.install(None)
        assert callbacks.current_host() == HOST
        callbacks.install(callbacks.CallbackLeases(lambda: (other, 10.0 ** 12)))
        assert callbacks.current_host() == other
    finally:
        callbacks.install(None)
    monkeypatch.delenv("PYSPECTOR_VERIFY_CALLBACK_URL")
    assert callbacks.current_host() is None
