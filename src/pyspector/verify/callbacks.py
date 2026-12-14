"""Satori's security callback service as the public name of the verification oracle.

Satori runs a tool-independent out-of-band service: its API registers a token for 15 minutes
(``POST https://api-v2.satori.ci/callbacks``) and ``https://<token>.callback.satori.ci`` then records every DNS
lookup and HTTP request for that token and answers ``CANARY <token>``.  PySpector uses it as JSSpector does:

* the sandboxed application never reaches the internet: inside the sandbox the oracle container also answers under
  the registered host name (a network alias), so a payload names a real external host, not the private ``oracle``;
* once the isolated oracle has observed the effect, the verifier mirrors the request to the registered host from
  its own machine (:func:`pyspector.verify.presentation.relay_public_callback`); the answer
  ``CANARY <token>`` confirms Satori recorded it;
* a published reproduction never names the private oracle or application: ``CALLBACK_HOST`` and ``TARGET_HOST``
  stand for them (:func:`pyspector.verify.presentation.public_command`).

Only that fixed service is ever contacted.  :func:`install` sets the process-wide :class:`CallbackLeases` (the
online run installs one when it synchronizes with Satori); without one, ``PYSPECTOR_VERIFY_CALLBACK_URL`` may name a
host registered beforehand.

Python 3.9 compatible.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.request
from datetime import datetime
from typing import Any, Callable, Optional, Tuple
from urllib.parse import urlsplit

API_URL = "https://api-v2.satori.ci/callbacks"
HOST_RE = re.compile(r"^([0-9a-f]{32})\.callback\.satori\.ci$")
TOKEN_TTL_S = 15 * 60
#: A sandbox starts on a host valid for this much longer at least (its findings are verified, and their hits
#: relayed, while the token is registered).
MIN_REMAINING_S = 600.0
#: After a failed registration no host is offered for this long (the private oracle name is used meanwhile).
RETRY_S = 300.0


class CallbackError(Exception):
    """The callbacks API did not register a callback."""


def host_of(url: str) -> Optional[str]:
    """The host of a registered callback URL (``https://<32 hex>.callback.satori.ci``), else ``None``."""
    try:
        parts = urlsplit((url or "").strip())
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or port not in (None, 443) or parts.path not in ("", "/") or not HOST_RE.match(host):
        return None
    return host


def is_callback_host(host: Optional[str]) -> bool:
    """Whether ``host`` (a bare name, no port) is a callback host of Satori's service."""
    return bool(HOST_RE.match((host or "").lower()))


def callback_token(host: str) -> str:
    """The registered token a callback host carries."""
    match = HOST_RE.match((host or "").lower())
    return match.group(1) if match else ""


def _epoch(value: Any) -> Optional[float]:
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def register(token: str, organization: Optional[str] = None, *, opener: Optional[Callable[..., Any]] = None,
             clock: Callable[[], float] = time.time) -> Tuple[str, float]:
    """Register one callback with Satori's API as the account of ``token``: ``(host, expires_at)`` (epoch
    seconds).  Raises :class:`CallbackError` when the API answers anything but a ``callback.satori.ci`` URL."""
    headers = {"Authorization": "Bearer %s" % token, "Accept": "application/json"}
    if organization:
        headers["X-Satori-Organization"] = str(organization)
    request = urllib.request.Request(API_URL, data=b"", method="POST", headers=headers)
    open_url = opener or (lambda req: urllib.request.urlopen(req, timeout=30))
    try:
        with open_url(request) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - network, HTTP or JSON failure: no callback this time
        raise CallbackError("could not register a security callback: %s: %s" % (type(exc).__name__, exc))
    host = host_of(str(payload.get("url") or "")) if isinstance(payload, dict) else None
    if host is None:
        raise CallbackError("the callbacks API answered no callback.satori.ci URL")
    expires = _epoch(payload.get("expires_at")) or clock() + TOKEN_TTL_S
    return host, expires


class CallbackLeases:
    """Registered callback hosts for sandboxes to start with: the current one while it stays valid for
    ``min_remaining_s``, else a newly registered one.  Thread-safe; a failed registration is not retried for
    ``retry_s`` (no host meanwhile: the oracle keeps only its private name)."""

    def __init__(self, register_one: Callable[[], Tuple[str, float]], *, clock: Callable[[], float] = time.time,
                 min_remaining_s: float = MIN_REMAINING_S, retry_s: float = RETRY_S) -> None:
        self._register = register_one
        self._clock = clock
        self._min_remaining = float(min_remaining_s)
        self._retry = float(retry_s)
        self._lock = threading.Lock()
        self._host: Optional[str] = None
        self._expires = 0.0
        self._failed_until = 0.0
        self.registered = 0
        self.last_error: Optional[str] = None

    def host(self) -> Optional[str]:
        with self._lock:
            now = self._clock()
            if self._host is not None and self._expires - now >= self._min_remaining:
                return self._host
            if now < self._failed_until:
                return None
            try:
                host, expires = self._register()
            except Exception as exc:  # noqa: BLE001 - a sandbox without a public name still verifies
                self.last_error = "%s: %s" % (type(exc).__name__, exc)
                self._failed_until = now + self._retry
                return None
            if not is_callback_host(host):
                self.last_error = "not a callback host: %r" % (host,)
                self._failed_until = now + self._retry
                return None
            self._host, self._expires = host, float(expires)
            self.registered += 1
            return host


_provider: Optional[CallbackLeases] = None


def install(provider: Optional[CallbackLeases]) -> None:
    """Make ``provider`` name the oracle of every sandbox started from now on (``None`` removes it)."""
    global _provider
    _provider = provider


def current_host() -> Optional[str]:
    """The callback host a sandbox starting now gives its oracle: the installed provider's, else the host of
    ``PYSPECTOR_VERIFY_CALLBACK_URL``, else ``None``."""
    provider = _provider
    if provider is not None:
        return provider.host()
    return host_of(os.environ.get("PYSPECTOR_VERIFY_CALLBACK_URL", ""))


__all__ = ["API_URL", "CallbackError", "CallbackLeases", "callback_token", "current_host", "host_of", "install",
           "is_callback_host", "register"]
