"""Forged JSON Web Tokens for the ``jwt`` verifier, built with the standard library only.

Purpose
    An app that decodes a request's token without verifying its signature (``jwt.decode(token,
    options={"verify_signature": False})``, python-jose's ``jwt.get_unverified_claims(token)``) trusts whatever
    claims the token carries.  The verifier proves it with a token signed by a key the app cannot know (a fresh
    random one per plan): an app that verifies rejects it, one that does not accepts the claims inside.

What the claims are
    The names the app itself reads from the decoded payload (``payload["sub"]``, ``claims.get("user_id")``,
    ``data["role"]``), found statically near the decode call, each given a value of its kind: identity claims carry
    the plan's canary token (so a response or a probe observation can show the app used them) - an ``email`` claim
    as an address at ``example.com`` (RFC 2606), since an app splits it at ``@`` (one app reads the domain) -,
    role-like claims ``admin``, flags ``True``; ``exp`` / ``iat`` / ``nbf`` are set so an expiry check alone never
    rejects the token.

Python 3.9 compatible.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any, Dict, Iterable, List, Optional

#: claim names read from a decoded payload: ``payload["sub"]``, ``claims.get("user_id")``, ``data.get('role', ...)``
_CLAIM_READ = re.compile(r"""\b(\w+)\s*(?:\[\s*["']([A-Za-z_][\w.:-]{0,40})["']\s*\]|\.get\(\s*["']([A-Za-z_][\w.:-]{0,40})["'])""")
_IDENTITY = re.compile(r"^(?:sub|user(?:_?id|name)?|uid|id|email|login|identity|account(?:_?id)?|name|preferred_username)$",
                       re.I)
_ROLE = re.compile(r"^(?:role|roles|scope|scopes|group|groups|permissions?|type|user_type|tier|plan)$", re.I)
_FLAG = re.compile(r"^(?:is_?\w+|admin|staff|superuser|verified|active)$", re.I)
_EMAIL = re.compile(r"^email$", re.I)
_TIME = ("exp", "iat", "nbf")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _segment(obj: Dict[str, Any]) -> str:
    return _b64url(json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def forge(claims: Dict[str, Any], *, key: Optional[bytes] = None, algorithm: str = "HS256") -> str:
    """A compact JWT carrying ``claims``: HS256-signed with ``key`` (a fresh random key by default), or unsigned
    with ``algorithm="none"``."""
    header = {"alg": algorithm, "typ": "JWT"}
    signing_input = _segment(header) + "." + _segment(claims)
    if algorithm == "none":
        return signing_input + "."
    if algorithm != "HS256":
        raise ValueError("unsupported algorithm %r" % algorithm)
    signature = hmac.new(key or secrets.token_bytes(32), signing_input.encode("ascii"), hashlib.sha256).digest()
    return signing_input + "." + _b64url(signature)


def decode_unverified(token: str) -> Optional[Dict[str, Any]]:
    """The claims of ``token`` without any check (what an app that skips verification reads)."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        value = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except (IndexError, ValueError, UnicodeError):
        return None
    return value if isinstance(value, dict) else None


def claims_read(source: str, names: Iterable[str] = ()) -> List[str]:
    """Claim names ``source`` reads from the variables ``names`` (the decoded payload's), else from any mapping read
    of the snippet, in order of appearance."""
    wanted = set(names)
    found: List[str] = []
    for var, bracket, get in _CLAIM_READ.findall(source or ""):
        claim = bracket or get
        if not claim or (wanted and var not in wanted):
            continue
        if claim not in found:
            found.append(claim)
    return found


def forged_claims(names: Iterable[str], token: str, now: Optional[float] = None) -> Dict[str, Any]:
    """Claims for the names the app reads: identities carry ``token`` (an email as ``token@example.com``), roles
    ``admin``, flags ``True``; ``sub`` is always present, and the time claims keep the token valid for an hour."""
    stamp = int(now if now is not None else time.time())
    claims: Dict[str, Any] = {}
    for name in names:
        if name in _TIME:
            continue
        if _EMAIL.match(name):
            claims[name] = token + "@example.com"
        elif _IDENTITY.match(name):
            claims[name] = token
        elif _ROLE.match(name):
            claims[name] = "admin"
        elif _FLAG.match(name):
            claims[name] = True
        else:
            claims[name] = token
    claims.setdefault("sub", token)
    claims.update({"iat": stamp, "nbf": stamp - 60, "exp": stamp + 3600})
    return claims
