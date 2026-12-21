"""A sandbox-only authenticated session for findings behind a login (as JSSpector's auth bootstrap).

Real applications answer most interesting routes with ``401``/``403`` (or a redirect to the login page) until the
client logs in, so an exploit sent anonymously never reaches the sink.  The verifier does what any visitor can:
it registers a throw-away account through the application's own registration route (when there is one), logs in
through its own login route, keeps what the login returned - the cookies it set and a bearer token found in its
JSON body - and replays the same request with them.  Nothing is forged: a session the application itself does not
issue to a visitor cannot be obtained, and an admin-only gate stays closed.

Requests are otherwise stateless here, so the session is carried explicitly: :func:`capture` reads it from the
setup responses and :func:`apply` adds it to a request.  The login steps are kept in the plan's ``setup`` so the
fix proof replays them too.

Python 3.9 compatible.
"""
from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from pyspector.verify.models import RequestSpec

#: Response statuses that mean "log in first" (a redirect counts only when it points at a login page).
AUTH_CHALLENGE = (401, 403)
_LOGIN_LOCATION = re.compile(r"log-?in|sign-?in|auth|session", re.I)
_TOKEN_KEYS = ("access_token", "accessToken", "token", "jwt", "id_token", "idToken", "auth_token", "authToken", "key",
               "session_token", "bearer")
_JWT = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")


@dataclass
class Session:
    cookies: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    #: inputs of the exploit a setup step's answer named (the id of a record it created: ``RequestSpec.result_into``)
    inputs: Dict[str, str] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.cookies or self.headers or self.inputs)

    def merge(self, other: "Session") -> None:
        self.cookies.update(other.cookies)
        for key, value in other.headers.items():
            self.headers.setdefault(key, value)
        self.inputs.update(other.inputs)


_HOST_REFUSAL = re.compile(r"host_not_allowed|invalid host header|disallowedhost|invalid http_host|host not allowed|"
                           r"untrusted host|bad host|not an allowed host|allowed_hosts", re.I)
#: A refusal that names the request's host, whatever its wording or language: "forbidden host", "Lokaler Dienst:
#: ungültiger Host.", "Hôte refusé.", "localhost only", "Chỉ cho phép localhost", "requests must target the loopback
#: runtime address", "仅允许SSH回环访问" (68 repositories of run43-30d answered so).
_HOST_WORD = re.compile(r"\bhost\b|\bh[oô]te\b|localhost|loopback|回环", re.I)
#: A refusal of a request that does not come from the app's own pages (a same-origin check on ``Origin`` or
#: ``Referer``): "Request origin is not allowed", "origin_not_allowed", "(cross-origin)", "cross_site",
#: "请求来源不受信任".
_ORIGIN_REFUSAL = re.compile(r"origin|cross[-_ ]site|来源", re.I)


def _text(body: bytes) -> str:
    return (body or b"")[:2000].decode("utf-8", "replace")


def host_refused(status: int, body: bytes) -> bool:
    """The app refused the request's ``Host`` (``ALLOWED_HOSTS``, ``TrustedHostMiddleware``, a local tool that serves
    only ``localhost``): it sees ``app``, the sandbox's network name, and accepts only its configured hosts, which
    nearly always include ``localhost``."""
    if status == 421:                                  # Misdirected Request: the server refuses this Host
        return True
    return status in (400, 403) and bool(_HOST_REFUSAL.search(_text(body)) or _HOST_WORD.search(_text(body)))


def origin_refused(status: int, body: bytes) -> bool:
    """The app refused a request that does not come from its own pages: a browser on the app's page sends
    ``Origin`` and ``Referer`` of the app's own address, and so does the request."""
    return status in (400, 403) and bool(_ORIGIN_REFUSAL.search(_text(body)))


_CUSTOM_HEADER = re.compile(r"\b(X-[A-Za-z0-9][A-Za-z0-9-]{1,40})\b")
_HEADER_MISSING = re.compile(r"missing|required|requires|manquant|fehlt|falta|absent|expected|not present|must "
                             r"(?:include|send|set)", re.I)


def missing_header(status: int, body: bytes) -> Optional[str]:
    """A custom anti-CSRF header the app says is missing (``403 Missing X-Requested-With header``,
    ``En-tête X-ATO-Request manquant``): any browser client of the app sends it, so the request carries it too."""
    if not 400 <= status < 500:
        return None
    text = (body or b"")[:2000].decode("utf-8", "replace")
    found = _CUSTOM_HEADER.search(text)
    if found and _HEADER_MISSING.search(text):
        return found.group(1)
    return None


def is_auth_challenge(status: int, headers: Optional[Dict[str, str]] = None) -> bool:
    if status in AUTH_CHALLENGE:
        return True
    location = (headers or {}).get("location", "")
    return 300 <= status < 400 and bool(_LOGIN_LOCATION.search(location))


def _cookies(header_list: Iterable[Tuple[str, str]], headers: Dict[str, str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    values = [v for n, v in header_list if n.lower() == "set-cookie"]
    if not values and headers.get("set-cookie"):
        values = [headers["set-cookie"]]
    for value in values:
        pair = value.split(";", 1)[0]
        name, sep, cookie = pair.partition("=")
        name = name.strip()
        if sep and name and cookie.strip() and cookie.strip().lower() not in ('""', "deleted"):
            out[name] = cookie.strip()
    return out


def _token(body: Any, depth: int = 0) -> Optional[str]:
    if depth > 3:
        return None
    if isinstance(body, str):
        return body if _JWT.match(body) else None
    if isinstance(body, dict):
        for key in _TOKEN_KEYS:
            value = body.get(key)
            if isinstance(value, str) and 8 <= len(value) <= 4096 and " " not in value:
                return value
        for value in body.values():
            if isinstance(value, (dict, list, str)):
                found = _token(value, depth + 1)
                if found:
                    return found
    if isinstance(body, list):
        for value in body[:5]:
            found = _token(value, depth + 1)
            if found:
                return found
    return None


#: The session header an MCP server's Streamable HTTP transport issues at ``initialize``: every later request of that
#: client carries it (the server refuses one that does not).
MCP_SESSION_HEADER = "Mcp-Session-Id"


def created_id(response: Any) -> Optional[str]:
    """The record id a JSON-RPC ``create`` answered (``"result": 7`` or ``[7]``), else ``None``."""
    try:
        body = json.loads(response.body.decode("utf-8", "replace")) if response is not None and response.body else None
    except (ValueError, AttributeError):
        return None
    result = body.get("result") if isinstance(body, dict) else None
    if isinstance(result, list) and len(result) == 1:
        result = result[0]
    return str(result) if isinstance(result, int) and not isinstance(result, bool) else None


def capture(response: Any) -> Session:
    """The session a (login or registration) response hands out: its cookies and a bearer token in its body, and the
    session id an MCP server issues at ``initialize``."""
    session = Session()
    if response is None or not getattr(response, "status", 0) or response.status >= 400:
        return session
    session.cookies = _cookies(getattr(response, "header_list", []) or [], getattr(response, "headers", {}) or {})
    mcp_session = (getattr(response, "headers", {}) or {}).get(MCP_SESSION_HEADER.lower())
    if mcp_session:
        session.headers[MCP_SESSION_HEADER] = str(mcp_session)
    try:
        body = json.loads(response.body.decode("utf-8", "replace")) if response.body else None
    except ValueError:
        body = None
    token = _token(body)
    if token:
        session.headers["Authorization"] = "Bearer " + token
    return session


_CSRF_INPUT = re.compile(r"<input[^>]+name=[\"'](csrfmiddlewaretoken|csrf_token|_csrf_token|_token|authenticity_token)"
                         r"[\"'][^>]*>", re.I)
_VALUE = re.compile(r"value=[\"']([^\"']{8,200})[\"']", re.I)
_CSRF_COOKIES = ("csrftoken", "csrf_token", "XSRF-TOKEN", "_csrf")
_ODOO_CSRF = re.compile(r"\bcsrf_token\s*[:=]\s*[\x22\x27]([A-Za-z0-9._~-]{16,256})[\x22\x27]", re.I)


def csrf_token(response: Any, session: Session) -> Tuple[Optional[str], Optional[str]]:
    """``(field name, token)`` of the anti-CSRF token a form page carries (Django ``csrfmiddlewaretoken``, Flask-WTF
    ``csrf_token``...), else the token cookie the framework set; ``(None, None)`` when there is none."""
    try:
        body = response.body.decode("utf-8", "replace") if response is not None and response.body else ""
    except Exception:  # noqa: BLE001
        body = ""
    found = _CSRF_INPUT.search(body)
    if found:
        value = _VALUE.search(found.group(0))
        if value:
            return found.group(1), value.group(1)
    # Odoo's web client also exposes the session token as a JavaScript value on its own page.
    scripted = _ODOO_CSRF.search(body)
    if scripted:
        return "csrf_token", scripted.group(1)
    for name in _CSRF_COOKIES:
        if session.cookies.get(name):
            return ("csrfmiddlewaretoken" if name == "csrftoken" else name), session.cookies[name]
    return None, None


def with_csrf(spec: RequestSpec, field: str, token: str, *, replace: bool = False,
              include_headers: bool = True) -> RequestSpec:
    out = copy.deepcopy(spec)
    if out.form is not None:
        if replace or field not in out.form:
            out.form[field] = [token]
    elif replace:
        # Odoo's HTTP dispatcher reads CSRF from query/form params, even when the handler reads a JSON body.
        out.query[field] = [token]
    elif isinstance(out.json, dict):
        if replace or field not in out.json:
            out.json[field] = token
    if include_headers:
        for header in ("X-CSRFToken", "X-CSRF-Token", "X-XSRF-TOKEN"):
            out.headers.setdefault(header, token)
    return out


def apply(spec: RequestSpec, session: Session) -> RequestSpec:
    """``spec`` with the session's cookies and headers (values the request sets itself win)."""
    if not session:
        return spec
    out = copy.deepcopy(spec)
    for name, value in session.cookies.items():
        out.cookies.setdefault(name, value)
    present = {k.lower() for k in out.headers}
    for name, value in session.headers.items():
        if name.lower() not in present:
            out.headers[name] = value
    return out


def login_steps(app: Any) -> List[RequestSpec]:
    """Register (when the app has a registration route) and log in a sandbox-only account through the app's own
    routes; ``[]`` when no login route is discoverable."""
    from pyspector.verify.recipes_runtime import _credentials_request, discover_auth_endpoints

    if app is None:
        return []
    try:
        login, register = discover_auth_endpoints(app)
    except Exception:  # noqa: BLE001 - discovery is best effort
        return []
    if login is None:
        return []
    steps = []
    if register is not None:
        steps.append(_credentials_request(register, registering=True))
    signin = _credentials_request(login, registering=False)
    steps.append(signin)
    by_email = email_identity(signin)
    if by_email is not None:
        steps.append(by_email)        # an OAuth2-style form whose ``username`` is the account's email
    return steps


def email_identity(step: RequestSpec) -> Optional[RequestSpec]:
    """``step`` (a login request) with the sandbox email in its username field, when it has no email field of its
    own; ``None`` otherwise.  Accounts registered or seeded by email sign in this way on ``username``/``password``
    forms (FastAPI's ``OAuth2PasswordRequestForm``)."""
    from pyspector.verify.recipes_runtime import SANDBOX_EMAIL, SANDBOX_USERNAME

    if isinstance(step.json, dict):
        fields = dict(step.json)
    elif step.form:
        fields = {k: (v[0] if isinstance(v, list) and v else v) for k, v in step.form.items()}
    else:
        return None
    if any("email" in str(k).lower() for k in fields):
        return None
    keys = [k for k, v in fields.items() if v == SANDBOX_USERNAME]
    if not keys:
        return None
    out = copy.deepcopy(step)
    for key in keys:
        if isinstance(out.json, dict):
            out.json[key] = SANDBOX_EMAIL
        elif out.form is not None:
            out.form[key] = [SANDBOX_EMAIL]
    return out


__all__ = ["AUTH_CHALLENGE", "Session", "apply", "capture", "host_refused", "is_auth_challenge", "missing_header",
           "origin_refused", "login_steps"]
