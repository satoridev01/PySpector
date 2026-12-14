"""Operator ``ssrf-destination-policy`` (family ``ssrf``).

Puts a *destination policy* in front of an outbound HTTP call whose URL (or host) is attacker
controlled::

    requests.get(url, timeout=3)
        ->  requests.get(_safe_outbound_url(url), timeout=3,
                         hooks={"response": _outbound_redirect_guard()})
    urllib.request.urlopen("http://" + host)
        ->  _safe_urlopen("http://" + host)
    httpx.get(url)                    ->  httpx.get(_safe_outbound_url(url))
    http.client.HTTPSConnection(host) ->  http.client.HTTPSConnection(_safe_outbound_url(host, host_only=True))
    session.get(url)  # aiohttp.ClientSession built in the same scope
        ->  session.get(_safe_outbound_url(url), allow_redirects=False)

Two policies, chosen from what the code itself shows (never guessed):

``allowlist``
    The contract is "fetch from known hosts": the host must be on a list.  The list is taken from a
    visible module-level constant of host names (``ALLOWED_HOSTS = {"api.example.com", ...}``; the call
    references the constant by name) or from the recipe parameter ``allowed_hosts`` (inlined as a tuple).
``public-address``
    No list exists: the injected helper refuses a URL whose scheme is not allowed, whose host is a
    local/internal *name* (``localhost``, ``*.internal``, ``*.local`` ...), carries credentials
    (``user@host``), or *resolves* (every address ``getaddrinfo`` returns, which also decodes decimal /
    hex / octal IPv4 spellings and IPv4-mapped IPv6) to a loopback, private, link-local (cloud
    metadata), carrier-grade-NAT, multicast, reserved or unspecified address.

Redirects are part of the destination: a 302 to ``http://169.254.169.254/`` would defeat the check.
``requests`` gets a ``hooks={"response": ...}`` guard that validates every ``Location`` before it is
followed; ``urllib`` goes through ``_safe_urlopen`` (an opener whose redirect handler validates every
hop); ``httpx`` never follows redirects unless ``follow_redirects`` is set: a module function that sets it
(``httpx.get(url, timeout=20, follow_redirects=True)``) becomes ``_public_httpx(timeout=20).get(url,
follow_redirects=True)``, a client whose request hook validates every hop before it is sent (a client
object or ``httpx.stream`` that follows redirects is refused); ``aiohttp`` has no per-request hook, so its
call must already pass ``allow_redirects=False`` or the recipe chooses ``redirects="disable"``.

Injected code is self-contained (stdlib only, imports inside the functions, never ``pyspector``) and
idempotent (an identical existing definition is reused; a different one with the same name refuses).

Parameters (typed, recipe-selectable)
    ``mode`` (``auto`` | ``allowlist`` | ``public-address``, default ``auto``): ``auto`` = the allowlist
    when one is available, else public-address.
    ``allowed_hosts`` (array of ``host``/``host:port``/``.suffix`` strings): explicit allowlist.
    ``schemes`` (array of ``https``/``http``, default ``["https", "http"]``): permitted URL schemes.
    ``redirects`` (``validate`` | ``disable``, default ``validate``): validate every redirect hop where
    the library allows it, or never follow redirects.

Refuses (:class:`NoSafeFix`) when the call has ``*args``/``**kwargs`` (hidden redirect/hook settings),
the URL is passed twice, the dangerous argument is not the URL/host, the destination host is fixed by a
literal (only a path/query is tainted: not a destination decision), the call is already guarded, the
client is a ``requests.Session``/an object whose construction is not visible (session-level redirects,
hooks, adapters and ``base_url`` are configured elsewhere), ``httpx``/``aiohttp`` clients configured
with ``base_url``/``follow_redirects`` (and ``httpx.stream`` following redirects), ``requests`` calls that already pass ``hooks=``, ``urlopen``
with ``cafile``/``capath``/``cadefault`` or a module that installs a global opener, an allowlist
constant that is not a literal set of host names, a public-address policy while the function itself
references loopback/private destinations (its legitimate contract needs them), and an ``aiohttp`` call
that follows redirects while ``redirects="validate"``.

Behavioural notes (also reported in ``Edit.notes``)
    * A refused destination raises ``ValueError`` from the call site (before any connection is made).
    * ``requests`` calls under the public-address policy go through ``_public_http()``: the same
      functions as ``requests.api`` on a session whose urllib3 connections resolve the host once, check
      every address and connect to the checked address (TLS keeps the host name for SNI and certificate
      verification), so DNS rebinding has no window.  So do ``httpx`` module functions that follow redirects,
      through ``_public_httpx()``: each connection is opened to an address resolved and checked at that
      moment.  Other ``urllib``, ``httpx``, ``http.client`` and ``aiohttp`` calls resolve the host again
      after the helper's check: a rebinding window remains there.
    * ``requests``/``urllib`` keep following redirects, but only to destinations the policy allows; a
      refused hop raises ``ValueError`` (``requests``) or is not followed (``urllib`` raises ``HTTPError``).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

import libcst as cst

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix import param_policy
from pyspector.fix.registry import validate_params

OPERATOR_ID = "ssrf-destination-policy"

HELPER_NAME = "_safe_outbound_url"
GUARD_NAME = "_outbound_redirect_guard"
URLOPEN_NAME = "_safe_urlopen"
PINNED_NAME = "_public_http"
PINNED_HTTPX_NAME = "_public_httpx"
PINNED_SESSION_NAME = "_public_session"
#: Factories of ``requests.Session`` subclasses whose instances a request goes through (an app's
#: ``cloudscraper.create_scraper(delay=100)`` fallback).
SESSION_FACTORIES = ("cloudscraper.create_scraper",)
#: Modules of HTTP clients: a call of theirs that fetches the same destination and cannot be guarded is named in a
#: refusal instead of being left behind a partial fix.
HTTP_MODULES = ("requests", "httpx", "urllib", "urllib3", "aiohttp", "curl_cffi", "cloudscraper")

DEFAULT_SCHEMES = ("https", "http")

HELPER_SOURCE = r'''def _safe_outbound_url(url, allowed_hosts=None, schemes=("https", "http"), host_only=False):
    """Return ``url`` unchanged when its destination is permitted; raise ``ValueError`` otherwise.

    With ``allowed_hosts`` the host must be listed (``name``, ``name:port`` or ``.suffix``).  Without it
    the host must resolve only to public addresses: loopback, private, link-local (cloud metadata),
    carrier-grade NAT, multicast, reserved and unspecified ranges are refused.  ``host_only`` validates
    a bare ``host[:port]`` instead of a URL.
    """
    import ipaddress
    import socket
    from urllib.parse import urlsplit

    if hasattr(url, "full_url"):
        text = url.full_url
    elif isinstance(url, bytes):
        text = url.decode("ascii")
    else:
        text = str(url)
    if not text or any(ord(ch) <= 32 or ord(ch) == 127 or ch == "\\" for ch in text):
        raise ValueError("outbound URL contains forbidden characters")
    if host_only:
        if any(ch in text for ch in "/?#@"):
            raise ValueError("outbound host contains URL delimiters")
        parts = urlsplit("//" + text)
    else:
        parts = urlsplit(text)
        if parts.scheme.lower() not in schemes:
            raise ValueError("outbound URL scheme is not allowed")
    if "@" in parts.netloc:
        raise ValueError("credentials in an outbound URL are not allowed")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("outbound URL has an invalid port")
    host = (parts.hostname or "").rstrip(".")
    if not host or "%" in host:
        raise ValueError("outbound URL has no usable host")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("outbound URL host cannot be normalised")
    if allowed_hosts is not None:
        netloc = host if port is None else "%s:%d" % (host, port)
        for entry in allowed_hosts:
            entry = str(entry).lower().rstrip(".")
            if entry in (host, netloc) or (entry.startswith(".") and host.endswith(entry)):
                return url
        raise ValueError("outbound host is not on the allowlist")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".localdomain", ".home.arpa")):
        raise ValueError("outbound host is a local or internal name")
    try:
        infos = socket.getaddrinfo(host, port or (443 if parts.scheme.lower() == "https" else 80),
                                   type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise ValueError("outbound host cannot be resolved")
    if not infos:
        raise ValueError("outbound host cannot be resolved")
    for info in infos:
        address = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        candidates = [address]
        if address.version == 6:
            for embedded in (address.ipv4_mapped, address.sixtofour):
                if embedded is not None:
                    candidates.append(embedded)
            if address.teredo is not None:
                candidates.extend(address.teredo)
            if address in ipaddress.ip_network("64:ff9b::/96"):
                candidates.append(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
        for candidate in candidates:
            if (candidate.is_private or candidate.is_loopback or candidate.is_link_local
                    or candidate.is_multicast or candidate.is_reserved or candidate.is_unspecified
                    or not candidate.is_global):
                raise ValueError("outbound host resolves to a non-public address")
    return url
'''

GUARD_SOURCE = r'''def _outbound_redirect_guard(allowed_hosts=None, schemes=("https", "http")):
    """``requests`` response hook: refuse to follow a redirect to a destination the policy forbids."""

    def hook(response, *args, **kwargs):
        if response.is_redirect:
            from urllib.parse import urljoin

            _safe_outbound_url(urljoin(response.url, response.headers["location"]), allowed_hosts, schemes)
        return response

    return hook
'''

URLOPEN_SOURCE = r'''def _safe_urlopen(url, *args, **kwargs):
    """``urllib.request.urlopen`` with the destination policy applied to the URL and to every redirect."""
    import urllib.parse
    import urllib.request

    allowed_hosts = kwargs.pop("allowed_hosts", None)
    schemes = kwargs.pop("schemes", ("https", "http"))
    follow = kwargs.pop("follow_redirects", True)
    context = kwargs.pop("context", None)

    class _Redirects(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not follow:
                return None
            try:
                _safe_outbound_url(urllib.parse.urljoin(req.full_url, newurl), allowed_hosts, schemes)
            except ValueError:
                return None
            return urllib.request.HTTPRedirectHandler.redirect_request(self, req, fp, code, msg, headers, newurl)

    handlers = [_Redirects()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers).open(
        _safe_outbound_url(url, allowed_hosts, schemes), *args, **kwargs)
'''

PINNED_SOURCE = r'''def _public_http():
    """A ``requests`` session that only reaches public addresses.

    The URL and every redirect target must be http(s) without credentials and resolve only to public addresses
    (not loopback, private, link-local or cloud metadata, reserved or multicast, also inside an IPv6 form); each
    connection then goes to an address that was checked, so DNS rebinding cannot swap in an internal one, trying
    them in the resolver's order as requests does when one cannot be reached.  TLS still verifies the host name.
    A refused destination raises ``ValueError``.  The session closes after its request.
    """
    import ipaddress
    import socket
    from urllib.parse import urljoin, urlsplit

    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.exceptions import ConnectTimeoutError

    def public(address):
        ip = ipaddress.ip_address(address.split("%", 1)[0])
        forms = [ip]
        if ip.version == 6:
            forms += [x for x in (ip.ipv4_mapped, ip.sixtofour) if x is not None] + list(ip.teredo or ())
            if ip in ipaddress.ip_network("64:ff9b::/96"):
                forms.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        return all(x.is_global and not (x.is_multicast or x.is_reserved or x.is_private) for x in forms)

    def resolve(host, port):
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            raise ValueError("outbound host cannot be resolved")
        if not infos or not all(public(str(info[4][0])) for info in infos):
            raise ValueError("outbound host resolves to a non-public address")
        return list(dict.fromkeys(str(info[4][0]) for info in infos))

    def check(url):
        text = str(url)
        parts = urlsplit(text)
        try:
            port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
        except ValueError:
            raise ValueError("outbound URL has an invalid port")
        if (parts.scheme.lower() not in ("http", "https") or not parts.hostname or "@" in parts.netloc
                or any(ord(ch) <= 32 or ord(ch) == 127 or ch == "\\" for ch in text)):
            raise ValueError("outbound URL is not allowed")
        resolve(parts.hostname.rstrip(".").encode("idna").decode("ascii"), port)

    def connect(connection, base):
        host = connection._dns_host
        addresses = resolve(host, connection.port)
        try:
            for address in addresses[:-1]:
                connection._dns_host = address
                try:
                    return base._new_conn(connection)
                except ConnectTimeoutError:        # refused too: the next checked address, as requests does
                    pass
            connection._dns_host = addresses[-1]
            return base._new_conn(connection)
        finally:
            connection._dns_host = host

    class Http(HTTPConnection):
        def _new_conn(self):
            return connect(self, HTTPConnection)

    class Https(HTTPSConnection):
        def _new_conn(self):
            return connect(self, HTTPSConnection)

    class Adapter(HTTPAdapter):
        def init_poolmanager(self, *args, **kwargs):
            HTTPAdapter.init_poolmanager(self, *args, **kwargs)
            self.poolmanager.pool_classes_by_scheme = {
                "http": type("HttpPool", (HTTPConnectionPool,), {"ConnectionCls": Http}),
                "https": type("HttpsPool", (HTTPSConnectionPool,), {"ConnectionCls": Https})}

    class Session(requests.Session):
        def request(self, method, url, *args, **kwargs):
            check(url)
            try:
                return requests.Session.request(self, method, url, *args, **kwargs)
            finally:
                self.close()

        def get_redirect_target(self, response):
            target = requests.Session.get_redirect_target(self, response)
            if target:
                check(urljoin(response.url, target))
            return target

    session = Session()
    session.mount("http://", Adapter())
    session.mount("https://", Adapter())
    return session
'''

_PIN_CORE = PINNED_SOURCE[PINNED_SOURCE.index("    def public(address):"):
                          PINNED_SOURCE.index("    class Adapter(HTTPAdapter):")]
PINNED_SESSION_SOURCE = (r'''def _public_session(session):
    """``session`` (a ``requests.Session``, such as a cloudscraper scraper) made to reach only public addresses.

    Its own adapters, headers and cookies stay.  Every request URL and redirect target must be http(s) without
    credentials and resolve only to public addresses (not loopback, private, link-local or cloud metadata, reserved or
    multicast, also inside an IPv6 form); each connection then goes to an address that was checked, so DNS rebinding
    cannot swap in an internal one.  A refused destination raises ``ValueError``.
    """
    import ipaddress
    import socket
    from urllib.parse import urljoin, urlsplit

    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.exceptions import ConnectTimeoutError

''' + _PIN_CORE + r'''    pools = {"http": type("HttpPool", (HTTPConnectionPool,), {"ConnectionCls": Http}),
             "https": type("HttpsPool", (HTTPSConnectionPool,), {"ConnectionCls": Https})}

    def pin(adapter):
        init = adapter.init_poolmanager

        def init_poolmanager(*args, **kwargs):
            init(*args, **kwargs)
            adapter.poolmanager.pool_classes_by_scheme = dict(pools)

        adapter.poolmanager.clear()
        adapter.poolmanager.pool_classes_by_scheme = dict(pools)
        adapter.init_poolmanager = init_poolmanager

    if not isinstance(session, requests.Session):
        raise ValueError("outbound client is not a requests session")
    for adapter in session.adapters.values():
        if not isinstance(adapter, HTTPAdapter):
            raise ValueError("outbound adapter cannot be pinned")
        pin(adapter)
    send = session.request
    redirect_target = session.get_redirect_target

    def request(method, url, *args, **kwargs):
        check(url)
        return send(method, url, *args, **kwargs)

    def get_redirect_target(response):
        target = redirect_target(response)
        if target:
            check(urljoin(response.url, target))
        return target

    session.request = request
    session.get_redirect_target = get_redirect_target
    return session
''')

PINNED_HTTPX_SOURCE = r'''def _public_httpx(allowed_hosts=None, schemes=("https", "http"), **options):
    """An ``httpx.Client`` for one request whose every hop (the URL and each redirect it follows) must pass
    ``_safe_outbound_url`` before it is sent.

    Without ``allowed_hosts`` each connection is also opened to an address that was resolved and checked at that
    moment, so DNS rebinding cannot swap in an internal one, trying them in the resolver's order as httpx does when
    one cannot be reached; TLS still verifies the host name.  ``options`` are the client settings ``httpx.request``
    passes to its client (``timeout``, ``verify``, ``cookies``, ``proxy``, ``trust_env``).  A refused destination
    raises ``ValueError``.  The client closes after its request.
    """
    import ipaddress
    import socket

    import httpcore
    import httpx

    def public(address):
        ip = ipaddress.ip_address(address.split("%", 1)[0])
        forms = [ip]
        if ip.version == 6:
            forms += [x for x in (ip.ipv4_mapped, ip.sixtofour) if x is not None] + list(ip.teredo or ())
            if ip in ipaddress.ip_network("64:ff9b::/96"):
                forms.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        return all(x.is_global and not (x.is_multicast or x.is_reserved or x.is_private) for x in forms)

    class Backend(httpcore.SyncBackend):
        def connect_tcp(self, host, port, **kwargs):
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except (OSError, UnicodeError):
                raise ValueError("outbound host cannot be resolved")
            addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
            if not addresses or not all(public(address) for address in addresses):
                raise ValueError("outbound host resolves to a non-public address")
            for address in addresses[:-1]:
                try:
                    return httpcore.SyncBackend.connect_tcp(self, address, port, **kwargs)
                except (httpcore.ConnectError, httpcore.ConnectTimeout):    # the next checked address
                    pass
            return httpcore.SyncBackend.connect_tcp(self, addresses[-1], port, **kwargs)

    def check(request):
        _safe_outbound_url(str(request.url), allowed_hosts, schemes)

    class Client(httpx.Client):
        def request(self, *args, **kwargs):
            try:
                return httpx.Client.request(self, *args, **kwargs)
            finally:
                self.close()

    client = Client(event_hooks={"request": [check]}, **options)
    pool = getattr(getattr(client, "_transport", None), "_pool", None)
    if allowed_hosts is None and hasattr(pool, "_network_backend"):
        pool._network_backend = Backend()
    return client
'''

#: The keyword arguments of the ``httpx`` request functions that ``httpx.request`` passes to the client it builds
#: (every other one belongs to the request itself).
_HTTPX_CLIENT_OPTIONS = ("cookies", "proxy", "proxies", "cert", "verify", "timeout", "trust_env")


def _plain_args(args: Sequence[cst.Arg]) -> List[cst.Arg]:
    """``args`` on one line, comma separated (they move into a new call)."""
    out = [a.with_changes(comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")),
                          whitespace_after_arg=cst.SimpleWhitespace("")) for a in args]
    if out:
        out[-1] = out[-1].with_changes(comma=cst.MaybeSentinel.DEFAULT)
    return out


def httpx_client_call(call: cst.Call, verb: str, policy_args: Sequence[Tuple[str, str]]) -> cst.Call:
    """``httpx.<verb>(url, ..., timeout=t, follow_redirects=True)`` -> ``_public_httpx(<policy>, timeout=t).<verb>(
    url, ..., follow_redirects=True)``: the client options go to the client, as ``httpx.request`` does."""
    client_args = [a for a in call.args if a.keyword is not None and a.keyword.value in _HTTPX_CLIENT_OPTIONS]
    request_args = [a for a in call.args if not any(a is c for c in client_args)]
    helper = cst.parse_expression("%s(%s)" % (PINNED_HTTPX_NAME, ", ".join("%s=%s" % kv for kv in policy_args)))
    assert isinstance(helper, cst.Call)
    helper = helper.with_changes(args=_plain_args(list(helper.args) + client_args))
    if request_args and client_args and any(call.args[-1] is c for c in client_args):
        # the last argument moved out: the request's new last argument takes its comma (none, or a trailing one)
        last = call.args[-1]
        request_args[-1] = request_args[-1].with_changes(comma=last.comma,
                                                         whitespace_after_arg=last.whitespace_after_arg)
    return call.with_changes(func=cst.Attribute(value=helper, attr=cst.Name(verb)), args=request_args)


#: The ``requests`` functions and the parameters their extra positional arguments fill (a session method takes
#: them as keywords: ``Session.get(url, **kwargs)``).
_VERB_POSITIONALS: Dict[str, Tuple[str, ...]] = {
    "get": ("params",), "post": ("data", "json"), "put": ("data",), "patch": ("data",), "delete": (),
    "head": (), "options": (), "request": (),
}


def _keyword_positionals(call: cst.Call, verb: str, url_pos: int, operator: str) -> List[cst.Arg]:
    """``call``'s arguments with the positionals after the URL turned into the keywords they fill."""
    names = _VERB_POSITIONALS[verb]
    out: List[cst.Arg] = []
    extra = 0
    for index, arg in enumerate(call.args):
        if arg.keyword is not None or arg.star or index <= url_pos:
            out.append(arg)
            continue
        if extra >= len(names):
            raise NoSafeFix("requests.%s receives more positional arguments than it names" % verb, operator)
        out.append(arg.with_changes(keyword=cst.Name(names[extra]), equal=cst.AssignEqual(
            whitespace_before=cst.SimpleWhitespace(""), whitespace_after=cst.SimpleWhitespace(""))))
        extra += 1
    return out


# --------------------------------------------------------------------------------------------
# supported call shapes
# --------------------------------------------------------------------------------------------

_VERBS = ("get", "post", "put", "patch", "delete", "head", "options")


@dataclass(frozen=True)
class SinkSpec:
    kind: str                  # requests | httpx | urllib | http.client | aiohttp
    index: int                 # positional index of the URL/host argument
    keyword: str               # its keyword name
    host_only: bool = False    # the argument is a bare host[:port], not a URL


def _build_table() -> Dict[str, SinkSpec]:
    table: Dict[str, SinkSpec] = {}
    for verb in _VERBS:
        table["requests." + verb] = SinkSpec("requests", 0, "url")
        table["httpx." + verb] = SinkSpec("httpx", 0, "url")
    table["requests.request"] = SinkSpec("requests", 1, "url")
    table["httpx.request"] = SinkSpec("httpx", 1, "url")
    table["httpx.stream"] = SinkSpec("httpx", 1, "url")
    table["urllib.request.urlopen"] = SinkSpec("urllib", 0, "url")
    table["http.client.HTTPConnection"] = SinkSpec("http.client", 0, "host", True)
    table["http.client.HTTPSConnection"] = SinkSpec("http.client", 0, "host", True)
    return table


MODULE_FUNCTIONS: Dict[str, SinkSpec] = _build_table()

#: Client classes whose bound instances' request methods are recognised (name -> kind).
CLIENT_CONSTRUCTORS = {
    "aiohttp.ClientSession": "aiohttp",
    "httpx.Client": "httpx",
    "httpx.AsyncClient": "httpx",
    "requests.Session": "requests-session",
}
_CLIENT_METHODS: Dict[str, Tuple[int, str]] = {verb: (0, "url") for verb in _VERBS}
_CLIENT_METHODS["request"] = (1, "url")
_CLIENT_METHODS["stream"] = (1, "url")

HOST_ENTRY_RE = re.compile(r"^\.?[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?(:\d{1,5})?$")
ALLOWLIST_NAME_RE = re.compile(
    r"^_?(?:(?:allowed|allow|trusted|known|permitted|whitelisted?|approved|safe|valid)_?"
    r"(?:outbound_|fetch_|redirect_|remote_|upstream_|api_|external_)?(?:hosts?|domains?|servers?)"
    r"|(?:host|domain)_?(?:allow|white)list|(?:allow|white)list(?:ed)?(?:_?(?:hosts?|domains?))?)$",
    re.IGNORECASE)


# --------------------------------------------------------------------------------------------
# shared helpers (also used by redirect_policy)
# --------------------------------------------------------------------------------------------

def enclosing_function(parsed: cstutil.ParsedSource, node: cst.CSTNode) -> Optional[cst.FunctionDef]:
    cur = parsed.parent_of(node)
    while cur is not None:
        if isinstance(cur, cst.FunctionDef):
            return cur
        cur = parsed.parent_of(cur)
    return None


def top_level_index(parsed: cstutil.ParsedSource, node: cst.CSTNode) -> Optional[int]:
    """Index in ``module.body`` of the top-level statement containing ``node``."""
    cur: Optional[cst.CSTNode] = node
    while cur is not None:
        parent = parsed.parent_of(cur)
        if isinstance(parent, cst.Module):
            for idx, stmt in enumerate(parent.body):
                if stmt is cur:
                    return idx
            return None
        cur = parent
    return None


def _assignments(parsed: cstutil.ParsedSource, at: cst.CSTNode, name: str) -> List[Any]:
    return cstutil._assignments_at(parsed, at, name)


def single_assigned_value(parsed: cstutil.ParsedSource, name_node: cst.Name) -> Optional[cst.BaseExpression]:
    """The right-hand side of the ONE plain ``name = value`` binding of ``name_node`` (else ``None``)."""
    found = _assignments(parsed, name_node, name_node.value)
    if len(found) != 1:
        return None
    node = getattr(found[0], "node", None)
    if not isinstance(node, cst.Name):
        return None
    target = parsed.parent_of(node)
    if not isinstance(target, cst.AssignTarget):
        return None
    assign = parsed.parent_of(target)
    if isinstance(assign, cst.Assign) and len(assign.targets) == 1:
        return assign.value
    return None


def resolve_assigned_value(parsed: cstutil.ParsedSource, expr: cst.BaseExpression,
                           depth: int = 3) -> cst.BaseExpression:
    """Follow a bare name through single plain assignments (``url = "http://" + h``; ``urlopen(url)``)."""
    cur = expr
    for _ in range(depth):
        if not isinstance(cur, cst.Name):
            break
        value = single_assigned_value(parsed, cur)
        if value is None:
            break
        cur = value
    return cur


def url_position(parsed: cstutil.ParsedSource, expr: cst.BaseExpression) -> str:
    """Where the attacker value sits in a URL expression: ``whole`` | ``authority`` | ``fixed`` | ``constant``.

    ``authority``: a literal ``scheme://`` (and at most a partial host) precedes the first dynamic part.
    ``fixed``: a literal host is already sealed by ``/``, ``?`` or ``#`` before any dynamic part (only a
    path/query is variable).  ``constant``: no dynamic part at all.
    """
    try:
        build = cstutil.analyze_string_build(expr, parsed.imported_name)
    except cstutil.StringFormError:
        return "whole"
    if not build.expressions:
        return "constant"
    prefix = ""
    for part in build.parts:
        if part.kind != "lit":
            break
        prefix += part.text
    match = re.match(r"^(?:[A-Za-z][A-Za-z0-9+.\-]*:)?//", prefix)
    if not match:
        return "whole"
    if re.search(r"[/?#]", prefix[match.end():]):
        return "fixed"
    return "authority"


def module_quote(parsed: cstutil.ParsedSource) -> str:
    """The quote character most used by the module's plain string literals (default ``"``)."""
    counts = {"'": 0, '"': 0}

    class _Count(cst.CSTVisitor):
        def visit_SimpleString(self, node: cst.SimpleString) -> None:
            body = node.value.lstrip("rRbBuUfF")
            if body[:1] in counts:
                counts[body[0]] += 1

    parsed.module.visit(_Count())
    return "'" if counts["'"] > counts['"'] else '"'


def render_hosts(hosts: Sequence[str], quote: str, encoding: str) -> str:
    items = [cstutil.py_string_literal(h, quote, encoding) for h in hosts]
    return "(" + ", ".join(items) + ("," if len(items) == 1 else "") + ")"


@dataclass
class AllowlistInfo:
    """A module-level host-allowlist constant: ``name``/``hosts`` when usable, ``problem`` otherwise."""

    name: Optional[str] = None
    hosts: Optional[List[str]] = None
    problem: Optional[str] = None
    index: int = -1            # position in ``module.body``


def _string_items(node: cst.BaseExpression) -> Optional[List[str]]:
    if isinstance(node, (cst.Set, cst.Tuple, cst.List)):
        out: List[str] = []
        for el in node.elements:
            if not isinstance(el, cst.Element):
                return None
            value = cstutil.literal_value(el.value)
            if value is None:
                return None
            out.append(value)
        return out
    return None


def _literal_hosts(parsed: cstutil.ParsedSource, value: cst.BaseExpression) -> Optional[List[str]]:
    direct = _string_items(value)
    if direct is not None:
        return direct
    if isinstance(value, cst.Call) and isinstance(value.func, cst.Name) \
            and value.func.value in ("frozenset", "set", "tuple", "list") and len(value.args) == 1 \
            and value.args[0].keyword is None and not value.args[0].star and parsed.is_builtin(value.func):
        return _string_items(value.args[0].value)
    return None


def find_allowlist(parsed: cstutil.ParsedSource, allow_leading_dot: bool = True) -> Optional[AllowlistInfo]:
    """The module-level constant that looks like a host allowlist (``ALLOWED_HOSTS`` ...), if any.

    ``None`` when the module has no such name.  An :class:`AllowlistInfo` with ``problem`` set when it has
    one that cannot be used as is (non-literal, rebound, ambiguous, malformed entries): callers refuse
    rather than guess.
    """
    candidates: Dict[str, List[Tuple[int, cst.BaseExpression, bool]]] = {}
    for idx, stmt in enumerate(parsed.module.body):
        if not isinstance(stmt, cst.SimpleStatementLine):
            continue
        for small in stmt.body:
            if isinstance(small, cst.Assign):
                for tgt in small.targets:
                    if isinstance(tgt.target, cst.Name) and ALLOWLIST_NAME_RE.match(tgt.target.value):
                        candidates.setdefault(tgt.target.value, []).append((idx, small.value, True))
            elif isinstance(small, cst.AnnAssign) and isinstance(small.target, cst.Name) \
                    and ALLOWLIST_NAME_RE.match(small.target.value) and small.value is not None:
                candidates.setdefault(small.target.value, []).append((idx, small.value, True))
            elif isinstance(small, cst.AugAssign) and isinstance(small.target, cst.Name) \
                    and ALLOWLIST_NAME_RE.match(small.target.value):
                candidates.setdefault(small.target.value, []).append((idx, small.value, False))
    if not candidates:
        return None
    if len(candidates) > 1:
        return AllowlistInfo(problem="several host-allowlist constants (%s): which one governs this call is "
                                     "ambiguous" % ", ".join(sorted(candidates)))
    name, entries = next(iter(candidates.items()))
    if len(entries) != 1 or not entries[0][2]:
        return AllowlistInfo(name=name, problem="the allowlist constant %s is rebound or extended" % name)
    idx, value, _ = entries[0]
    hosts = _literal_hosts(parsed, value)
    if hosts is None or not hosts:
        return AllowlistInfo(name=name, problem="the allowlist constant %s is not a literal, non-empty set of "
                                                "host-name strings" % name)
    for host in hosts:
        if not HOST_ENTRY_RE.match(host) or (host.startswith(".") and not allow_leading_dot):
            return AllowlistInfo(name=name, problem="the allowlist constant %s holds an entry that is not a "
                                                    "bare host name" % name)
    return AllowlistInfo(name=name, hosts=hosts, index=idx)


def append_keyword(call: cst.Call, name: str, value: cst.BaseExpression,
                   args: Optional[Sequence[cst.Arg]] = None) -> List[cst.Arg]:
    """``call.args`` (or ``args``) plus ``name=value`` as the last argument, keeping punctuation, a trailing
    comma and multi-line layout sane."""
    items = list(call.args if args is None else args)
    eq = cst.AssignEqual(whitespace_before=cst.SimpleWhitespace(""), whitespace_after=cst.SimpleWhitespace(""))
    new = cst.Arg(keyword=cst.Name(name), equal=eq, value=value)
    if not items:
        return [new]
    last = items[-1]
    separator: Optional[cst.Comma] = None
    for arg in items[:-1]:
        if isinstance(arg.comma, cst.Comma):
            separator = arg.comma
            break
    if separator is None:
        before = call.whitespace_before_args
        if isinstance(before, cst.ParenthesizedWhitespace):
            separator = cst.Comma(whitespace_after=cst.ParenthesizedWhitespace(
                first_line=cst.TrailingWhitespace(), indent=True, last_line=before.last_line))
        else:
            separator = cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))
    trailing = last.comma if isinstance(last.comma, cst.Comma) else cst.MaybeSentinel.DEFAULT
    items[-1] = last.with_changes(comma=separator, whitespace_after_arg=cst.SimpleWhitespace(""))
    items.append(new.with_changes(comma=trailing, whitespace_after_arg=last.whitespace_after_arg))
    return items


def call_from_template(template: str, first: cst.BaseExpression) -> cst.Call:
    """Parse ``template`` (``name(__arg__, kw=value)``) and put ``first`` in the ``__arg__`` slot."""
    call = cst.parse_expression(template)
    assert isinstance(call, cst.Call)
    args = list(call.args)
    args[0] = args[0].with_changes(value=first)
    return call.with_changes(args=args)


def _literal_false(arg: cst.Arg) -> bool:
    return isinstance(arg.value, cst.Name) and arg.value.value == "False"


_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".home.arpa")
_URL_HOST_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.\-]*:)?//(?:[^/@\s?#]*@)?(\[[0-9A-Fa-f:.]+\]|[^/\s?#:@]+)")
_BARE_HOST_RE = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.\-]+)(?::\d+)?(?:/\S*)?$")


def is_private_host(host: str) -> bool:
    """True for ``localhost``, ``*.internal``-style names and non-public IP literals."""
    h = host.strip("[]").lower().rstrip(".")
    if not h:
        return False
    if h == "localhost" or h.endswith(_LOCAL_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return not ip.is_global or ip.is_loopback or ip.is_private or ip.is_link_local


def private_literal(text: str) -> Optional[str]:
    """The private host named by a string literal that looks like a URL/host, else ``None``."""
    for pattern in (_URL_HOST_RE, _BARE_HOST_RE):
        match = pattern.match(text.strip())
        if match and is_private_host(match.group(1)):
            return match.group(1)
    return None


def literals_in(parsed: cstutil.ParsedSource, scope_node: cst.CSTNode) -> List[str]:
    """String literals under ``scope_node`` (docstrings excluded; f-string text pieces included)."""
    out: List[str] = []

    class _Collect(cst.CSTVisitor):
        def visit_SimpleString(self, node: cst.SimpleString) -> None:
            if isinstance(parsed.parent_of(node), cst.Expr):
                return                                      # a docstring / bare string statement
            value = cstutil.literal_value(node)
            if value:
                out.append(value)

        def visit_FormattedStringText(self, node: cst.FormattedStringText) -> None:
            if node.value:
                out.append(node.value)

    scope_node.visit(_Collect())
    return out


def referenced_module_literals(parsed: cstutil.ParsedSource, function: cst.FunctionDef) -> List[str]:
    """Values of module-level ``NAME = "literal"`` constants that ``function`` reads."""
    names: List[str] = []

    class _Names(cst.CSTVisitor):
        def visit_Name(self, node: cst.Name) -> None:
            names.append(node.value)

    function.visit(_Names())
    wanted = set(names)
    out: List[str] = []
    for stmt in parsed.module.body:
        if not isinstance(stmt, cst.SimpleStatementLine):
            continue
        for small in stmt.body:
            if isinstance(small, cst.Assign) and len(small.targets) == 1 \
                    and isinstance(small.targets[0].target, cst.Name) \
                    and small.targets[0].target.value in wanted:
                value = cstutil.literal_value(small.value)
                if value:
                    out.append(value)
    return out


def check_descriptor_argument(ctx: MatchContext, url_arg: Tuple[int, cst.Arg], index: int, keyword: str,
                              op_id: str) -> None:
    """Refuse unless the finding's dangerous argument is the URL/host argument the operator rewrites."""
    arg_info = ctx.descriptor.sink.argument
    pos, arg = url_arg
    if arg_info.receiver:
        raise NoSafeFix("the dangerous part is the call receiver, not the destination argument", op_id)
    if arg_info.keyword is not None:
        if not (arg.keyword is not None and arg.keyword.value == arg_info.keyword) \
                and not (arg.keyword is None and arg_info.keyword == keyword):
            raise NoSafeFix("the dangerous argument %r is not the destination argument" % arg_info.keyword, op_id)
    elif arg_info.index is not None and arg.keyword is None and arg_info.index != index:
        raise NoSafeFix("the dangerous argument (index %d) is not the destination argument (index %d)"
                        % (arg_info.index, index), op_id)
    span = ctx.argument_span()
    if span is not None:
        arg_span = ctx.parsed.span(arg.value)
        if not arg_span.overlaps(span) and arg_span != span:
            raise NoSafeFix("the dangerous argument is not the destination expression", op_id)


# --------------------------------------------------------------------------------------------
# the operator
# --------------------------------------------------------------------------------------------

@dataclass
class _Target:
    spec: SinkSpec
    call: cst.Call
    url_pos: int                       # position in call.args
    ctor: Optional[cst.Call] = None    # constructor call of a tracked client (aiohttp / httpx)
    qname: str = ""


def _client_binding(parsed: cstutil.ParsedSource, receiver: cst.BaseExpression
                    ) -> Tuple[Optional[str], Optional[cst.Call]]:
    """``(constructor qualified name, constructor call)`` of a client held in a local/global name, else
    ``(None, None)``."""
    if not isinstance(receiver, cst.Name):
        return None, None
    found = _assignments(parsed, receiver, receiver.value)
    if len(found) != 1:
        return None, None
    node = getattr(found[0], "node", None)
    if not isinstance(node, cst.Name):
        return None, None
    holder = parsed.parent_of(node)
    value: Optional[cst.BaseExpression] = None
    if isinstance(holder, cst.AsName):
        item = parsed.parent_of(holder)
        if isinstance(item, cst.WithItem):
            value = item.item
    elif isinstance(holder, cst.AssignTarget):
        assign = parsed.parent_of(holder)
        if isinstance(assign, cst.Assign) and len(assign.targets) == 1:
            value = assign.value
    if isinstance(value, cst.Call):
        name = parsed.imported_name(value.func)
        if name in CLIENT_CONSTRUCTORS:
            return name, value
    return None, None


def _name_uses(scope: cst.CSTNode, name: str) -> List[cst.Name]:
    found: List[cst.Name] = []

    class _Uses(cst.CSTVisitor):
        def visit_Name(self, node: cst.Name) -> None:
            if node.value == name:
                found.append(node)

    scope.visit(_Uses())
    return found


def _single_call_value(parsed: cstutil.ParsedSource, receiver: cst.BaseExpression
                       ) -> Optional[Tuple[cst.Name, cst.Call]]:
    """``(bound name, call)`` when ``receiver`` is a name assigned once, by ``name = <call>``."""
    if not isinstance(receiver, cst.Name):
        return None
    found = _assignments(parsed, receiver, receiver.value)
    if len(found) != 1:
        return None
    node = getattr(found[0], "node", None)
    if not isinstance(node, cst.Name):
        return None
    holder = parsed.parent_of(node)
    assign = parsed.parent_of(holder) if isinstance(holder, cst.AssignTarget) else None
    if isinstance(assign, cst.Assign) and len(assign.targets) == 1 and isinstance(assign.value, cst.Call):
        return node, assign.value
    return None


def _session_binding(parsed: cstutil.ParsedSource, receiver: cst.BaseExpression, at: cst.CSTNode
                     ) -> Optional[Tuple[str, cst.Call]]:
    """``(constructor name, constructor call)`` of a requests session built in the function of ``at`` and configured
    only through its headers: ``requests.Session()`` or a factory of a ``requests.Session`` subclass
    (``cloudscraper.create_scraper(delay=100)``).  A session also given adapters, proxies, hooks or auth, or passed
    on, is configured elsewhere: ``None``."""
    bound = _single_call_value(parsed, receiver)
    if bound is None:
        return None
    target, ctor = bound
    qname = parsed.imported_name(ctor.func) or ""
    if not ((qname == "requests.Session" and not ctor.args) or qname in SESSION_FACTORIES):
        return None
    function = enclosing_function(parsed, at)
    if function is None or enclosing_function(parsed, ctor) is not function:
        return None
    for use in _name_uses(function, target.value):
        if use is target:
            continue
        parent = parsed.parent_of(use)
        if not (isinstance(parent, cst.Attribute) and parent.value is use):
            return None
        attr = parent.attr.value
        if attr in _CLIENT_METHODS or attr == "close":
            continue
        outer = parsed.parent_of(parent)
        if attr == "headers" and ((isinstance(outer, cst.Attribute) and outer.attr.value == "update")
                                  or isinstance(outer, cst.Subscript)):
            continue
        return None
    return qname, ctor


def classify_call(parsed: cstutil.ParsedSource, call: cst.Call) -> Optional[_Target]:
    """The supported outbound call ``call`` is, or ``None``."""
    qname = parsed.imported_name(call.func)
    if qname in MODULE_FUNCTIONS:
        spec = MODULE_FUNCTIONS[qname]
        return _Target(spec, call, -1, None, qname)
    func = call.func
    if isinstance(func, cst.Attribute) and func.attr.value in _CLIENT_METHODS:
        ctor_name, ctor = _client_binding(parsed, func.value)
        if ctor_name is not None and CLIENT_CONSTRUCTORS[ctor_name] in ("aiohttp", "httpx"):
            index, keyword = _CLIENT_METHODS[func.attr.value]
            return _Target(SinkSpec(CLIENT_CONSTRUCTORS[ctor_name], index, keyword), call, -1, ctor, ctor_name)
        session = _session_binding(parsed, func.value, call)
        if session is not None:
            index, keyword = _CLIENT_METHODS[func.attr.value]
            return _Target(SinkSpec("pinned-session", index, keyword), call, -1, session[1], session[0])
    return None


def _is_guarded(arg: cst.Arg) -> bool:
    value = arg.value
    return isinstance(value, cst.Call) and isinstance(value.func, cst.Name) and value.func.value == HELPER_NAME


def _unguarded_calls(parsed: cstutil.ParsedSource) -> int:
    count = 0
    for call, _ in parsed.calls():
        target = classify_call(parsed, call)
        if target is None:
            continue
        arg = _find_url_arg(call, target.spec)
        if arg is None or not _is_guarded(arg[1]):
            count += 1
    return count


def _find_url_arg(call: cst.Call, spec: SinkSpec) -> Optional[Tuple[int, cst.Arg]]:
    by_kw = cstutil.get_arg(call, 0, spec.keyword)
    by_pos = cstutil.get_arg(call, spec.index, None)
    if by_kw is not None and by_pos is not None:
        return None
    return by_kw or by_pos


class SsrfPolicyOperator(FixOperator):
    id = OPERATOR_ID
    families = ("ssrf",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "mode": {"type": "string", "enum": ["auto", "allowlist", "public-address"], "default": "auto",
                     "description": "allowlist when one is available (auto), or force a policy"},
            "allowed_hosts": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 253},
                              "maxItems": 64, "default": [],
                              "description": "explicit host allowlist (host, host:port or .suffix)"},
            "schemes": {"type": "array", "items": {"type": "string", "enum": ["http", "https"]}, "maxItems": 2,
                        "default": ["https", "http"], "description": "permitted URL schemes"},
            "redirects": {"type": "string", "enum": ["validate", "disable"], "default": "validate",
                          "description": "validate every redirect hop, or never follow redirects"},
        },
        "additionalProperties": False,
    }
    priority = 20

    def describe(self) -> str:
        return ("Apply a destination policy (scheme + host allowlist, or public-address resolution with "
                "validated redirects) to an outbound HTTP call with an attacker-controlled URL")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        if ctx.descriptor.family != "ssrf":
            return None
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)
        target = self._locate(ctx, line, col, end_line, end_col)
        call, spec = target.call, target.spec
        if cstutil.has_star_args(call):
            raise NoSafeFix("the call uses *args/**kwargs: redirect and hook settings may be hidden in them",
                            self.id)
        found = _find_url_arg(call, spec)
        if found is None:
            if cstutil.get_arg(call, 0, spec.keyword) and cstutil.get_arg(call, spec.index, None):
                raise NoSafeFix("the destination is passed twice", self.id)
            raise NoSafeFix("the call has no destination argument", self.id)
        check_descriptor_argument(ctx, found, spec.index, spec.keyword, self.id)
        pos, arg = found
        if _is_guarded(arg):
            raise NoSafeFix("the destination is already passed through %s()" % HELPER_NAME, self.id)

        resolved = resolve_assigned_value(parsed, arg.value)
        position = url_position(parsed, resolved)
        if position == "constant":
            raise NoSafeFix("the destination is a constant string: nothing attacker-controlled to restrict",
                            self.id)
        if position == "fixed" and not spec.host_only:
            raise NoSafeFix("the destination host is fixed by a literal; only the path/query is variable, "
                            "which is not a destination-policy decision", self.id)

        kws = cstutil.keyword_args(call)
        self._check_call_shape(parsed, target, kws)
        allow = find_allowlist(parsed)
        if allow is not None and allow.hosts is not None and allow.index >= 0 and enclosing_function(parsed, call) is None:
            at = top_level_index(parsed, call)
            if at is not None and allow.index > at:
                allow = AllowlistInfo(name=allow.name, problem="the allowlist constant is defined after the call "
                                                               "that would use it")
        private = self._private_evidence(parsed, call)
        companions = self._same_destination(parsed, call, arg)
        return Match(
            # a session fix edits the session's constructor, not the request call
            operator=self.id, file=ctx.file, node=target.ctor if spec.kind == "pinned-session" else call,
            description="%s with an attacker-controlled destination -> destination policy" % (target.qname or spec.kind),
            info={"parsed": parsed, "target": target, "url_pos": pos, "allowlist": allow, "private": private,
                  "position": position, "encoding": parsed.encoding, "quote": module_quote(parsed),
                  "companions": companions},
        )

    def _same_destination(self, parsed: cstutil.ParsedSource, call: cst.Call, arg: cst.Arg) -> List[_Target]:
        """The other fetches of the reported call's destination in its function.  A session this operator pins joins
        the edit; a call of an HTTP client that cannot be guarded refuses the fix, naming it: a fallback after the
        guarded call would still fetch the destination (an app's ``requests.get(url)``, then in its
        ``except`` a ``cloudscraper.create_scraper(delay=100)`` session's ``get(url)``)."""
        value = arg.value
        function = enclosing_function(parsed, call)
        if not isinstance(value, cst.Name) or function is None:
            return []
        name = value.value
        main_line = parsed.span(call).line
        rebinds: List[int] = []
        for assignment in _assignments(parsed, value, name):
            node = getattr(assignment, "node", None)
            if isinstance(node, cst.CSTNode):
                try:
                    rebinds.append(parsed.span(node).line)
                except Exception:  # noqa: BLE001 - a binding without a position cannot be ordered
                    pass
        companions: List[_Target] = []
        for other, span in parsed.calls():
            if other is call or enclosing_function(parsed, other) is not function:
                continue
            func = other.func
            verb = func.attr.value if isinstance(func, cst.Attribute) else None
            qname = parsed.imported_name(func) or ""
            if verb not in _CLIENT_METHODS and qname not in MODULE_FUNCTIONS:
                continue
            target = classify_call(parsed, other)
            if target is not None:
                index, keyword = target.spec.index, target.spec.keyword
            else:
                known = MODULE_FUNCTIONS.get(qname)
                index, keyword = (known.index, known.keyword) if known is not None else _CLIENT_METHODS[verb or "get"]
            found = _find_url_arg(other, SinkSpec("any", index, keyword))
            if found is None or not isinstance(found[1].value, cst.Name) or found[1].value.value != name:
                continue
            low, high = sorted((main_line, span.line))
            if any(low < line <= high for line in rebinds):
                continue                                    # the name holds another value by then
            if target is not None:
                if target.spec.kind == "pinned-session":
                    companions.append(target)
                continue                                    # a supported client call is a finding of its own
            receiver = _single_call_value(parsed, func.value) if isinstance(func, cst.Attribute) else None
            built_by = parsed.imported_name(receiver[1].func) if receiver is not None else None
            client = next((n for n in (qname, built_by) if n and n.split(".")[0] in HTTP_MODULES), None)
            if client:
                raise NoSafeFix("the same destination is also fetched by %s at line %d, which cannot be guarded"
                                % (client, span.line), self.id)
        return companions

    # -- location ---------------------------------------------------------------------------
    def _locate(self, ctx: MatchContext, line: int, col: Optional[int], end_line: Optional[int],
                end_col: Optional[int]) -> _Target:
        parsed = ctx.parsed

        def accept(call: cst.Call) -> bool:
            return classify_call(parsed, call) is not None

        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col, accept)
        except cstutil.SpanError as exc:
            if not str(exc).startswith("no acceptable"):
                raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
            self._refuse_unsupported(ctx, line, col, end_line, end_col)
            raise NoSafeFix("the outbound call is not a supported HTTP client call", self.id)
        target = classify_call(parsed, call)
        assert target is not None
        return target

    def _refuse_unsupported(self, ctx: MatchContext, line: int, col: Optional[int], end_line: Optional[int],
                            end_col: Optional[int]) -> None:
        """Explain why a client-object call (session reuse ...) cannot be rewritten."""
        parsed = ctx.parsed

        def broad(call: cst.Call) -> bool:
            return isinstance(call.func, cst.Attribute) and call.func.attr.value in _CLIENT_METHODS

        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col, broad)
        except cstutil.SpanError:
            return
        func = call.func
        assert isinstance(func, cst.Attribute)
        ctor_name, _ctor = _client_binding(parsed, func.value)
        if ctor_name == "requests.Session":
            raise NoSafeFix("requests.Session reuse: redirect limits, hooks, adapters and proxies are configured "
                            "on the session elsewhere, so the per-call destination policy cannot be shown "
                            "complete", self.id)
        if ctor_name is None:
            raise NoSafeFix("the HTTP client object is not constructed in a visible binding (a parameter, "
                            "attribute or shared session): its redirect/base-url settings are unknown", self.id)

    def _check_call_shape(self, parsed: cstutil.ParsedSource, target: _Target,
                          kws: Dict[str, Tuple[int, cst.Arg]]) -> None:
        spec = target.spec
        if spec.kind == "httpx":
            follow = kws.get("follow_redirects")
            if follow is not None and not _literal_false(follow[1]):
                if target.ctor is not None:
                    raise NoSafeFix("the httpx client call follows redirects (follow_redirects is set): the "
                                    "client's hops cannot be validated per request", self.id)
                if target.qname == "httpx.stream":
                    raise NoSafeFix("httpx.stream follows redirects here (follow_redirects is set): its response "
                                    "context cannot be wrapped by a validating client", self.id)
            if target.ctor is not None:
                ckws = cstutil.keyword_args(target.ctor)
                if cstutil.has_star_args(target.ctor):
                    raise NoSafeFix("the httpx client is built with *args/**kwargs", self.id)
                if "base_url" in ckws:
                    raise NoSafeFix("the httpx client has a base_url: the destination host is partly fixed",
                                    self.id)
                cf = ckws.get("follow_redirects")
                if cf is not None and not _literal_false(cf[1]):
                    raise NoSafeFix("the httpx client follows redirects", self.id)
        elif spec.kind == "aiohttp":
            if target.ctor is not None and cstutil.has_star_args(target.ctor):
                raise NoSafeFix("the aiohttp session is built with *args/**kwargs", self.id)
        elif spec.kind == "requests":
            if "hooks" in kws:
                raise NoSafeFix("the call already passes hooks=: the redirect guard cannot be merged safely",
                                self.id)
        elif spec.kind == "urllib":
            for name in ("cafile", "capath", "cadefault"):
                if name in kws:
                    raise NoSafeFix("urlopen(%s=...) cannot be reproduced by a policy-checked opener" % name,
                                    self.id)
            for call, _ in parsed.calls():
                if parsed.imported_name(call.func) == "urllib.request.install_opener":
                    raise NoSafeFix("the module installs a global urllib opener: a policy opener would bypass it",
                                    self.id)

    def _private_evidence(self, parsed: cstutil.ParsedSource, call: cst.Call) -> Optional[str]:
        function = enclosing_function(parsed, call)
        if function is not None:
            literals = literals_in(parsed, function) + referenced_module_literals(parsed, function)
        else:
            idx = top_level_index(parsed, call)
            literals = literals_in(parsed, parsed.module.body[idx]) if idx is not None else []
        for text in literals:
            host = private_literal(text)
            if host:
                return host
        return None

    # ---------------------------------------------------------------------------------------
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        target: _Target = info["target"]
        call, spec = target.call, target.spec
        quote: str = info["quote"]
        encoding: str = info["encoding"]
        schemes = list(dict.fromkeys(params["schemes"]))
        if not schemes:
            raise NoSafeFix("no URL scheme is permitted (schemes is empty)", self.id)
        redirects = params["redirects"]

        policy_args, policy_note = self._policy(info, params, schemes, quote, encoding)
        suffix = "".join(", %s=%s" % kv for kv in policy_args)
        public_policy = not any(key == "allowed_hosts" for key, _value in policy_args)
        kws = cstutil.keyword_args(call)
        follow = kws.get("follow_redirects")
        httpx_follows = spec.kind == "httpx" and follow is not None and not _literal_false(follow[1])
        httpx_client = httpx_follows and target.ctor is None and redirects != "disable"
        pin = (spec.kind == "requests" or httpx_client) and public_policy
        notes: List[str] = [policy_note, "a refused destination raises ValueError before any connection is made"]
        if pin:
            notes.append("every connection (redirect hops included) goes to the address that was checked: the "
                         "host is resolved once, so DNS rebinding cannot reach an internal address")
        elif public_policy:
            notes.append("the host is resolved by the helper and again by the HTTP library: no address "
                         "pinning, a DNS-rebinding window remains")
        helpers: List[str] = []
        args = list(call.args)
        pos = info["url_pos"]
        sessions = ([target] if spec.kind == "pinned-session" else []) + list(info.get("companions") or [])
        if sessions and not public_policy:
            raise NoSafeFix("the destination is fetched through a session, which only the public-address policy pins: "
                            "the allowlist cannot be applied to it", self.id)

        if spec.kind == "pinned-session":
            new_call = call                       # the request stays; its session is pinned below
        elif spec.kind == "urllib":
            extra = list(policy_args)
            if redirects == "disable":
                extra.append(("follow_redirects", "False"))
                notes.append("redirects are not followed (a 3xx raises HTTPError)")
            else:
                notes.append("every redirect hop is validated; a refused hop is not followed (HTTPError)")
            new_call = call.with_changes(func=cst.Name(URLOPEN_NAME))
            for key, text in extra:
                new_call = new_call.with_changes(args=append_keyword(new_call, key, cst.parse_expression(text)))
            helpers = [URLOPEN_SOURCE, HELPER_SOURCE]
        elif httpx_client:
            # httpx follows redirects here: a client whose request hook checks every hop before it is sent
            verb = (target.qname or "").rsplit(".", 1)[-1]
            new_call = httpx_client_call(call, verb, policy_args)
            helpers = [PINNED_HTTPX_SOURCE, HELPER_SOURCE]
            notes.append("redirects are still followed; every hop is validated by a request hook before it is sent")
        elif pin:
            # a session whose every connection (redirect hops included) is checked and pinned: nothing else to add
            verb = (target.qname or "").rsplit(".", 1)[-1]
            if verb not in _VERB_POSITIONALS:
                raise NoSafeFix("requests.%s has no pinned equivalent" % verb, self.id)
            new_call = call.with_changes(func=cst.parse_expression("%s().%s" % (PINNED_NAME, verb)),
                                         args=_keyword_positionals(call, verb, pos, self.id))
            if policy_args:
                # a restricted scheme list is still checked on the URL itself
                args2 = list(new_call.args)
                template = "%s(__arg__%s)" % (HELPER_NAME, suffix)
                args2[pos] = args2[pos].with_changes(value=call_from_template(template, args2[pos].value))
                new_call = new_call.with_changes(args=args2)
                helpers.append(HELPER_SOURCE)
            if redirects == "disable":
                allow = cstutil.keyword_args(new_call).get("allow_redirects")
                if allow is not None:
                    args2 = list(new_call.args)
                    args2[allow[0]] = args2[allow[0]].with_changes(value=cst.Name("False"))
                    new_call = new_call.with_changes(args=args2)
                else:
                    new_call = new_call.with_changes(
                        args=append_keyword(new_call, "allow_redirects", cst.Name("False")))
                notes.append("redirects are not followed (allow_redirects=False)")
            helpers.insert(0, PINNED_SOURCE)
        else:
            template = "%s(__arg__%s%s)" % (HELPER_NAME, suffix, ", host_only=True" if spec.host_only else "")
            wrapped = call_from_template(template, args[pos].value)
            args[pos] = args[pos].with_changes(value=wrapped)
            new_call = call.with_changes(args=args)
            helpers = [HELPER_SOURCE]
            if spec.kind == "requests":
                allow = kws.get("allow_redirects")
                head_default = target.qname == "requests.head" and allow is None
                if redirects == "disable":
                    if allow is not None:
                        if not _literal_false(allow[1]):
                            args2 = list(new_call.args)
                            args2[allow[0]] = args2[allow[0]].with_changes(value=cst.Name("False"))
                            new_call = new_call.with_changes(args=args2)
                    else:
                        new_call = new_call.with_changes(
                            args=append_keyword(new_call, "allow_redirects", cst.Name("False")))
                    notes.append("redirects are not followed (allow_redirects=False)")
                elif (allow is not None and _literal_false(allow[1])) or head_default:
                    notes.append("the call does not follow redirects: no redirect guard needed")
                else:
                    guard = "{%s: %s(%s)}" % (
                        cstutil.py_string_literal("response", quote, encoding), GUARD_NAME,
                        ", ".join("%s=%s" % kv for kv in policy_args))
                    new_call = new_call.with_changes(
                        args=append_keyword(new_call, "hooks", cst.parse_expression(guard)))
                    helpers = [GUARD_SOURCE, HELPER_SOURCE]
                    notes.append("every redirect hop is validated by a response hook before it is followed")
            elif spec.kind == "aiohttp":
                allow = kws.get("allow_redirects")
                if allow is not None and _literal_false(allow[1]):
                    notes.append("the call does not follow redirects")
                elif redirects == "disable":
                    if allow is not None:
                        args2 = list(new_call.args)
                        args2[allow[0]] = args2[allow[0]].with_changes(value=cst.Name("False"))
                        new_call = new_call.with_changes(args=args2)
                    else:
                        new_call = new_call.with_changes(
                            args=append_keyword(new_call, "allow_redirects", cst.Name("False")))
                    notes.append("redirects are not followed (allow_redirects=False); a 3xx is returned as is")
                else:
                    raise NoSafeFix("aiohttp has no per-request redirect hook: the call follows redirects, so "
                                    "pass allow_redirects=False or use redirects='disable'", self.id)
            elif spec.kind == "httpx":
                if httpx_follows:          # redirects="disable"
                    args2 = list(new_call.args)
                    args2[follow[0]] = args2[follow[0]].with_changes(value=cst.Name("False"))
                    new_call = new_call.with_changes(args=args2)
                    notes.append("redirects are not followed (follow_redirects=False); a 3xx is returned as is")
                else:
                    notes.append("httpx does not follow redirects unless follow_redirects is set")

        pairs: List[Tuple[cst.CSTNode, cst.CSTNode]] = [(call, new_call)]
        for session in sessions:
            if session.ctor is None or any(old is session.ctor for old, _new in pairs):
                continue
            old, new, source, note = self._pin_session(parsed, session)
            pairs.append((old, new))
            helpers.append(source)
            notes.append(note)
        module = cstutil.replace_nodes(parsed.module, pairs)
        try:
            for source in dict.fromkeys(helpers):
                module = cstutil.add_module_function(module, source.replace("\n", parsed.module.default_newline))
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    @staticmethod
    def _pin_session(parsed: cstutil.ParsedSource, session: _Target
                     ) -> Tuple[cst.CSTNode, cst.CSTNode, str, str]:
        """``(constructor, its replacement, helper source, note)``: ``requests.Session()`` becomes ``_public_http()``
        (a pinned session, its headers still apply); a factory's session is wrapped by ``_public_session``."""
        ctor = session.ctor
        assert ctor is not None
        line = parsed.span(ctor).line
        if session.qname == "requests.Session":
            return (ctor, cst.parse_expression("%s()" % PINNED_NAME), PINNED_SOURCE,
                    "the session built at line %d is a pinned session (%s); its header updates still apply"
                    % (line, PINNED_NAME))
        return (ctor, cst.Call(func=cst.Name(PINNED_SESSION_NAME), args=[cst.Arg(value=ctor)]), PINNED_SESSION_SOURCE,
                "the %s session built at line %d is pinned by %s: its adapters, headers and cookies stay, every "
                "request and redirect hop goes to a checked public address" % (session.qname, line, PINNED_SESSION_NAME))

    def _policy(self, info: Dict[str, Any], params: Dict[str, Any], schemes: List[str], quote: str,
                encoding: str) -> Tuple[List[Tuple[str, str]], str]:
        mode: str = params["mode"]
        explicit: List[str] = list(params["allowed_hosts"])
        allow: Optional[AllowlistInfo] = info["allowlist"]
        policy: List[Tuple[str, str]] = []
        if explicit:
            if mode == "public-address":
                raise NoSafeFix("allowed_hosts and mode='public-address' contradict each other", self.id)
            for host in explicit:
                if not HOST_ENTRY_RE.match(host):
                    raise NoSafeFix("allowed_hosts entry %r is not a bare host name" % host, self.id)
                problem = param_policy.host_problem(host)
                if problem:
                    raise NoSafeFix("allowed_hosts entry refused: %s" % problem, self.id)
            hosts_expr = render_hosts([h.lower() for h in explicit], quote, encoding)
            note = "destination policy: host allowlist from the recipe (%d host(s))" % len(explicit)
            policy.append(("allowed_hosts", hosts_expr))
        elif mode != "public-address" and allow is not None:
            if allow.problem or allow.hosts is None or allow.name is None:
                raise NoSafeFix(allow.problem or "the host allowlist cannot be derived", self.id)
            note = "destination policy: host allowlist from the module constant %s" % allow.name
            policy.append(("allowed_hosts", allow.name))
        elif mode == "allowlist":
            raise NoSafeFix("no host allowlist is visible in the module and none was supplied (allowed_hosts)",
                            self.id)
        else:
            private = info["private"]
            if private:
                raise NoSafeFix("the function itself references the private destination %r: a public-address "
                                "policy would break its contract; supply allowed_hosts to state the intended "
                                "hosts" % private, self.id)
            if info["position"] == "fixed" and not info["target"].spec.host_only:
                raise NoSafeFix("the destination host is fixed by a literal", self.id)
            note = "destination policy: public addresses only (loopback/private/link-local/reserved refused)"
        if tuple(schemes) != DEFAULT_SCHEMES:
            policy.append(("schemes", "(" + ", ".join(cstutil.py_string_literal(s, quote, encoding)
                                                         for s in schemes) + ("," if len(schemes) == 1 else "") + ")"))
        return policy, note

    # ---------------------------------------------------------------------------------------
    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            new_parsed = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        problems: List[str] = []
        before = _unguarded_calls(ctx.parsed)
        after = _unguarded_calls(new_parsed)
        if after >= before:
            problems.append("the number of unguarded outbound calls did not decrease (%d -> %d)" % (before, after))
        if not any(cstutil.module_binds(new_parsed.module, name) for name in (HELPER_NAME, PINNED_NAME,
                                                                              PINNED_HTTPX_NAME, PINNED_SESSION_NAME)):
            problems.append("no destination policy helper (%s or %s) is defined in the module" % (
                HELPER_NAME, PINNED_NAME))
        return problems


OPERATOR = SsrfPolicyOperator()
