"""SSRF family verifier (verifier id ``ssrf``, family ``ssrf``).

Sinks: ``requests.get``/``post``/``request``, ``httpx.get``/``post``/``stream``/``request``/
``httpx.AsyncClient.get``/``post``, ``aiohttp.ClientSession.get``/``post``, ``urllib.request.urlopen`` -
any HTTP client call whose URL argument is attacker-controlled.

How a plan is chosen
    1. :func:`analyze_url_context` works out whether the attacker value becomes the WHOLE outbound URL
       (``position='whole'``: no literal scheme/host precedes it, or the finding's ``flow_shape`` is
       ``'direct'``), just the AUTHORITY of an otherwise-literal scheme (``position='authority'``: a
       literal ``http://``/``https://`` immediately precedes the tainted slot with nothing else before
       it, e.g. ``"http://" + host``), or a FIXED destination (``position='fixed'``: a literal hostname
       already sits between the scheme and the tainted slot, e.g. ``"http://api.example.com/" + path`` -
       the request can never be redirected through this slot, so :meth:`build_plans` refuses with a
       note instead of guessing).
    2. :func:`ssrf_payload_specs` turns the oracle's callback URL into a small, ordered set of value
       shapes: the plain callback authority, a userinfo (``user@host``) trick, and decimal/hex IPv4
       forms of the oracle host (only emitted when that host is a dotted IPv4 address) - each carrying
       the SAME per-plan fresh token, so any one of them reaching the oracle is sufficient proof.
    3. Fix proof (:func:`ssrf_bypass_variants`): a verified SSRF is replayed with the oracle written in every
       other spelling - the shapes above, and JSSpector's two controls: the oracle's own private address written
       as an IP literal (with its decimal/hex forms) and a public-looking name the sandbox's DNS resolves to the
       oracle (DNS rebinding, Docker only) - and a fix must block each one the original tree follows.

Invariants
    * The only side effect of any payload is one harmless HTTP GET the sandboxed application itself
      makes to the oracle listener (already reachable from the sandbox by design, on the same network
      the engine uses for every verification run); nothing else is requested, no destructive verb is
      used, no payload ever names a host other than the oracle's (its private address and its rebinding
      name are the oracle's too).
    * Oracle kind ``http-callback``: the effect is observed iff the oracle recorded a hit carrying this
      plan's token at or after the request was sent - never from the HTTP status of the request to the
      application alone.  The negative/legitimate controls request the oracle's own ``/healthz`` base
      (loopback, always reachable, never recorded as a hit).  The oracle also serves protocol-shaped
      responses below that base for clients which append fixed upstream paths, so normal-use controls can
      succeed without the payload leaving the sandbox network or producing a false oracle hit.
    * ``precheck`` refuses an attempt whose token already has a recorded hit before the request is sent
      (stale evidence never counts).

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Any, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families.base import (
    BypassVariant,
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    legitimate_control,
    negative_control,
    new_plan,
    with_request_value,
)
from pyspector.verify.models import ExploitPlan, OracleEvidence, OracleSpec
from pyspector.verify.sandbox.base import RunningApp

ORACLE_KIND = "http-callback"

_SCHEME_RE = re.compile(r"(https?|ftp)://")


# --------------------------------------------------------------------------------------------
# static analysis: where does the attacker value land in the outbound URL?
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class UrlContext:
    position: str                          # 'whole' | 'authority' | 'fixed'
    source: str = "fallback"               # 'expression' | 'fallback'


def tainted_names(descriptor: FindingDescriptor) -> Set[str]:
    """Identifiers the descriptor says carry the attacker value."""
    names: Set[str] = set()
    src = descriptor.source
    if src is not None and src.name:
        names.add(src.name)
    for step in descriptor.trace:
        text = (step.expression or "").strip()
        if step.kind in ("param", "assign", "call-arg") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", text):
            names.add(text)
    for spec in descriptor.required_inputs:
        if spec.role == "tainted" and spec.name:
            names.add(spec.name)
    return names


def _parts(node: ast.AST, tainted: Set[str]) -> List[Tuple[bool, str, bool]]:
    """``[(is_literal, text, is_tainted), ...]`` for a simple string-building expression (concatenation
    and f-strings only; anything else - percent-format, ``.format``, calls, subscripts - is one opaque
    dynamic part, tagged tainted if a tainted name occurs anywhere inside it)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [(True, node.value, False)]
    if isinstance(node, ast.JoinedStr):
        out: List[Tuple[bool, str, bool]] = []
        for value in node.values:
            if isinstance(value, ast.Constant):
                out.append((True, str(value.value), False))
            elif isinstance(value, ast.FormattedValue):
                out.extend(_parts(value.value, tainted))
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _parts(node.left, tainted) + _parts(node.right, tainted)
    is_tainted = any(isinstance(n, ast.Name) and n.id in tainted for n in ast.walk(node))
    return [(False, "?", is_tainted)]


def analyze_url_context(descriptor: FindingDescriptor) -> UrlContext:
    """Static analysis of the outbound-URL expression around the tainted slot (see module docstring).

    Uses only ``descriptor.sink.argument.expression`` (the source text of the dangerous argument; no
    project file read, unlike the command-injection verifier - the expression text is usually enough
    to tell a fixed scheme-only prefix from a fixed hostname).  Permissive by default (``'whole'``) so
    an expression this heuristic cannot parse is still attempted; only a literal hostname demonstrably
    sitting between a literal scheme and the tainted slot refuses the plan.
    """
    if descriptor.flow_shape == "direct":
        return UrlContext(position="whole")
    expr = (descriptor.sink.argument.expression or "").strip()
    if not expr:
        return UrlContext(position="whole")
    try:
        node = ast.parse(expr, mode="eval").body
    except (SyntaxError, ValueError):
        return UrlContext(position="whole")
    tainted = tainted_names(descriptor)
    parts = _parts(node, tainted)
    dyn = [i for i, p in enumerate(parts) if not p[0]]
    if not dyn:
        return UrlContext(position="whole")
    tainted_idx = [i for i in dyn if parts[i][2]]
    idx = tainted_idx[0] if tainted_idx else dyn[-1]
    prefix = "".join(text for is_lit, text, _ in parts[:idx] if is_lit)
    match = _SCHEME_RE.search(prefix)
    if not match:
        return UrlContext(position="whole", source="expression")
    between = prefix[match.end():]
    if re.search(r"[A-Za-z0-9]", between):
        return UrlContext(position="fixed", source="expression")
    return UrlContext(position="authority", source="expression")


# --------------------------------------------------------------------------------------------
# payload shapes (one harmless GET to the oracle)
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class UrlShapeSpec:
    shape_id: str                          # 'plain' | 'userinfo' | 'decimal-ip' | 'hex-ip'
    label: str


def _ipv4_int(host: str) -> Optional[int]:
    parts = host.split(".")
    if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return None
    a, b, c, d = (int(p) for p in parts)
    return (a << 24) | (b << 16) | (c << 8) | d


def ssrf_payload_specs(oracle_host: str) -> List[UrlShapeSpec]:
    """Ordered value shapes; decimal/hex forms only when ``oracle_host`` is a dotted IPv4 address
    (they are host encodings of that same address, never used to reach anything else)."""
    specs = [UrlShapeSpec("plain", "plain"), UrlShapeSpec("userinfo", "userinfo@host")]
    if _ipv4_int(oracle_host) is not None:
        specs.append(UrlShapeSpec("decimal-ip", "decimal IPv4"))
        specs.append(UrlShapeSpec("hex-ip", "hex IPv4"))
    return specs


def render_url_value(spec: UrlShapeSpec, position: str, scheme: str, host: str, port: int, path: str) -> str:
    """The attacker value for one shape.  With ``position == 'authority'`` the scheme is left out (the
    application's own literal prefix supplies it); ``'whole'`` renders a complete absolute URL."""
    ipn = _ipv4_int(host)
    if spec.shape_id == "decimal-ip" and ipn is not None:
        authority = "%d:%d" % (ipn, port)
    elif spec.shape_id == "hex-ip" and ipn is not None:
        authority = "%s:%d" % (hex(ipn), port)
    elif spec.shape_id == "userinfo":
        authority = "trusted.internal@%s:%d" % (host, port)
    else:
        authority = "%s:%d" % (host, port)
    if position == "authority":
        return authority + path
    return "%s://%s%s" % (scheme, authority, path)


def _hit_ts(hit: dict) -> float:
    try:
        return float(hit.get("ts") or 0.0)
    except (TypeError, ValueError):
        return 0.0


# --------------------------------------------------------------------------------------------
# bypass variants (the fix proof)
# --------------------------------------------------------------------------------------------

_ADDRESS_ADVICE = ("resolve the host and refuse it when any address it resolves to is loopback, private, link-local "
                   "or reserved (a resolver also decodes decimal and hexadecimal IPv4 spellings), instead of matching "
                   "how the host is written")
#: ``(id, how it reads, what a fix that stops every spelling does)`` of each spelling of the oracle's own host.
_HOST_SPELLINGS = {
    "plain": ("plain-host", "the destination host is written plainly", _ADDRESS_ADVICE),
    "userinfo": ("userinfo", "the URL carries user information before the host (`trusted@host`)",
                 "parse the URL and judge the host after `@`, or refuse URLs that carry user information"),
    "decimal-ip": ("decimal-ip", "the destination address is written as one decimal number", _ADDRESS_ADVICE),
    "hex-ip": ("hex-ip", "the destination address is written as one hexadecimal number", _ADDRESS_ADVICE),
}
#: JSSpector's control for a repair that blocks one name rather than private destinations, and this family's own
#: decimal/hexadecimal spellings of that same address.
_PRIVATE_SPELLINGS = {
    "plain": ("private-ip-literal", "the destination is a private IP address written as a literal host",
              "reject private, loopback, link-local and reserved literals and internal host names, not one specific "
              "name"),
    "decimal-ip": ("private-ip-decimal", "the destination is a private IP address written as one decimal number",
                   _ADDRESS_ADVICE),
    "hex-ip": ("private-ip-hex", "the destination is a private IP address written as one hexadecimal number",
               _ADDRESS_ADVICE),
}
_REBINDING = ("rebinding-hostname", "the destination is a public-looking host name that resolves to a private address",
              "resolve the name, refuse it when any address it resolves to is loopback, private, link-local or "
              "reserved, and connect to the address that was checked, instead of judging how the name is written")


def oracle_address(run: Any) -> Optional[str]:
    """The oracle's own IPv4 address on the sandbox network, when the runtime reports one (Docker)."""
    lookup = getattr(run, "oracle_address", None)
    try:
        address = lookup() if callable(lookup) else None
    except Exception:  # noqa: BLE001 - without the address there is no literal to try
        return None
    return str(address) if address and _ipv4_int(str(address)) is not None else None


def ssrf_bypass_variants(plan: ExploitPlan, oracle_url: str, address: Optional[str] = None,
                         rebinding_host: Optional[str] = None) -> List[BypassVariant]:
    """The verified SSRF ``plan`` with its destination written in every other spelling: this family's own spellings of
    the oracle host (user information, decimal and hexadecimal IPv4), the oracle's private ``address`` written as an IP
    literal and in those same encodings, and ``rebinding_host``, a public-looking name the sandbox's DNS resolves to the
    oracle (both JSSpector's).  Every spelling carries the same token path, so the same callback oracle judges it, and
    names nothing but the oracle."""
    params = plan.oracle.params or {}
    tokens = [str(t) for t in params.get("tokens") or [] if t]
    oracle = urlsplit(str(params.get("oracle_url") or oracle_url))
    position = plan.shape.get("position") or "whole"
    shape = plan.shape.get("payload") or "plain"
    host = oracle.hostname or ""
    if not tokens or not host or position not in ("whole", "authority"):
        return []
    scheme = oracle.scheme or "http"
    try:
        port = oracle.port or (443 if scheme == "https" else 80)
    except ValueError:
        return []
    path = "/cb/%s" % tokens[0]
    old = render_url_value(UrlShapeSpec(shape, ""), position, scheme, host, port, path)
    spellings: List[Tuple[Tuple[str, str, str], str]] = []
    for spec in ssrf_payload_specs(host):
        spellings.append((_HOST_SPELLINGS[spec.shape_id], render_url_value(spec, position, scheme, host, port, path)))
    if address and address != host:
        for spec in ssrf_payload_specs(address):
            if spec.shape_id in _PRIVATE_SPELLINGS:
                spellings.append((_PRIVATE_SPELLINGS[spec.shape_id],
                                  render_url_value(spec, position, scheme, address, port, path)))
    if rebinding_host and rebinding_host != host:
        spellings.append((_REBINDING, render_url_value(UrlShapeSpec("plain", "plain"), position, scheme,
                                                       rebinding_host, port, path)))
    variants: List[BypassVariant] = []
    seen = {old}
    for (variant_id, label, advice), value in spellings:
        if value in seen:
            continue
        seen.add(value)
        variant = with_request_value(plan, old, value)
        if variant is None:
            return []                   # the request does not carry the value as this family wrote it
        variant.shape = dict(plan.shape, payload=variant_id)
        variants.append(BypassVariant(variant_id, label, advice, variant))
    return variants


# --------------------------------------------------------------------------------------------
# the verifier
# --------------------------------------------------------------------------------------------

class SsrfVerifier(FamilyVerifier):
    id = "ssrf"
    families = ("ssrf",)
    oracle_kinds = (ORACLE_KIND,)

    def _benign_value(self, ctx: PlanContext, position: str) -> str:
        """``.../healthz`` on the oracle: reachable, protocol-compatible and never recorded as a hit."""
        parts = urlsplit(ctx.oracle_url)
        if position == "authority":
            return "%s/healthz" % parts.netloc
        return "%s://%s/healthz" % (parts.scheme or "http", parts.netloc)

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        url_ctx = analyze_url_context(ctx.descriptor)
        if url_ctx.position == "fixed":
            ctx.notes.append("outbound destination host is fixed by a literal in the source; the "
                             "tainted slot cannot redirect the request")
            return []
        parts = urlsplit(ctx.oracle_url)
        scheme = parts.scheme or "http"
        host = parts.hostname or "127.0.0.1"
        port = parts.port or (443 if scheme == "https" else 80)
        specs = ssrf_payload_specs(host)
        variants = ctx.variants()
        benign = self._benign_value(ctx, url_ctx.position)
        plans: List[ExploitPlan] = []
        for spec in specs:
            for variant in variants:
                if len(plans) >= ctx.limit:
                    return plans
                plan = self._plan(ctx, spec, variant, url_ctx.position, scheme, host, port, benign)
                if plan is not None:
                    plans.append(plan)
        if not plans and not ctx.notes:
            ctx.notes.append("no request variant could carry an outbound-URL payload for this route")
        return plans

    def _plan(self, ctx: PlanContext, spec: UrlShapeSpec, variant: str, position: str, scheme: str,
             host: str, port: int, benign: str) -> Optional[ExploitPlan]:
        factory = ctx.canary_factory
        token = factory.token("ssrf").token
        path = "/cb/%s" % token
        value = render_url_value(spec, position, scheme, host, port, path)
        try:
            malicious = ctx.request(value, variant)
            negative = negative_control(ctx, benign, variant)
            legit = legitimate_control(ctx, benign, variant, expect_status=self.legitimate_expect())
            # offline, the only destination the app can reach is the internal oracle: a correct destination policy
            # refuses it, so a fix is not held to preserving this control's answer (the reviewer judges the normal
            # use of public destinations from the source)
            legit.preserve = False
        except Exception as exc:  # adapter cannot express this variant for the route
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        oracle = OracleSpec(kind=ORACLE_KIND, params={
            "tokens": [token], "oracle_url": ctx.oracle_url, "controls": {"negative": {"tokens": []}},
        })
        return new_plan(ctx, verifier=self, request=malicious, oracle=oracle, controls=[negative, legit],
                        shape={"payload": spec.shape_id, "label": spec.label, "position": position})

    def legitimate_expect(self) -> Optional[List[int]]:
        return None

    def bypass_variants(self, plan: ExploitPlan, run: RunningApp) -> List[BypassVariant]:
        rebinding = getattr(run, "rebinding_host", None)
        return ssrf_bypass_variants(plan, run.oracle_url, oracle_address(run),
                                    rebinding if isinstance(rebinding, str) and rebinding else None)

    # -- evaluation ---------------------------------------------------------------------------
    def precheck(self, ctx: EvalContext) -> Optional[str]:
        token = (ctx.params.get("tokens") or [None])[0]
        if token and ctx.run.oracle_hits(token):
            return "oracle already recorded a hit for token %r before this attempt" % token
        return None

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        if ctx.control is not None:
            # The negative control (benign URL in the same slot) must not make the app contact the oracle at
            # all: ANY callback that arrives during the control window counts, not only a recorded token.
            start = ctx.request_ts or 0.0
            stray = [h for h in ctx.run.oracle_hits() if _hit_ts(h) >= start]
            observed = bool(stray)
            detail = ("oracle received %d callback(s) during the negative control" % len(stray) if observed
                      else "oracle received no callback during the negative control")
            return EvalOutcome(observed, OracleEvidence(kind=ORACLE_KIND, observed=observed, detail=detail,
                                                        data={"hits": len(stray)}))
        params = ctx.params
        tokens = [str(t) for t in (params.get("tokens") or [])]
        if not tokens:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False,
                                                      detail="no token recorded for this request"))
        token = tokens[0]
        hits = ctx.run.oracle_hits(token)
        after = (ctx.request_ts or 0.0) - 0.5
        recent = [h for h in hits if _hit_ts(h) >= after]
        observed = bool(recent)
        detail = ("oracle received %d callback(s) carrying token %s" % (len(recent), token) if observed
                  else "oracle received no callback carrying token %s" % token)
        return EvalOutcome(observed, OracleEvidence(kind=ORACLE_KIND, observed=observed, detail=detail,
                                                    data={"hits": len(recent)}))


VERIFIER = SsrfVerifier()
