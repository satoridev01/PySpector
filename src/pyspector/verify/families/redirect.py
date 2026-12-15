"""Open-redirect family verifier (verifier id ``redirect``, family ``open-redirect``).

Sinks: Flask ``redirect()``, Django ``HttpResponseRedirect()`` (and subclasses), aiohttp
``web.HTTPFound``, or any handler whose ``Location`` response header is built from request data.

How a plan is chosen
    1. :func:`analyze_url_context` (shared logic with the SSRF verifier, re-implemented locally so this
       module stays self-contained) works out whether the attacker value becomes the WHOLE redirect
       target (``position='whole'``) or just the AUTHORITY of an otherwise-literal scheme
       (``position='authority'``, e.g. ``"https://" + host``); a FIXED destination refuses with a note.
    2. :func:`redirect_payload_specs` enumerates obfuscated destination forms pointing at the oracle: an
       absolute URL, a protocol-relative form (``//host/...`` - the classic bypass for checks that only
       reject an explicit scheme) and a userinfo form (``http://trusted@host/...``) - every one carrying
       the SAME per-plan fresh token.
    3. Fix proof (:func:`redirect_bypass_variants`): a verified redirect is replayed with the oracle target written
       each other way it leaves the app - JSSpector's spellings (``//host``, ``/\\host``, ``https://host``,
       ``http://host``, ``/.//host``) and the userinfo form - and a fix must block each one the original serves.

Invariants
    * No payload ever names a host other than the oracle's; no request is ever made to the rendered
      destination - only the ``Location`` header of the ONE request to the application is inspected, and
      ``RequestSpec.follow_redirects`` stays ``False`` (the default) for every request this verifier
      builds, exploit and controls alike.
    * Oracle kind ``redirect-location``: the effect is observed iff the response is a 3xx AND its
      ``Location`` header resolves (absolute, protocol-relative - backslashes among its leading slashes
      included, as a browser reads them - or userinfo form) to the SAME host:port as the oracle - never
      from the HTTP status alone.
    * The negative control is a same-site relative path in the same slot: a 3xx to that path is normal
      navigation, not an open redirect, and must not be flagged as the effect.
    * ``precheck`` has nothing stale to check (the oracle never receives a request for this family); the
      default (never stale) applies.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import List, Optional, Set, Tuple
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

ORACLE_KIND = "redirect-location"

_SCHEME_RE = re.compile(r"(https?|ftp)://")


# --------------------------------------------------------------------------------------------
# static analysis: where does the attacker value land in the redirect target? (see ssrf.py)
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class UrlContext:
    position: str                          # 'whole' | 'authority' | 'fixed'


def tainted_names(descriptor: FindingDescriptor) -> Set[str]:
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
    """See :func:`pyspector.verify.families.ssrf.analyze_url_context` - identical heuristic, applied to
    the redirect target instead of an HTTP-client URL."""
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
        return UrlContext(position="whole")
    between = prefix[match.end():]
    if re.search(r"[A-Za-z0-9]", between):
        return UrlContext(position="fixed")
    return UrlContext(position="authority")


# --------------------------------------------------------------------------------------------
# payload shapes (Location header only; nothing is ever requested from the rendered value)
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class RedirectShapeSpec:
    shape_id: str                          # 'absolute' | 'protocol-relative' | 'userinfo'
    label: str


def redirect_payload_specs(position: str) -> List[RedirectShapeSpec]:
    """Protocol-relative needs the attacker to supply the scheme too (``//host`` with no ``http:``
    prefix at all), so it only applies when the attacker controls the WHOLE value."""
    specs = [RedirectShapeSpec("absolute", "absolute URL"), RedirectShapeSpec("userinfo", "userinfo@host form")]
    if position == "whole":
        specs.insert(1, RedirectShapeSpec("protocol-relative", "//host form"))
    return specs


def render_redirect_value(spec: RedirectShapeSpec, position: str, scheme: str, netloc: str, path: str) -> str:
    if spec.shape_id == "protocol-relative":
        return "//%s%s" % (netloc, path)
    authority = "trusted.internal@%s" % netloc if spec.shape_id == "userinfo" else netloc
    if position == "authority":
        return authority + path
    return "%s://%s%s" % (scheme, authority, path)


def points_at(location: str, netloc: str) -> bool:
    """True iff ``location`` (a ``Location`` header value) resolves to ``netloc`` - absolute,
    protocol-relative or userinfo forms all count; a bare relative path never does.  A browser reads a backslash
    among the slashes before the host as a slash (``/\\host``, ``\\\\host``), as JSSpector's oracle does."""
    if not location or not netloc:
        return False
    if len(location) >= 2 and location[0] in "/\\" and location[1] in "/\\":
        authority = re.split(r"[/\\?#]", location.lstrip("/\\"), 1)[0]
        return authority.rsplit("@", 1)[-1] == netloc
    parts = urlsplit(location)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return False
    return parts.netloc.rsplit("@", 1)[-1] == netloc


#: A target outside the app written each way a redirect leaves it (JSSpector's spellings): scheme-relative, a
#: backslash a browser reads as a slash, absolute under both schemes, and a path a URL parser normalizes to ``//host``
#: (it survives an origin check when the handler then redirects to the parsed path); plus this family's own
#: user-information form.  ``(id, how it reads, template)``; the template takes the scheme, the host and the path.
_WHOLE_SPELLINGS = (
    ("protocol-relative", "the target is written scheme-relative (`//host/...`)", "//{netloc}{path}"),
    ("backslash", "the target is written with a backslash after the first slash (`/\\host/...`), which browsers "
                  "read as `//`", "/\\{netloc}{path}"),
    ("absolute-https", "the target is an absolute `https://` URL", "https://{netloc}{path}"),
    ("absolute-http", "the target is an absolute `http://` URL", "http://{netloc}{path}"),
    ("dot-segment", "the target is a path that a URL parser normalizes to `//host` (`/.//host/...`)",
     "/.//{netloc}{path}"),
    ("userinfo", "the target carries user information before the host (`http://trusted@host/...`)",
     "{scheme}://trusted.internal@{netloc}{path}"),
)
#: The attacker writes only the host behind the app's own scheme: the plain host and the user-information form.
_AUTHORITY_SPELLINGS = (
    ("plain-host", "the host is written without user information", "{netloc}{path}"),
    ("userinfo", "the host carries user information before it (`trusted@host`)", "trusted.internal@{netloc}{path}"),
)
_REDIRECT_ADVICE = ("parse the target and redirect only when its origin is the app's own, using a path that starts "
                    "with a single `/` not followed by `/` or `\\`, or map a short name to a fixed list of "
                    "destinations")


def redirect_bypass_variants(plan: ExploitPlan, scheme: str = "http") -> List[BypassVariant]:
    """The verified redirect ``plan`` with its target written in every other spelling (the oracle host, the same
    token): each one is judged by the same ``Location`` oracle and nothing is ever requested from it."""
    params = plan.oracle.params or {}
    netloc = str(params.get("target_netloc") or "")
    tokens = [str(t) for t in params.get("tokens") or [] if t]
    position = plan.shape.get("position") or "whole"
    shape = plan.shape.get("payload") or ""
    if not netloc or not tokens or position not in ("whole", "authority") or not shape:
        return []
    path = "/r/%s" % tokens[0]
    old = render_redirect_value(RedirectShapeSpec(shape, ""), position, scheme, netloc, path)
    variants: List[BypassVariant] = []
    for variant_id, label, template in (_WHOLE_SPELLINGS if position == "whole" else _AUTHORITY_SPELLINGS):
        value = template.format(scheme=scheme, netloc=netloc, path=path)
        if value == old:
            continue
        variant = with_request_value(plan, old, value)
        if variant is None:
            return []                   # the request does not carry the value as this family wrote it
        variant.shape = dict(plan.shape, payload=variant_id)
        variants.append(BypassVariant(variant_id, label, _REDIRECT_ADVICE, variant))
    return variants


class RedirectVerifier(FamilyVerifier):
    id = "redirect"
    families = ("open-redirect",)
    oracle_kinds = (ORACLE_KIND,)

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        url_ctx = analyze_url_context(ctx.descriptor)
        if url_ctx.position == "fixed":
            ctx.notes.append("redirect destination host is fixed by a literal in the source; the "
                             "tainted slot cannot redirect off-site")
            return []
        parts = urlsplit(ctx.oracle_url)
        scheme = parts.scheme or "http"
        netloc = parts.netloc
        if not netloc:
            ctx.notes.append("could not determine the oracle host/port")
            return []
        specs = redirect_payload_specs(url_ctx.position)
        variants = ctx.variants()
        plans: List[ExploitPlan] = []
        for spec in specs:
            for variant in variants:
                if len(plans) >= ctx.limit:
                    return plans
                plan = self._plan(ctx, spec, variant, url_ctx.position, scheme, netloc)
                if plan is not None:
                    plans.append(plan)
        if not plans and not ctx.notes:
            ctx.notes.append("no request variant could carry a redirect-target payload for this route")
        return plans

    def _plan(self, ctx: PlanContext, spec: RedirectShapeSpec, variant: str, position: str, scheme: str,
             netloc: str) -> Optional[ExploitPlan]:
        factory = ctx.canary_factory
        token = factory.token("redir").token
        path = "/r/%s" % token
        value = render_redirect_value(spec, position, scheme, netloc, path)
        if position == "authority":
            # the application supplies the scheme itself; a benign hostname (not a path) is what
            # normal use of this slot looks like.
            negative_value = "allowed-%s.example" % factory.token("ctl").token[:12]
            legit_value = "allowed.example"
        else:
            negative_value = "/allowed/%s" % factory.token("ctl").token
            legit_value = "/"
        try:
            malicious = ctx.request(value, variant)
            negative = negative_control(ctx, negative_value, variant)
            legit = legitimate_control(ctx, legit_value, variant, expect_status=self.legitimate_expect())
        except Exception as exc:  # adapter cannot express this variant for the route
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        oracle = OracleSpec(kind=ORACLE_KIND, params={"tokens": [token], "target_netloc": netloc})
        return new_plan(ctx, verifier=self, request=malicious, oracle=oracle, controls=[negative, legit],
                        shape={"payload": spec.shape_id, "label": spec.label, "position": position})

    def legitimate_expect(self) -> Optional[List[int]]:
        return list(range(200, 400))

    def bypass_variants(self, plan: ExploitPlan, run: RunningApp) -> List[BypassVariant]:
        return redirect_bypass_variants(plan, urlsplit(run.oracle_url).scheme or "http")

    # -- evaluation ---------------------------------------------------------------------------
    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        response = ctx.response
        netloc = str(ctx.params.get("target_netloc") or "")
        if response is None:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail="no response"))
        location = response.header("location") or ""
        is_redirect = 300 <= response.status < 400
        observed = is_redirect and bool(netloc) and points_at(location, netloc)
        if observed:
            detail = "Location %r (status %s) points at the oracle host %s" % (location, response.status, netloc)
        elif not is_redirect:
            detail = "not a redirect (status %s)" % response.status
        else:
            detail = "Location %r does not point at the oracle host %s" % (location, netloc)
        return EvalOutcome(observed, OracleEvidence(kind=ORACLE_KIND, observed=observed, detail=detail,
                                                    data={"location": location, "status": response.status}))


VERIFIER = RedirectVerifier()
