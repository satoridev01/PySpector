"""Cross-origin access family verifier (verifier id ``cors``, family ``cross-origin-access``; rule ``CORS001``).

Sink: request data - the request's ``Origin`` - written into the ``Access-Control-Allow-Origin`` response header
(``response.headers["Access-Control-Allow-Origin"] = origin``), the Python form of JSSpector's
``res.setHeader('Access-Control-Allow-Origin', req.headers.origin)``.  With ``Access-Control-Allow-Credentials:
true`` beside it, a page on any site reads the responses with the user's cookies.

What is proven (oracle ``credentialed-cors``, as JSSpector's ``CrossOriginCredentialed`` signal)
    A request from a per-run foreign origin (``Origin: http://<token>.pys-foreign.invalid``, a host no resolver
    answers) is answered with ``Access-Control-Allow-Origin`` equal to that origin and
    ``Access-Control-Allow-Credentials: true``; the probe sees the origin reach the planned header assignment.  The
    other spellings JSSpector sends follow as plans of their own: a name that only starts like a trusted one
    (``http://localhost.<token>...``, which an ``origin.startswith("http://localhost")`` check lets through) and the
    HTTPS spelling.  JSSpector's ``null`` origin carries no token, so the probe could not bind it to this request:
    it is not planned.

Controls
    * ``negative``: the same request without an ``Origin`` header: the response must not grant the plan's origin
      (the grant comes from the request, not from a configured value);
    * ``legitimate``: the same request from the application's own origin (``http://localhost``), which a fix must
      keep answering.

Invariants
    * Nothing leaves the sandbox: the origin is only a header value, no request is made to it, and the oracle only
      reads the response headers of the one request.
    * The ``Origin`` header carries the payload whatever the code reads it as (``request.headers.get("Origin")``,
      ``request.environ["HTTP_ORIGIN"]``, ``request.META["HTTP_ORIGIN"]``): the browser sends it under that name.

Python 3.9 compatible.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from pyspector.verify.families.base import EvalContext, EvalOutcome, FamilyVerifier, PlanContext, new_plan
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleEvidence, OracleSpec, RequestSpec

ORACLE_KIND = "credentialed-cors"
#: the reserved ``.invalid`` domain (RFC 6761): no resolver answers it, so the origin names no real site
FOREIGN_DOMAIN = "pys-foreign.invalid"
#: the application's own origin as a same-origin page of it sends it (JSSpector's benign value)
OWN_ORIGIN = "http://localhost"
#: ``(shape id, label, template)``: the origins JSSpector sends, each carrying the plan's token
SPELLINGS = (
    ("foreign-origin", "a per-run foreign origin", "http://{host}"),
    ("trusted-prefix", "a name that only starts like a trusted one", "http://localhost.{host}"),
    ("https-origin", "the HTTPS spelling of the foreign origin", "https://{host}"),
)
#: a placeholder the adapter puts where the request reads the origin, replaced by the ``Origin`` header
_PLACEHOLDER = "pyspector-origin"


def foreign_host(token: str) -> str:
    """The per-run foreign host of ``token`` (``<token>.pys-foreign.invalid``)."""
    return "%s.%s" % (token, FOREIGN_DOMAIN)


def header_value(headers: Any, name: str) -> Optional[str]:
    """The value of response header ``name`` (case-insensitive) from a ``{name: value}`` mapping; repeated headers
    are joined by ``", "`` as :class:`~pyspector.verify.sandbox.base.HttpResult` joins them."""
    wanted = name.lower()
    for key, value in (headers or {}).items():
        if str(key).lower() == wanted:
            return str(value)
    return None


def grants_with_credentials(headers: Any, origin: str) -> bool:
    """Whether response ``headers`` grant exactly ``origin`` together with credentials: ``Access-Control-Allow-Origin``
    equal to it (one value, compared without regard to case) and ``Access-Control-Allow-Credentials: true``."""
    granted = header_value(headers, "access-control-allow-origin")
    credentials = header_value(headers, "access-control-allow-credentials")
    return (granted is not None and bool(origin) and granted.strip().lower() == origin.strip().lower()
            and credentials is not None and credentials.strip().lower() == "true")


def with_origin(request: RequestSpec, origin: Optional[str], placeholder: str = _PLACEHOLDER) -> RequestSpec:
    """``request`` sent from ``origin`` (no ``Origin`` header when ``None``): the header the adapter filled with the
    placeholder, and any ``Origin`` it carried, are replaced."""
    out = RequestSpec.from_dict(request.to_dict())
    out.headers = {k: v for k, v in out.headers.items() if v != placeholder and k.lower() != "origin"}
    if origin is not None:
        out.headers["Origin"] = origin
    return out


class CorsVerifier(FamilyVerifier):
    id = "cors"
    families = ("cross-origin-access",)
    oracle_kinds = (ORACLE_KIND,)

    def _carrier(self, ctx: PlanContext) -> Optional[RequestSpec]:
        """The route's request with the placeholder in the header the code reads the origin from: the ``Origin``
        header replaces it afterwards.  A route whose request carries no header (a recipe's forced variant) is not
        planned: the origin is a header whatever else the request carries."""
        try:
            request = ctx.request(_PLACEHOLDER, ctx.recipe.variant or "header")
        except Exception as exc:  # the adapter cannot express a header for this route
            ctx.notes.append("variant 'header' skipped: %s" % exc)
            return None
        if _PLACEHOLDER not in request.headers.values():
            ctx.notes.append("the request carries no header where the origin is read")
            return None
        return request

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        carrier = self._carrier(ctx)
        if carrier is None:
            if not ctx.notes:
                ctx.notes.append("no request could be built for this route")
            return []
        plans: List[ExploitPlan] = []
        for shape_id, label, template in SPELLINGS:
            if len(plans) >= ctx.limit:
                break
            token = ctx.canary_factory.token("cors").token
            origin = template.format(host=foreign_host(token))
            malicious = with_origin(carrier, origin)
            negative = ControlSpec(name="negative", kind="negative", request=with_origin(carrier, None))
            legitimate = ControlSpec(name="legitimate", kind="legitimate", request=with_origin(carrier, OWN_ORIGIN))
            params: Dict[str, Any] = {"tokens": [token], "origin": origin,
                                      "controls": {"negative": {"origin": origin}}}
            plans.append(new_plan(ctx, verifier=self, request=malicious,
                                  oracle=OracleSpec(kind=ORACLE_KIND, params=params),
                                  controls=[negative, legitimate],
                                  shape={"payload": shape_id, "label": label, "variant": "header"}))
        return plans

    def explain(self, plan: ExploitPlan) -> Optional[str]:
        return ("a request from %s (Origin: %s), the site of a page the signed-in user visits"
                % (plan.shape.get("label") or "a foreign origin", plan.oracle.params.get("origin", "")))

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        response = ctx.response
        if ctx.control is not None and ctx.control.kind != "negative":
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False,
                                                     detail="legitimate controls are not oracle-evaluated"))
        params = ctx.control_params() if ctx.control is not None else ctx.params
        origin = str(params.get("origin") or "")
        if response is None or not response.ok:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail="no response"))
        granted = header_value(response.headers, "access-control-allow-origin")
        credentials = header_value(response.headers, "access-control-allow-credentials")
        observed = grants_with_credentials(response.headers, origin)
        data = {"origin": origin, "allow_origin": granted, "allow_credentials": credentials,
                "status": response.status}
        shown_origin = "Access-Control-Allow-Origin: %s" % granted if granted is not None else \
            "no Access-Control-Allow-Origin"
        if ctx.control is not None:
            detail = ("the request without an Origin was granted %s with credentials" % origin if observed else
                      "the request without an Origin was not granted %s (%s)" % (origin, shown_origin))
        elif observed:
            detail = ("the request from the per-run origin %s was answered with Access-Control-Allow-Origin: %s and "
                      "Access-Control-Allow-Credentials: %s: a page on that site reads this response with the "
                      "user's cookies" % (origin, granted, credentials))
        elif granted is not None and granted.strip().lower() == origin.lower():
            detail = "the origin %s was granted, but without Access-Control-Allow-Credentials: true (%s)" % (
                origin, "Access-Control-Allow-Credentials: %s" % credentials if credentials is not None else
                "no Access-Control-Allow-Credentials")
        else:
            detail = "the origin %s was not granted (%s)" % (origin, shown_origin)
        return EvalOutcome(observed, OracleEvidence(kind=ORACLE_KIND, observed=observed, detail=detail, data=data))


VERIFIER = CorsVerifier()
