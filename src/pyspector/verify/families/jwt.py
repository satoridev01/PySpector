"""JWT forgery family verifier (verifier id ``jwt``, family ``jwt-forgery``).

Sinks: a request token decoded without verifying its signature, as run43-30d's repositories write it -
``jwt.decode(token, options={"verify_signature": False})`` (PyJWT) and ``jwt.get_unverified_claims(token)``
(python-jose) - found by JWT001 with the request source the scanner attaches to the decode call.

What is proven
    The app decodes a token signed with a key it cannot know into the attacker's claims: the request carries a token
    whose claims are the ones the code reads from the decoded payload (``payload["sub"]``, ``.get("role")``), the
    identities set to this plan's canary token, and whose signature segment is that token too.  The probe records
    the decode call receiving the token and - asked to observe the call's return value - returning claims that
    carry the token, and the app accepts the request (2xx) - the ``forged-claims`` oracle.  An app that verifies
    the signature raises instead, and returns nothing; one that reads the claims only to pick the key it then
    verifies with (``read_unverified(token)`` for the issuer and key id) decodes them but refuses
    the request, which is no forgery.

Controls
    * ``negative``: a value that is not a token, carrying a fresh token: it reaches the same decode call, which
      returns no claims, and the app must not accept it (2xx) as it accepted the forged token - one that answers
      any credential with an anonymous session (``authenticated: false``, HTTP 200, for the forged token and the
      control alike) gave the forged claims nothing.
    * ``legitimate``: a well-formed token with ordinary claims, which must keep working (4xx counts).

Invariants
    * The token is delivered where the app reads it (the finding's header, cookie or field, through the adapter's
      variants).  A header carries it with the ``Bearer `` prefix when the module strips one (a quoted ``"Bearer "``
      literal); a body field, query parameter or cookie carries the token alone - one app reads ``payload.id_token``
      from a JSON body, and the prefix its ``AccessTokenBearer`` class name drew made the forged token undecodable.
    * Only a decode call with verification off on the finding's line is planned (``static_refusal``).

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import re
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, List, Optional, Tuple

from pyspector._ast_encode import parse_source
from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families import _jwt
from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    new_plan,
    read_project_file,
)
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleEvidence, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.planning import sink_target_for

ORACLE_KIND = "forged-claims"
_DECODERS = ("decode", "get_unverified_claims")
#: a quoted ``Bearer`` the module strips from a header (``.replace("Bearer ", "")``, ``startswith("Bearer ")``,
#: ``BEARER_PREFIX = "Bearer "``); a class name such as ``AccessTokenBearer`` is none
_BEARER_LITERAL = re.compile(r"""["']Bearer\b""")


def bearer_prefix(source: Optional[str]) -> str:
    """``"Bearer "`` when ``source`` strips that prefix from a header it reads, else ``""``."""
    return "Bearer " if _BEARER_LITERAL.search(source or "") else ""


def in_header(spec: RequestSpec, value: str) -> bool:
    """Whether ``spec`` carries ``value`` in a header (where a bearer prefix belongs)."""
    return any(value in str(v) for v in (spec.headers or {}).values())


def decode_call(source: str, line: int) -> Optional[Tuple[ast.Call, Optional[str], Optional[ast.AST]]]:
    """``(call, payload variable, enclosing function)`` of the unverified decode call on ``line``: a ``*.decode(...)``
    whose ``options`` turn ``verify_signature`` off (or ``verify=False``), or ``*.get_unverified_claims(...)``."""
    try:
        tree = parse_source(source)
    except (SyntaxError, ValueError):
        return None
    functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or getattr(node, "lineno", None) != line:
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else (func.id if isinstance(func, ast.Name) else "")
        if name not in _DECODERS or not node.args:
            continue
        if name == "decode" and not _verification_off(node):
            continue
        target = None
        enclosing = None
        for fn in functions:
            if fn.lineno <= line <= getattr(fn, "end_lineno", fn.lineno):
                if enclosing is None or fn.lineno > enclosing.lineno:
                    enclosing = fn
        for stmt in ast.walk(enclosing or tree):
            if isinstance(stmt, ast.Assign) and stmt.value is node and len(stmt.targets) == 1 \
                    and isinstance(stmt.targets[0], ast.Name):
                target = stmt.targets[0].id
        return node, target, enclosing
    return None


def _verification_off(call: ast.Call) -> bool:
    for keyword in call.keywords:
        if keyword.arg == "verify" and isinstance(keyword.value, ast.Constant) and keyword.value.value is False:
            return True
        if keyword.arg == "options" and isinstance(keyword.value, ast.Dict):
            for key, value in zip(keyword.value.keys, keyword.value.values):
                if isinstance(key, ast.Constant) and key.value == "verify_signature" \
                        and isinstance(value, ast.Constant) and value.value is False:
                    return True
    return False


def _signature_segment(token: str) -> str:
    """``token`` as a base64url segment every decoder accepts: padded with ``A`` to a multiple of four characters, so
    no character carries unused bits (PyJWT refuses a segment whose last character has non-zero padding bits)."""
    return token + "A" * (-len(token) % 4)


class JwtVerifier(FamilyVerifier):
    id = "jwt"
    families = ("jwt-forgery",)
    oracle_kinds = (ORACLE_KIND,)

    def sink_targets(self, descriptor: FindingDescriptor) -> List[SinkTarget]:
        return [replace(sink_target_for(descriptor), observe_result=True)]

    def _call(self, descriptor: FindingDescriptor, project_root: Any):
        source = read_project_file(project_root, descriptor.file_path)
        if source is None:
            return None, None
        return source, decode_call(source, descriptor.line_number)

    def static_refusal(self, descriptor: FindingDescriptor, project_root: Path) -> Optional[str]:
        _source, found = self._call(descriptor, project_root)
        if found is None:
            return "no JWT decode call with signature verification off on this line"
        return None

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        source, found = self._call(ctx.descriptor, ctx.project_root)
        if found is None:
            ctx.notes.append("no JWT decode call with signature verification off on this line")
            return []
        _call, payload_var, function = found
        scope = ast.get_source_segment(source, function) if function is not None else source
        claim_names = _jwt.claims_read(scope or "", [payload_var] if payload_var else [])
        bearer = bearer_prefix(source)
        factory = ctx.canary_factory
        plans: List[ExploitPlan] = []
        for variant in ctx.variants():
            if len(plans) >= ctx.limit:
                break
            token = factory.token("jwt").token
            control_token = factory.token("ctl").token
            now = time.time()
            forged = _jwt.forge(_jwt.forged_claims(claim_names, token, now))
            forged = forged.rsplit(".", 1)[0] + "." + _signature_segment(token)
            ordinary = _jwt.forge(_jwt.forged_claims([], "test-user", now))
            try:
                malicious = ctx.request(forged, variant)
                prefix = bearer if in_header(malicious, forged) else ""
                if prefix:
                    malicious = ctx.request(prefix + forged, variant)
                negative = ControlSpec(name="negative", kind="negative", request=ctx.request(prefix + control_token,
                                                                                            variant))
                legit = ControlSpec(name="legitimate", kind="legitimate", request=ctx.request(prefix + ordinary,
                                                                                             variant),
                                    expect_status=list(range(200, 500)))
            except Exception as exc:  # the adapter cannot express this variant for the route
                ctx.notes.append("variant %r skipped: %s" % (variant, exc))
                continue
            params = {"tokens": [token, control_token], "claims": claim_names, "prefix": prefix,
                      "controls": {"negative": {"tokens": [control_token]}}}
            plans.append(new_plan(ctx, verifier=self, request=malicious,
                                  oracle=OracleSpec(kind=ORACLE_KIND, params=params), controls=[negative, legit],
                                  shape={"payload": "unsigned-claims", "delivery": variant}))
        if not plans and not ctx.notes:
            ctx.notes.append("no request variant could carry a token for this route")
        return plans

    def legitimate_expect(self) -> Optional[List[int]]:
        return list(range(200, 500))

    def explain(self, plan: ExploitPlan) -> Optional[str]:
        p = plan.oracle.params
        token = (p.get("tokens") or ["?"])[0]
        return ("a JWT signed with a random key the application cannot know, whose claims %s carry %r (identities) "
                "or admin values, and whose signature segment is that token"
                % (", ".join(p.get("claims") or ["sub"]), token))

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        tokens = (ctx.control_params() if ctx.control is not None else ctx.params).get("tokens") or []
        token = tokens[0] if tokens else None
        sink_id = ctx.plan.sink.sink_id
        returned = any(e.get("kind") == "sink-result" and e.get("sink_id") == sink_id and token
                       and token in (e.get("canaries") or []) for e in ctx.events or [])
        response = ctx.response
        status = response.status if response is not None else None
        what = "the control's value" if ctx.control is not None else "the forged token"
        accepted = status is not None and 200 <= status < 300
        if ctx.control is not None:
            # a value that is no token, accepted like the forged token: the acceptance owes nothing to the claims
            effect = returned or accepted
            if returned:
                detail = "%s was decoded by %s into claims carrying %s (status %s)" % (what, ctx.plan.sink.call,
                                                                                      token, status)
            elif accepted:
                detail = ("%s, which is no token, was accepted too (status %s): the app answers it as it answered "
                          "the forged token" % (what, status))
            else:
                detail = "%s was not decoded into claims and the app refused it (status %s)" % (what, status)
        else:
            # the forged claims must be accepted: an app that verifies the token after reading its claims unverified
            # (to pick the issuer's key) refuses it
            effect = returned and accepted
            if effect:
                detail = "%s was decoded by %s into claims carrying %s and the request accepted (status %s)" % (
                    what, ctx.plan.sink.call, token, status)
            elif returned:
                detail = ("%s was decoded by %s into claims carrying %s, but the app refused the request (status "
                          "%s): the claims did not grant it" % (what, ctx.plan.sink.call, token, status))
            else:
                detail = "%s was not decoded into claims (status %s)" % (what, status)
        return EvalOutcome(effect, OracleEvidence(kind=ORACLE_KIND, observed=effect, detail=detail,
                                                  data={"status": status, "token": token, "decoded": returned}))


VERIFIER = JwtVerifier()
