"""NoSQL operator-injection family verifier (verifier id ``nosql``, family ``nosql-injection``).

Sinks: the filter of a MongoDB collection call (pymongo, motor) built with request data - ``find_one``, ``find``,
``count_documents``, ``update_one/many``, ``delete_one/many``, ``replace_one``, ``find_one_and_update/delete/
replace`` - as run43-30d's repositories write them (``users.find_one({"email": email})``).

What is proven
    A request value reaches the database query as a query *operator* the attacker chose: the JSON body sends the
    field as ``{"$ne": <token>}`` instead of a string, and the probe records, at the finding's collection call,
    that the token's nearest key in the filter is ``$ne`` (``query-operator`` oracle).  The comparison the code
    meant (``username == value``) became ``username != token``, which matches every other document: a login
    finds a user without knowing a name or a password, a lookup lists other users' records.  The proof needs no
    existing data: the probe records the filter before the driver runs it.

Controls
    * ``negative``: the same field as a plain string carrying a fresh token; it reaches the same call but never as
      an operator.  An app that converts the value (``str(...)``, a typed model) turns the operator object into a
      string too, so it never verifies.
    * ``legitimate``: an ordinary string value, which must keep working (a 4xx "not found" counts).

Invariants
    * Only a JSON body can carry an operator object (query and form values are strings): other variants are not
      planned.
    * Only projects that use a MongoDB driver are planned (``static_refusal``): ``find`` is also ``str.find``.

Python 3.9 compatible.
"""
from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any, List, Optional

from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    legitimate_control,
    new_plan,
)
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleEvidence, OracleSpec, RequestSpec

ORACLE_KIND = "query-operator"
OPERATOR = "$ne"

#: MongoDB drivers and the libraries built on them, as dependencies name them
_MONGO_DRIVER = re.compile(r"(?im)^\s*[\"']?(pymongo|motor|flask[-_]pymongo|mongoengine|beanie|odmantic|mongomock)\b")
_DEPENDENCY_FILES = ("requirements.txt", "requirements.in", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile")
_MONGO_IMPORT = re.compile(r"^\s*(?:from|import)\s+(pymongo|motor|flask_pymongo|mongoengine|beanie|odmantic)\b", re.M)


def uses_mongo(project_root: Any) -> bool:
    """Whether the project declares or imports a MongoDB driver."""
    if project_root is None:
        return False
    root = Path(project_root)
    for name in _DEPENDENCY_FILES:
        for path in [root / name] + sorted(root.glob("*/" + name))[:20]:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")[:200000]
            except OSError:
                continue
            if _MONGO_DRIVER.search(text) or re.search(r"[\"'](pymongo|motor|mongoengine|beanie|odmantic)[\"'>=<~\[ ]",
                                                      text):
                return True
    for path in sorted(root.rglob("*.py"))[:400]:
        try:
            if _MONGO_IMPORT.search(path.read_text(encoding="utf-8", errors="replace")[:100000]):
                return True
        except OSError:
            continue
    return False


def with_operator(request: RequestSpec, token: str, operator: str = OPERATOR) -> Optional[RequestSpec]:
    """``request`` with the JSON leaf that is exactly ``token`` replaced by ``{operator: token}``; ``None`` when the
    body has no such leaf (the value is embedded in a larger string, or not in a JSON body)."""
    if request.json is None:
        return None
    replaced = [False]

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            return {k: walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        if node == token:
            replaced[0] = True
            return {operator: token}
        return node

    body = walk(copy.deepcopy(request.json))
    if not replaced[0]:
        return None
    out = RequestSpec.from_dict(request.to_dict())
    out.json = body
    return out


class NoSqlVerifier(FamilyVerifier):
    id = "nosql"
    families = ("nosql-injection",)
    oracle_kinds = (ORACLE_KIND,)

    def static_refusal(self, descriptor: FindingDescriptor, project_root: Path) -> Optional[str]:
        if not uses_mongo(project_root):
            return "the project uses no MongoDB driver, so the call is not a collection query"
        return None

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        factory = ctx.canary_factory
        plans: List[ExploitPlan] = []
        variants = ctx.variants()
        for variant in variants:
            if variant != "json" or len(plans) >= ctx.limit:
                continue
            token = factory.token("nosql").token
            control_token = factory.token("ctl").token
            try:
                carrier = ctx.request(token, variant)
                negative = ControlSpec(name="negative", kind="negative", request=ctx.request(control_token, variant))
                legit = legitimate_control(ctx, "test", variant, expect_status=list(range(200, 500)))
            except Exception as exc:  # the adapter cannot express this variant for the route
                ctx.notes.append("variant %r skipped: %s" % (variant, exc))
                continue
            malicious = with_operator(carrier, token)
            if malicious is None:
                ctx.notes.append("the request value is not a whole JSON field, so it cannot become an operator object")
                continue
            params = {"tokens": [token, control_token], "operator": OPERATOR,
                      "controls": {"negative": {"tokens": [control_token]}}}
            plans.append(new_plan(ctx, verifier=self, request=malicious, oracle=OracleSpec(kind=ORACLE_KIND,
                                                                                           params=params),
                                  controls=[negative, legit], shape={"payload": "operator-object",
                                                                      "operator": OPERATOR}))
        if not plans and not ctx.notes:
            ctx.notes.append("only a JSON body can carry a query operator object, and this route reads none "
                             "(variants: %s)" % ", ".join(variants))
        return plans

    def legitimate_expect(self) -> Optional[List[int]]:
        return list(range(200, 500))

    def explain(self, plan: ExploitPlan) -> Optional[str]:
        token = (plan.oracle.params.get("tokens") or ["?"])[0]
        return ("the JSON field sent as the object {%r: %r} instead of a string, so the query compares with %s "
                "(not equal) and matches every other document" % (OPERATOR, token, OPERATOR))

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        tokens = (ctx.control_params() if ctx.control is not None else ctx.params).get("tokens") or []
        token = tokens[0] if tokens else None
        sink_id = ctx.plan.sink.sink_id
        hit: Optional[dict] = None
        for event in ctx.events or []:
            if event.get("kind") == "sink" and event.get("sink_id") == sink_id and token \
                    and token in (event.get("operator_canaries") or []):
                hit = event
                break
        observed = hit is not None
        what = "the control's value" if ctx.control is not None else "the request's value"
        if observed:
            detail = "%s reached the collection call %s as the operator {%r: %r}" % (
                what, ctx.plan.sink.call, OPERATOR, token)
        else:
            detail = "%s did not reach the collection call as a query operator" % what
        return EvalOutcome(observed, OracleEvidence(kind=ORACLE_KIND, observed=observed, detail=detail,
                                                    data={"operator": OPERATOR, "token": token,
                                                          "call": ctx.plan.sink.call}))


VERIFIER = NoSqlVerifier()
