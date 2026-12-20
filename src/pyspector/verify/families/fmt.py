"""Unsafe-format family verifier (verifier id ``fmt``, family ``unsafe-format``).

Sinks (rules FORMAT864, REPLACE879, TRANSLATE912):

* ``str.format`` / ``str.format_map`` / ``string.Formatter().format`` whose FORMAT STRING is attacker
  controlled (``vulnerable_receiver``): the attacker can read attributes of every object the application
  passes in (``{user.__class__.__init__.__globals__[...]}``).
* ``str.replace`` whose REPLACEMENT (argument 1) is attacker controlled: this is only a vulnerability when
  the resulting text is later used as a template.  The verifier plans only when the same handler passes the
  ``replace`` result on to a ``.format`` / ``.format_map`` call or a template-from-string renderer (the
  second-order shape); the exploit then goes through that consumer.
* ``str.replace`` SEARCH string (argument 0) and ``str.translate`` tables are refused: the attacker value is a
  pattern/table that has to match application text the verifier cannot know, and a canary token cannot be
  both the pattern and part of the matched text - there is no deterministic, binding oracle, so no plan is
  built (recorded in ``ctx.notes``) rather than guessing.

How a plan is chosen
    1. The sink call is located statically (:func:`~pyspector.verify.families.code.locate_site`); the objects
       the application puts in scope are read from the call: positional arguments (field ``0``), keyword
       arguments (field ``name``) and the keys of a ``format_map`` dict literal.  Templates that mix
       automatic ``{}`` numbering with our explicit field are refused.
    2. The payload is ``TOKEN{REF.__class__.__name__:*^W}``: it reads the ``__class__.__name__`` attribute of
       an object in scope (``REF`` = ``0`` or a keyword) and centres it in a field of exactly ``W``
       characters filled with ``*`` (``W`` is a per-run width derived from the token).  The rendered text
       ``TOKEN`` + a ``W``-character ``*``-padded identifier can only come from evaluating the format string;
       the unevaluated payload, an error page echoing it, or a template that escaped the braces never has
       that layout.  Nothing beyond the class NAME of an object the application already passes is read.
       For the second-order ``replace`` + Jinja2 consumer the payload is ``TOKEN{{A*B}}`` with fresh operands.

Invariants
    * Harmless: reads one class name / multiplies two integers; nothing is written, executed or sent.
    * Oracle kind ``response-contains``.  Per-run values (token, width, operands) come from
      ``ctx.canary_factory``; the token is the first entry of ``oracle.params['tokens']`` and is carried by
      the dangerous argument (the format string / the replacement), which binds the probe observation to THIS
      request.  Widths and operands are plain integers (``rebind_plan`` leaves them), the expected layout is
      recomputed from the possibly re-minted token in ``evaluate``.
    * The negative control sends the same field with its braces DOUBLED (``{{...}}``): a correct format call
      renders the literal single-brace text, so the layout must be absent.  The legitimate control is plain
      text.
    * ``evaluate`` needs the layout AND (exploit only) ``matched_planned_sink`` + ``carries_canary`` for this
      request; HTTP statuses are never evidence.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import re
import string
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    legitimate_control,
    negative_control,
    new_plan,
)
from pyspector.verify.families.code import SinkSite, call_name, locate_site, result_text, sink_bound
from pyspector.verify.models import ExploitPlan, OracleEvidence, OracleSpec

ORACLE_KIND = "response-contains"
LEGIT_TEXT = "hello"
FILL = "*"
_MIN_WIDTH = 31
_WIDTH_SPAN = 40
_TEMPLATE_RENDERERS = ("render_template_string", "from_string")


def layout_width(token: str) -> int:
    """Per-run field width derived from the token (31..70)."""
    try:
        return _MIN_WIDTH + int(token[3:5], 16) % _WIDTH_SPAN
    except ValueError:
        return _MIN_WIDTH + 7


def format_payload(token: str, ref: str, width: int) -> str:
    """``TOKEN{REF.__class__.__name__:*^W}``."""
    return "%s{%s.__class__.__name__:%s^%d}" % (token, ref, FILL, width)


def escaped_payload(token: str, ref: str, width: int) -> str:
    """The same field with doubled braces: renders as literal text under a correct format call."""
    return "%s{{%s.__class__.__name__:%s^%d}}" % (token, ref, FILL, width)


def expected_layout(text: str, token: str, width: int) -> Optional[str]:
    """The identifier found right after ``token`` laid out exactly like ``format(name, '*^W')``
    (``None`` when no occurrence has that layout)."""
    start = 0
    while True:
        pos = text.find(token, start)
        if pos < 0:
            return None
        start = pos + 1
        seg = text[pos + len(token):pos + len(token) + width]
        if len(seg) != width:
            continue
        m = re.fullmatch(r"(\*+)([A-Za-z_][A-Za-z0-9_]*)(\*+)", seg)
        if m is None:
            continue
        left, name, right = len(m.group(1)), m.group(2), len(m.group(3))
        pad = width - len(name)
        if left == pad // 2 and right == pad - pad // 2:
            return name


# --------------------------------------------------------------------------------------------
# static analysis of the format call / consumer
# --------------------------------------------------------------------------------------------

def fmt_sink_kind(call: str) -> str:
    last = re.sub(r"\s+", "", call or "").rsplit(".", 1)[-1]
    if last in ("format", "format_map", "vformat"):
        return "format"
    if last == "replace":
        return "replace"
    if last == "translate":
        return "translate"
    return "unknown"


def _dict_keys(node: Optional[ast.AST], func: Optional[ast.AST]) -> List[str]:
    """String keys of a dict literal / ``dict(a=...)`` (resolving one Name assignment inside ``func``)."""
    if node is None:
        return []
    if isinstance(node, ast.Name) and func is not None:
        for stmt in ast.walk(func):
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name) \
                    and stmt.targets[0].id == node.id:
                return _dict_keys(stmt.value, None)
        return []
    if isinstance(node, ast.Dict):
        return [k.value for k in node.keys
                if isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value.isidentifier()]
    if isinstance(node, ast.Call) and call_name(node) == "dict":
        return [k.arg for k in node.keywords if k.arg]
    return []


def format_refs(call: ast.Call, func: Optional[ast.AST], template_is_arg0: bool = False) -> List[str]:
    """Field references that name an object the call puts in scope: ``'0'`` for a positional argument and
    keyword names (``format_map`` dict keys), at most one of each kind (bounds the attempts)."""
    name = call_name(call)
    refs: List[str] = []
    if name == "format_map":
        keys = _dict_keys(call.args[0] if call.args else None, func)
        return keys[:1]
    if name == "vformat":
        pos = call.args[1] if len(call.args) > 1 else None
        if isinstance(pos, (ast.Tuple, ast.List)) and pos.elts:
            refs.append("0")
        refs.extend(_dict_keys(call.args[2] if len(call.args) > 2 else None, func)[:1])
        return refs
    positional = call.args[1:] if template_is_arg0 else call.args
    if positional:
        refs.append("0")
    for kw in call.keywords:
        if kw.arg and kw.arg.isidentifier():
            refs.append(kw.arg)
            break
    return refs


def has_auto_numbering(literal_text: str) -> bool:
    """True when ``literal_text`` (the application's own part of the template) uses ``{}`` automatic fields,
    which cannot be mixed with an explicit field name."""
    try:
        for _lit, field_name, _spec, _conv in string.Formatter().parse(literal_text.replace("\x00", "")):
            if field_name is not None and (field_name == "" or field_name[0] in ".["):
                return True
    except ValueError:
        return False
    return False


def _parent_map(root: ast.AST) -> Dict[int, ast.AST]:
    return {id(child): node for node in ast.walk(root) for child in ast.iter_child_nodes(node)}


def downstream_consumer(site: SinkSite) -> Optional[Tuple[str, ast.Call]]:
    """For a ``replace`` sink: the later call in the same handler that uses the replaced text as a template
    (``('format', call)`` or ``('jinja2', call)``), or ``None``."""
    call, func = site.call, site.func
    if call is None or func is None:
        return None
    parents = _parent_map(func)
    names: set = set()
    parent = parents.get(id(call))
    if isinstance(parent, ast.Attribute) and parent.value is call:
        outer = parents.get(id(parent))
        if isinstance(outer, ast.Call) and outer.func is parent:
            if call_name(outer) in ("format", "format_map"):
                return "format", outer
            if call_name(outer) in _TEMPLATE_RENDERERS:
                return "jinja2", outer
    node: Optional[ast.AST] = call
    while node is not None and not isinstance(node, (ast.Assign, ast.AnnAssign, ast.stmt)):
        node = parents.get(id(node))
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        names = {t.id for t in targets if isinstance(t, ast.Name)}
    if not names:
        return None
    found: List[Tuple[int, int, str, ast.Call]] = []
    for n in ast.walk(func):
        if not isinstance(n, ast.Call) or n.lineno < call.lineno:
            continue
        if call_name(n) in ("format", "format_map") and isinstance(n.func, ast.Attribute) \
                and isinstance(n.func.value, ast.Name) and n.func.value.id in names:
            found.append((n.lineno, n.col_offset, "format", n))
        elif call_name(n) in _TEMPLATE_RENDERERS and any(
                isinstance(a, ast.Name) and a.id in names for a in n.args[:1]):
            found.append((n.lineno, n.col_offset, "jinja2", n))
    found.sort(key=lambda t: (t[0], t[1]))
    return (found[0][2], found[0][3]) if found else None


@dataclass(frozen=True)
class FmtShape:
    shape_id: str          # 'field-<ref>' | 'jinja2-arith'
    mode: str              # 'layout' | 'arith'
    ref: str = ""
    label: str = ""


def fmt_shapes(descriptor: FindingDescriptor, site: SinkSite) -> Tuple[List[FmtShape], str]:
    """Ordered payload shapes for the finding and a refusal reason ('' when planned)."""
    kind = fmt_sink_kind(descriptor.sink.call)
    arg = descriptor.sink.argument
    if kind == "translate":
        return [], ("str.translate takes a mapping/table: the attacker value cannot carry a canary and select "
                    "application text at once, so no binding oracle exists")
    if kind == "unknown":
        return [], "sink %r is not a format/replace/translate call" % descriptor.sink.call
    if site.call is None:
        return [], "the sink call could not be located in the project source"
    if kind == "replace":
        if arg.index != 1 and arg.keyword not in ("new",):
            return [], ("str.replace search string: it must match application text a canary cannot be part "
                        "of, so no binding oracle exists")
        consumer = downstream_consumer(site)
        if consumer is None:
            return [], ("str.replace replacement is only reflected: no later format/template call uses the "
                        "replaced text, so there is no evaluation to prove")
        what, ccall = consumer
        if what == "jinja2":
            return [FmtShape("jinja2-arith", "arith", label="replace>template/arithmetic")], ""
        refs = format_refs(ccall, site.func)
        if not refs:
            return [], "the downstream format call passes no object in scope (no positional/keyword argument)"
        return [FmtShape("field-%s" % r, "layout", r, "replace>format/%s" % r) for r in refs], ""
    # format / format_map / vformat on a tainted format string
    template_arg0 = bool(arg.index == 0 and not arg.receiver)
    if not (arg.receiver or template_arg0 or isinstance(site.call.func, ast.Attribute)):
        return [], "the format string is not recognisable at the sink call"
    refs = format_refs(site.call, site.func, template_is_arg0=template_arg0)
    if not refs:
        return [], "the format call passes no object in scope (no positional/keyword argument or dict key)"
    return [FmtShape("field-%s" % r, "layout", r, "format/%s" % r) for r in refs], ""


# --------------------------------------------------------------------------------------------
# the verifier
# --------------------------------------------------------------------------------------------

class FmtVerifier(FamilyVerifier):
    id = "fmt"
    families = ("unsafe-format",)
    oracle_kinds = (ORACLE_KIND,)

    def site_for(self, ctx: PlanContext) -> SinkSite:
        loc = ctx.descriptor.sink.location
        return locate_site(ctx.descriptor, ctx.read_project_file(loc.file or ctx.descriptor.file_path))

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        site = self.site_for(ctx)
        shapes, refusal = fmt_shapes(ctx.descriptor, site)
        if refusal:
            ctx.notes.append(refusal)
            return []
        if site.known and any(s.mode == "layout" for s in shapes) \
                and fmt_sink_kind(ctx.descriptor.sink.call) == "format" \
                and has_auto_numbering(site.prefix + site.suffix):
            ctx.notes.append("the template mixes automatic {} numbering with the explicit field the payload needs")
            return []
        variants = ctx.variants()
        plans: List[ExploitPlan] = []
        for shape in shapes:
            for variant in variants:
                if len(plans) >= ctx.limit:
                    return plans
                plan = self._plan(ctx, shape, variant)
                if plan is not None:
                    plans.append(plan)
        if not plans and not ctx.notes:
            ctx.notes.append("no payload shape applies to this format context")
        return plans

    def _plan(self, ctx: PlanContext, shape: FmtShape, variant: str) -> Optional[ExploitPlan]:
        factory = ctx.canary_factory
        token = factory.token("fmt").token
        control_token = factory.token("ctl").token
        params: Dict[str, Any]
        if shape.mode == "layout":
            width = layout_width(token)
            value = format_payload(token, shape.ref, width)
            control_value = escaped_payload(control_token, shape.ref, width)
            params = {"tokens": [token, control_token], "mode": "layout", "width": width, "ref": shape.ref,
                      "controls": {"negative": {"tokens": [control_token], "mode": "layout", "width": width}}}
        else:
            ops = factory.operands()
            value = "%s{{%d*%d}}" % (token, ops.a, ops.b)
            control_value = "%s{ %d*%d }" % (control_token, ops.a, ops.b)
            params = {"tokens": [token, control_token], "mode": "arith", "operands": [ops.a, ops.b],
                      "product": ops.product,
                      "controls": {"negative": {"tokens": [control_token], "mode": "arith",
                                                "product": ops.product}}}
        try:
            malicious = ctx.request(value, variant)
            negative = negative_control(ctx, control_value, variant)
            legit = legitimate_control(ctx, LEGIT_TEXT, variant, expect_status=self.legitimate_expect())
        except Exception as exc:       # the adapter cannot express this variant for the route
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        return new_plan(ctx, verifier=self, request=malicious, oracle=OracleSpec(kind=ORACLE_KIND, params=params),
                        controls=[negative, legit],
                        shape={"payload": shape.shape_id, "family": "format-field" if shape.mode == "layout"
                               else "arithmetic", "label": shape.label})

    # -- evaluation ---------------------------------------------------------------------------
    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        params = ctx.params if ctx.control is None else ctx.control_params()
        tokens = [str(t) for t in (params.get("tokens") or [])]
        if not tokens:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail="no token recorded"))
        token = tokens[0]
        text = result_text(ctx)
        data: Dict[str, Any] = {}
        if params.get("mode") == "arith":
            product = params.get("product")
            a, b = (ctx.plan.oracle.params.get("operands") or [0, 0])[:2]
            present = isinstance(product, int) and re.search(
                re.escape(token) + str(product) + r"(?![0-9])", text) is not None
            detail = "product %s %s after the token" % (product, "found" if present else "absent")
            data = {"product": product, "operands": [a, b]}
        else:
            width = int(params.get("width") or 0)
            name = expected_layout(text, token, width) if width else None
            present = name is not None
            detail = ("attribute value %r laid out in a %d-wide %s-filled field after the token" % (
                name, width, FILL)) if present else "no evaluated field after the token"
            data = {"width": width, "attribute": name, "ref": ctx.plan.oracle.params.get("ref")}
        observed = present
        notes: List[str] = []
        if present and ctx.control is None:
            bound, why = sink_bound(ctx)
            if not bound:
                observed = False
                detail += "; not bound to the planned sink (%s)" % why
                notes.append(why)
        return EvalOutcome(observed, OracleEvidence(kind=ORACLE_KIND, observed=observed, detail=detail, data=data),
                           notes)


VERIFIER = FmtVerifier()
