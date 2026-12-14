"""Code-injection family verifier (verifier id ``code``, family ``code-injection``).

Sinks: ``eval`` / ``exec`` (rules PY001, PY305, PY500, GLOBALS843 and the ``ImageMath.eval`` /
``builtins.exec`` spellings).  ``compile`` only parses (nothing runs) and ``ast.literal_eval`` never executes
code, so those spellings are refused (recorded in ``ctx.notes``) instead of being "verified" by luck.

How a plan is chosen
    1. :func:`locate_site` statically works out *where the attacker value lands* in the dangerous argument
       (symbolic evaluation of concatenation / f-strings / ``%`` / ``str.format`` through
       :mod:`pyspector.verify.families.command`'s evaluator): the literal text before and after the slot,
       whether the slot is the whole argument, and whether the evaluated result flows into the handler's
       return value (``result = eval(x)`` ... ``return result``).
    2. The Python string-quote state at the slot (unquoted / inside ``'...'`` / inside ``"..."``) selects
       the payload shape: a bare expression/statement, or one that first closes the surrounding literal
       (``'+"%s"%(EXPR)+'`` for ``eval``, ``';STMT;_='`` for ``exec``).
    3. Two oracles, each a separate plan:
         * **arithmetic** (oracle kind ``response-contains``): the payload evaluates ``('TOKEN' and A*B)``
           with FRESH operands (two distinct primes from :class:`~pyspector.verify.oracle.canary.
           CanaryFactory`); the product only appears in the response if something evaluated it.  Preferred
           when the evaluation result is returned to the client.
         * **canary file** (oracle kind ``canary-file``): the payload writes this run's token into a
           per-run marker file inside the canary directory (``open(PATH, 'w').write('TOKEN')``), which works
           whether or not the result is returned.  Preferred for ``exec`` and for handlers that do not
           return the result.

Invariants
    * The injected action is HARMLESS: arithmetic on two numbers, or a write of this run's token into a
      file under the canary directory (never anywhere else, no network, no process).
    * Every per-run value (token, control token, operands, marker path) is drawn from
      ``ctx.canary_factory``; the token is the first entry of ``oracle.params['tokens']`` and rides in the
      dangerous argument as a string literal so the probe can bind the observation to THIS request.  The
      operands are plain integers in the plan (``rebind_plan`` leaves numbers alone), the token is the only
      string that is re-minted on replay, so a replayed plan stays self-consistent.
    * The negative control sends the SAME text with the dangerous part inert (a string literal that
      contains the expression/path as data): evaluating it must neither produce the product nor create the
      control marker.  The legitimate control is a plain valid value (``2`` / ``pass``).
    * ``evaluate`` binds the effect to THIS request: for the exploit the oracle must hold AND the probe
      observation must be at the planned sink, carry this run's token (``matched_planned_sink`` +
      ``carries_canary``).  Controls are judged on the oracle alone (an effect is an effect).  HTTP statuses
      are never evidence.
    * ``precheck`` discards an attempt whose marker (or control marker) already exists before the request.

This module also hosts the small static-analysis helpers the other expression-family verifiers
(``ssti``, ``fmt``, ``attribute``) share: :func:`parse_source`, :func:`find_call`,
:func:`enclosing_function`, :func:`locate_site`, :func:`python_quote_state`, :func:`result_text`.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import posixpath
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from pyspector._ast_encode import parse_source as _parse_python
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
from pyspector.verify.families.command import _Evaluator, _Part, tainted_names
from pyspector.verify.models import ExploitPlan, OracleEvidence, OracleSpec
from pyspector.verify.oracle.canary import NumericOperands

ORACLE_ARITHMETIC = "response-contains"
ORACLE_MARKER = "canary-file"

LEGIT_EVAL_VALUE = "2"
LEGIT_EXEC_VALUE = "pass"

_SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9_@%+=:,./ -]+$")


# --------------------------------------------------------------------------------------------
# shared static analysis (also used by ssti / fmt / attribute)
# --------------------------------------------------------------------------------------------

def parse_source(text: Optional[str]) -> Optional[ast.AST]:
    """``ast.parse`` that never raises (``None`` on empty text or a syntax error)."""
    if not text:
        return None
    try:
        return _parse_python(text)
    except (SyntaxError, ValueError):
        return None


def call_name(node: ast.Call) -> str:
    """Last name segment of the callee (``'format'`` for ``a.b.format(...)``, ``''`` otherwise)."""
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def find_call(tree: ast.AST, descriptor: FindingDescriptor) -> Optional[ast.Call]:
    """The call expression of the finding: same last name, covering the sink line, closest to the recorded
    column.  ``None`` when no call of that name covers the line."""
    sink = descriptor.sink
    line = sink.location.line or descriptor.line_number
    last = re.sub(r"\s+", "", sink.call or "").rsplit(".", 1)[-1]
    cands: List[ast.Call] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        end = getattr(node, "end_lineno", node.lineno)
        if node.lineno <= line <= end and call_name(node) == last:
            cands.append(node)
    if not cands:
        return None
    exact = [c for c in cands if c.lineno == line
             and (sink.location.col is None or c.col_offset == sink.location.col)]
    pool = exact or [c for c in cands if c.lineno == line] or cands
    pool.sort(key=lambda c: (c.lineno, c.col_offset))
    return pool[0]


def enclosing_function(tree: ast.AST, line: int) -> Optional[ast.AST]:
    """Innermost function definition containing ``line``."""
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.lineno <= line <= getattr(node, "end_lineno", node.lineno):
                if best is None or node.lineno >= best.lineno:
                    best = node
    return best


def danger_node(call: ast.Call, descriptor: FindingDescriptor) -> Optional[ast.AST]:
    """The AST node of the dangerous argument (receiver for method-receiver sinks)."""
    arg = descriptor.sink.argument
    if arg.receiver and isinstance(call.func, ast.Attribute):
        return call.func.value
    if arg.keyword:
        for kw in call.keywords:
            if kw.arg == arg.keyword:
                return kw.value
    if arg.index is not None and arg.index < len(call.args):
        node = call.args[arg.index]
        return node.value if isinstance(node, ast.Starred) else node
    return call.args[0] if call.args else None


@dataclass
class SinkSite:
    """Static facts about where the attacker value lands (see :func:`locate_site`)."""

    tree: Optional[ast.AST] = None
    call: Optional[ast.Call] = None
    func: Optional[ast.AST] = None
    node: Optional[ast.AST] = None             # dangerous argument expression
    prefix: str = ""                           # literal text before the slot ("x" stands for dynamic parts)
    suffix: str = ""                           # literal text after the slot
    whole: bool = False                        # the slot IS the whole argument
    known: bool = False                        # the slot was located in the symbolic evaluation
    evaluator: Optional[_Evaluator] = None
    source: str = "fallback"                   # 'ast' | 'fallback'


def locate_site(descriptor: FindingDescriptor, source_text: Optional[str]) -> SinkSite:
    """Locate the tainted slot inside the dangerous argument of the sink call."""
    tree = parse_source(source_text)
    if tree is None:
        return SinkSite()
    call = find_call(tree, descriptor)
    if call is None:
        return SinkSite(tree=tree)
    func = enclosing_function(tree, call.lineno)
    source_expr = descriptor.source.expression if descriptor.source is not None else ""
    tainted = tainted_names(descriptor)
    ev = _Evaluator(tainted, source_expr)
    if func is not None:
        stmts = [n for n in ast.walk(func)
                 if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.lineno < call.lineno]
        for stmt in sorted(stmts, key=lambda s: (s.lineno, s.col_offset)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            if any(isinstance(t, ast.Name) and t.id in tainted for t in targets):
                continue          # the variable that carries the attacker value stays a tainted symbol
            ev.assign(stmt)
    node = danger_node(call, descriptor)
    site = SinkSite(tree=tree, call=call, func=func, node=node, evaluator=ev, source="ast")
    if node is None:
        return site
    parts: List[_Part] = ev.parts(node)
    dyn = [i for i, p in enumerate(parts) if not p.is_lit]
    tainted = [i for i in dyn if parts[i].tainted]
    if not dyn:
        return site
    idx = tainted[0] if tainted else None
    if idx is None:
        return site
    site.known = True
    site.prefix = "".join(p.text if p.is_lit else "x" for p in parts[:idx])
    site.suffix = "".join(p.text if p.is_lit else "x" for p in parts[idx + 1:])
    site.whole = len(parts) == 1
    return site


def python_quote_state(prefix: str) -> str:
    """Quote state (``'none' | 'single' | 'double'``) at the end of ``prefix`` read as Python source."""
    q = "none"
    i, n = 0, len(prefix)
    while i < n:
        c = prefix[i]
        if q != "none" and c == "\\":
            i += 2
            continue
        if q == "single":
            if c == "'":
                q = "none"
        elif q == "double":
            if c == '"':
                q = "none"
        elif c == "'":
            q = "single"
        elif c == '"':
            q = "double"
        elif c == "#":
            return "comment"
        i += 1
    return q


def result_text(ctx: EvalContext) -> str:
    """Concatenated text of the evaluated request's responses."""
    return "\n".join(r.text() for r in ctx.responses if r is not None)


def sink_bound(ctx: EvalContext) -> Tuple[bool, str]:
    """Whether the probe observation is bound to THIS request: at the planned sink and carrying this run's
    canary (only judged for the exploit; controls are judged on the oracle alone)."""
    obs = ctx.observation
    if obs is None:
        return False, "planned sink not observed for this request"
    if not obs.matched_planned_sink:
        return False, "observed call does not match the planned file/line/sink"
    if not obs.carries_canary:
        return False, "sink argument does not carry this run's canary"
    return True, ""


def eval_result_visible(site: SinkSite) -> bool:
    """True when the value of the sink call reaches the handler's ``return`` (directly or through a name
    assigned from the call).  ``False`` when unknown."""
    if site.call is None or site.func is None:
        return False
    func = site.func
    returns = [n for n in ast.walk(func) if isinstance(n, ast.Return) and n.value is not None]
    for ret in returns:
        if any(n is site.call for n in ast.walk(ret.value)):
            return True
    names: set = set()
    for node in ast.walk(func):
        value = getattr(node, "value", None)
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and value is not None and any(
                n is site.call for n in ast.walk(value)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    names.add(t.id)
    if not names:
        return False
    for ret in returns:
        if any(isinstance(n, ast.Name) and n.id in names for n in ast.walk(ret.value)):
            return True
    return False


# --------------------------------------------------------------------------------------------
# sink classification
# --------------------------------------------------------------------------------------------

def code_sink_kind(call: str) -> str:
    """``'eval'`` | ``'exec'`` | ``'compile'`` (parse only) | ``'literal'`` (no code) | ``'unknown'``."""
    name = re.sub(r"\s+", "", call or "")
    last = name.rsplit(".", 1)[-1]
    if last == "literal_eval":
        return "literal"
    if last in ("eval", "evaluate"):
        return "eval"
    if last in ("exec", "execfile"):
        return "exec"
    if last == "compile":
        return "compile"
    return "unknown"


# --------------------------------------------------------------------------------------------
# payload shapes
# --------------------------------------------------------------------------------------------

def arithmetic_expression(token: str, ops: NumericOperands, quote: str = "'") -> str:
    """``('TOKEN' and A*B)`` - evaluates to the product; the token string keeps it observable at the sink."""
    return "(%s%s%s and %d*%d)" % (quote, token, quote, ops.a, ops.b)


def id_expression(quote: str = "'") -> str:
    """``__import__('os').popen('id').read()``: the identity the code runs as - a harmless, readable demonstration."""
    return "__import__(%sos%s).popen(%sid%s).read()" % (quote, quote, quote, quote)


def marker_expression(token: str, path: str, quote: str = "'") -> str:
    """An expression that writes ``token`` into ``path`` (``open(PATH,'w').write('TOKEN')``)."""
    return "open(%s%s%s,%sw%s).write(%s%s%s)" % (quote, path, quote, quote, quote, quote, token, quote)


def shape_value(shape_id: str, inner: str, quote_state: str) -> str:
    """Attacker value for ``shape_id`` carrying the already built expression ``inner``.

    ``inner`` must use the quote character returned by :func:`inner_quote` for ``quote_state`` so it cannot
    break out of the surrounding string literal.
    """
    q = "'" if quote_state == "single" else '"'
    if shape_id.endswith("quoted"):
        if shape_id.startswith("exec"):
            return "%s;%s;_=%s" % (q, inner, q)
        o = inner_quote(quote_state)
        return "%s+%s%%s%s%%(%s)+%s" % (q, o, o, inner, q)      # '+"%s"%(EXPR)+'  (no builtin needed)
    return inner


def inner_quote(quote_state: str) -> str:
    """Quote character the injected expression may use inside a literal in ``quote_state``."""
    if quote_state == "single":
        return '"'
    if quote_state == "double":
        return "'"
    return "'"


@dataclass(frozen=True)
class CodeShape:
    """One payload shape: ``family`` is the oracle family (``arithmetic`` | ``marker``)."""

    shape_id: str                      # 'eval-bare' | 'eval-quoted' | 'exec-bare' | 'exec-quoted'
    family: str
    label: str
    oracle: str
    quote_state: str = "none"          # 'none' | 'single' | 'double'


def code_shapes(kind: str, site: SinkSite, prefer: Optional[str] = None) -> List[CodeShape]:
    """Ordered payload shapes for an ``eval`` / ``exec`` sink in the located context."""
    state = python_quote_state(site.prefix) if site.known else "none"
    if state == "comment":
        return []
    quoted = state in ("single", "double")
    bare = "%s-%s" % (kind, "quoted" if quoted else "bare")
    out: List[CodeShape] = []
    arithmetic = CodeShape(shape_id=bare, family="arithmetic", label="%s/arithmetic" % kind,
                           oracle=ORACLE_ARITHMETIC, quote_state=state)
    marker = CodeShape(shape_id=bare, family="marker", label="%s/canary-file" % kind,
                       oracle=ORACLE_MARKER, quote_state=state)
    if kind == "exec":
        # an exec'd statement has no value: the file marker is the observable; arithmetic only helps when the
        # handler returns something derived from a name the code assigns - which we cannot know statically
        out = [marker]
    else:
        out = [arithmetic, marker] if eval_result_visible(site) else [marker, arithmetic]
    if prefer in ("arithmetic", "marker"):
        out.sort(key=lambda s: 0 if s.family == prefer else 1)
    return out


# --------------------------------------------------------------------------------------------
# the verifier
# --------------------------------------------------------------------------------------------

class CodeVerifier(FamilyVerifier):
    id = "code"
    families = ("code-injection",)
    oracle_kinds = (ORACLE_ARITHMETIC, ORACLE_MARKER)

    # -- planning ---------------------------------------------------------------------------
    def site_for(self, ctx: PlanContext) -> SinkSite:
        loc = ctx.descriptor.sink.location
        return locate_site(ctx.descriptor, ctx.read_project_file(loc.file or ctx.descriptor.file_path))

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        kind = code_sink_kind(ctx.descriptor.sink.call)
        if kind not in ("eval", "exec"):
            ctx.notes.append("sink %r does not execute request data (%s): no exploit plan" % (
                ctx.descriptor.sink.call, "it only parses/compiles" if kind == "compile" else "not a code sink"))
            return []
        site = self.site_for(ctx)
        shapes = code_shapes(kind, site, ctx.recipe.payload_family)
        if not shapes:
            ctx.notes.append("the slot sits inside a comment: no payload shape applies")
            return []
        variants = ctx.variants()
        plans: List[ExploitPlan] = []
        for shape in shapes:
            for variant in variants:
                if len(plans) >= ctx.limit:
                    return plans
                plan = self._plan(ctx, shape, kind, variant)
                if plan is not None:
                    plans.append(plan)
        if not plans and not ctx.notes:
            ctx.notes.append("no payload shape applies to this code context")
        return plans

    def _plan(self, ctx: PlanContext, shape: CodeShape, kind: str, variant: str) -> Optional[ExploitPlan]:
        factory = ctx.canary_factory
        legit_value = LEGIT_EXEC_VALUE if kind == "exec" else LEGIT_EVAL_VALUE
        q = inner_quote(shape.quote_state)
        token = factory.token("code").token
        control_token = factory.token("ctl").token
        params: Dict[str, Any]
        if shape.family == "arithmetic":
            ops = factory.operands()
            value = shape_value(shape.shape_id, arithmetic_expression(token, ops, q), shape.quote_state)
            # control: the same expression text as INERT data (a string literal); evaluating it must not
            # multiply anything
            inert_text = "%s %d*%d" % (control_token, ops.a, ops.b)
            control_value = self._inert_literal(inert_text, shape)
            demo = shape_value(shape.shape_id, "(%s%s%s and %s)" % (q, token, q, id_expression(q)), shape.quote_state)
            params = {
                "tokens": [token, control_token],
                "operands": [ops.a, ops.b],
                "product": ops.product,
                "controls": {"negative": {"tokens": [control_token], "product": ops.product}},
                "value": value,
                "demo": {"value": demo},
            }
        else:
            marker_path = posixpath.join(ctx.canary_dir, "%s_code.txt" % token)
            control_path = posixpath.join(ctx.canary_dir, "%s_ctl.txt" % control_token)
            if not _SAFE_PATH_RE.match(marker_path):
                ctx.notes.append("canary directory %r cannot be embedded in a payload" % ctx.canary_dir)
                return None
            value = shape_value(shape.shape_id, marker_expression(token, marker_path, q), shape.quote_state)
            control_value = self._inert_literal(
                "%s %s" % (control_token, marker_expression(control_token, control_path, "'")), shape)
            demo_path = posixpath.join(ctx.canary_dir, "%s_demo.txt" % token)
            demo = shape_value(shape.shape_id, "open(%s%s%s,%sw%s).write(%s)" % (
                q, demo_path, q, q, q, id_expression(q)), shape.quote_state)
            params = {
                "tokens": [token, control_token],
                "canary_dir": ctx.canary_dir,
                "marker_path": marker_path,
                "controls": {"negative": {"tokens": [control_token], "marker_path": control_path}},
                "value": value,
                "demo": {"value": demo, "marker_path": demo_path},
            }
        try:
            malicious = ctx.request(value, variant)
            negative = negative_control(ctx, control_value, variant)
            legit = legitimate_control(ctx, legit_value, variant, expect_status=self.legitimate_expect())
        except Exception as exc:       # the adapter cannot express this variant for the route
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        oracle = OracleSpec(kind=shape.oracle, params=params)
        return new_plan(ctx, verifier=self, request=malicious, oracle=oracle, controls=[negative, legit],
                        shape={"payload": "%s-%s" % (shape.shape_id, shape.family), "family": shape.family,
                               "label": shape.label, "quote": shape.quote_state})

    # -- presentation ------------------------------------------------------------------------
    def explain(self, plan: ExploitPlan) -> Optional[str]:
        from pyspector.verify.presentation import tainted_slot

        params = plan.oracle.params
        slot = tainted_slot(plan.request, [str(t) for t in (params.get("tokens") or [])[:1]])
        where = "the %s `%s`" % (slot[0], slot[1]) if slot and slot[1] else "the request"
        if params.get("product") is not None and params.get("operands"):
            a, b = params["operands"][:2]
            return ("%s carries the Python expression `%s`: only code evaluation turns it into %s (the run token "
                    "keeps the sink observable)" % (where, params.get("value") or "%s*%s" % (a, b), params["product"]))
        if params.get("marker_path"):
            return ("%s carries Python code (`%s`) that writes the run token into a sandbox canary file"
                    % (where, params.get("value") or "open(...).write(...)"))
        return None

    def demonstration(self, plan: ExploitPlan) -> Optional[Dict[str, Any]]:
        params = plan.oracle.params
        demo = params.get("demo") if isinstance(params.get("demo"), dict) else None
        if not demo or not params.get("value") or not demo.get("value"):
            return None
        return {"replace": [(str(params["value"]), str(demo["value"]))], "expect": "uid=",
                "marker_path": demo.get("marker_path"),
                "what": "the same slot evaluates __import__('os').popen('id').read(): the identity the server's code "
                        "runs as"}

    @staticmethod
    def _inert_literal(text: str, shape: CodeShape) -> str:
        """``text`` as a Python string literal in the slot (inside an existing literal: just the text)."""
        if shape.quote_state in ("single", "double"):
            return re.sub(r"[\\'\"\n\r]", "", text)
        return repr(re.sub(r"[\\'\n\r]", "", text))

    # -- evaluation ---------------------------------------------------------------------------
    def precheck(self, ctx: EvalContext) -> Optional[str]:
        params = ctx.params if ctx.control is None else ctx.control_params()
        path = params.get("marker_path")
        if path and ctx.run.file_exists(path):
            return "marker file %r already exists before this attempt" % path
        return None

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        params = ctx.params if ctx.control is None else ctx.control_params()
        if ctx.plan.oracle.kind == ORACLE_ARITHMETIC:
            return self._evaluate_arithmetic(ctx, params)
        return self._evaluate_marker(ctx, params)

    def _bind(self, ctx: EvalContext, oracle_ok: bool) -> Tuple[bool, str]:
        """Final ``effect_observed`` and a note: controls need the oracle alone; the exploit also needs the
        probe observation bound to this request."""
        if not oracle_ok:
            return False, ""
        if ctx.control is not None:
            return True, ""
        bound, why = sink_bound(ctx)
        return bound, ("" if bound else why)

    def _evaluate_arithmetic(self, ctx: EvalContext, params: Dict[str, Any]) -> EvalOutcome:
        product = params.get("product")
        if not isinstance(product, int):
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_ARITHMETIC, observed=False,
                                                      detail="no product recorded"))
        a, b = (ctx.plan.oracle.params.get("operands") or [0, 0])[:2]
        ops = NumericOperands(int(a), int(b))
        text = result_text(ctx)
        present = ops.in_text(text)
        observed, why = self._bind(ctx, present)
        detail = "product %d %s in the response" % (product, "found" if present else "absent")
        notes: List[str] = []
        if present and not observed:
            detail += "; not bound to the planned sink (%s)" % why
            notes.append(why)
        evidence = OracleEvidence(kind=ORACLE_ARITHMETIC, observed=observed, detail=detail,
                                  data={"product": product, "operands": [ops.a, ops.b]})
        return EvalOutcome(observed, evidence, notes)

    def _evaluate_marker(self, ctx: EvalContext, params: Dict[str, Any]) -> EvalOutcome:
        path = params.get("marker_path")
        tokens = [str(t) for t in (params.get("tokens") or [])]
        token = tokens[0] if tokens else None
        if not path:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_MARKER, observed=False,
                                                      detail="no marker path recorded"))
        exists = ctx.run.file_exists(path)
        content_ok = False
        if exists and token:
            data = ctx.run.read_file(path)
            content_ok = data is not None and token.encode("utf-8") in data
        present = bool(exists and content_ok)
        observed, why = self._bind(ctx, present)
        detail = "marker %s %s" % (path, "found" if present else (
            "absent" if not exists else "did not carry the token"))
        notes: List[str] = []
        if present and not observed:
            detail += "; not bound to the planned sink (%s)" % why
            notes.append(why)
        evidence = OracleEvidence(kind=ORACLE_MARKER, observed=observed, detail=detail, data={"path": path})
        return EvalOutcome(observed, evidence, notes)


VERIFIER = CodeVerifier()
