"""ReDoS family verifier (verifier id ``redos``, family ``redos``).

Sinks: request data as the subject of a regular-expression match - ``re.match/search/fullmatch/findall/
finditer/split(pattern, value)``, ``re.sub/subn(pattern, repl, value)`` and the same methods of a pattern compiled
at module level (``EMAIL = re.compile(r"...")`` ... ``EMAIL.match(value)``).

What is proven
    The pattern backtracks catastrophically on request data: one request whose value is a calibrated attack string
    (a pumped run the pattern's repeats can split many ways, then a character that makes the match fail) keeps
    the app matching for seconds, while a same-length control the pattern decides at once answers immediately
    (``backtracking-time`` oracle).  The attack string comes from the pattern itself and is measured on the host
    before it is sent (:mod:`pyspector.verify.families._redos`), with this plan's canary token appended after the
    failing character, so the probe binds the delay to the regex call of the finding and nothing else.

Controls
    * ``negative``: the same length, the same tail token shape, but an input the pattern decides at once (the pump
      without the failing character): a slow app answers it slowly too, and the plan cannot verify.
    * ``legitimate``: a short ordinary value, which must keep working.

Invariants
    * Only a pattern the scanner can read as a constant, whose shape can backtrack catastrophically, is planned
      (``static_refusal``); every other finding stays static.
    * The attack is sized to a few seconds, never a hang: the sandbox runs one CPU and the request has its own
      timeout.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import re
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Tuple

from pyspector._ast_encode import parse_source
from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families import _redos
from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    legitimate_control,
    new_plan,
    read_project_file,
)
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleEvidence, OracleSpec

ORACLE_KIND = "backtracking-time"

#: matching time the attack is calibrated to on the host, and the floor a sandboxed request must reach to count
TARGET_S = 2.0
MIN_EFFECT_S = 1.0
#: the request timeout: generous next to the target, so a slower sandbox still answers
REQUEST_TIMEOUT_S = 15.0
#: the request variants that carry a value in the body, where an attack string of a quadratic scan fits
#: (``_redos.BODY_MAX_LENGTH``); a query string or a path keeps to ``_redos.MAX_LENGTH``
BODY_VARIANTS = ("json", "form", "body", "multipart")
#: calibrations measured in this process: a finding's native plans and each AI suggestion's are built for the same
#: pattern, and each measuring took about 30 s on the online run; one serves them all, each plan with its own canary
#: as the tail (of the same length, part of what was timed)
_CALIBRATIONS: "OrderedDict[Tuple[Any, ...], Optional[_redos.Attack]]" = OrderedDict()
_CALIBRATIONS_MAX = 64


def _calibrated(measure: Callable[..., Optional["_redos.Attack"]], pattern: str, flags: int, method: str,
                token: str) -> Optional["_redos.Attack"]:
    """``measure(pattern, flags, method, target_s=TARGET_S, tail=token)``, measured once per pattern in this process
    (its tail is the first plan's canary: :meth:`_redos.Attack.payload_with` puts another)."""
    key = (measure, pattern, flags, method, TARGET_S, len(token))
    if key in _CALIBRATIONS:
        _CALIBRATIONS.move_to_end(key)
        return _CALIBRATIONS[key]
    attack = measure(pattern, flags, method, target_s=TARGET_S, tail=token)
    _CALIBRATIONS[key] = attack
    while len(_CALIBRATIONS) > _CALIBRATIONS_MAX:
        _CALIBRATIONS.popitem(last=False)
    return attack

#: the subject's position for module functions (``re.sub(pattern, repl, string)``)
_SUBJECT_INDEX = {"sub": 2, "subn": 2}
_FLAG_NAMES = ("I", "IGNORECASE", "M", "MULTILINE", "S", "DOTALL", "X", "VERBOSE", "A", "ASCII", "U", "UNICODE",
               "L", "LOCALE")


def _flags_value(node: Optional[ast.AST]) -> Optional[int]:
    """``re.I | re.M`` (or ``re.IGNORECASE``) as an int; ``None`` when not a combination of re flags."""
    if node is None:
        return 0
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left, right = _flags_value(node.left), _flags_value(node.right)
        return None if left is None or right is None else left | right
    if isinstance(node, ast.Attribute) and node.attr in _FLAG_NAMES and isinstance(node.value, ast.Name) \
            and node.value.id == "re":
        return int(getattr(re, node.attr))
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    return None


def _call_args(call: ast.Call) -> Tuple[Optional[ast.AST], Optional[ast.AST]]:
    """``(pattern, flags)`` argument nodes of ``re.compile(pattern, flags)`` or ``re.<method>(pattern, ..., flags)``."""
    pattern = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "pattern"), None)
    flags = next((k.value for k in call.keywords if k.arg == "flags"), None)
    return pattern, flags


def _constant_string(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        # a bytes pattern (``re.compile(rb'webhook_id=\d+')``) has the syntax of the same text, one character per byte
        return node.value.decode("latin-1")
    if isinstance(node, ast.JoinedStr):
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _constant_string(node.left), _constant_string(node.right)
        return None if left is None or right is None else left + right
    return None


def _bound_string(tree: ast.Module, line: int, name: str) -> Optional[str]:
    """The string literal ``name`` holds at ``line``: every assignment of it in the function that encloses the line
    (else at the module's top level) binds the same literal (``pattern = r'_([a-z]{2})$'`` before
    ``re.sub(pattern, '', code)``)."""
    enclosing: Optional[ast.AST] = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno <= line <= (node.end_lineno or 0):
            if enclosing is None or node.lineno > enclosing.lineno:
                enclosing = node
    if enclosing is not None:
        args = enclosing.args
        if name in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs} | {
                a.arg for a in (args.vararg, args.kwarg) if a is not None}:
            return None                               # a parameter holds whatever a caller passes
    for scope in ([enclosing] if enclosing is not None else []) + [tree]:
        nodes = ast.walk(scope) if scope is not tree else iter(tree.body)
        values = [n.value for n in nodes if isinstance(n, ast.Assign)
                  and any(isinstance(t, ast.Name) and t.id == name for t in n.targets)]
        if values:
            texts = {_constant_string(v) for v in values}
            return texts.pop() if len(texts) == 1 and None not in texts else None
    return None


def resolve_pattern(source: str, line: int, call_name: str) -> Optional[Tuple[str, int, str]]:
    """``(pattern, flags, method)`` of the match call named ``call_name`` on ``line`` of ``source``: the literal of a
    ``re.<method>(...)`` call (or the literal a name of its function or module is bound to), or the module-level
    ``NAME = re.compile(...)`` constant a ``NAME.<method>(...)`` call uses; ``None`` when the pattern is not a constant
    the scanner can read."""
    try:
        tree = parse_source(source)
    except (SyntaxError, ValueError):
        return None
    method = call_name.rsplit(".", 1)[-1]
    if method not in _redos.METHODS:
        return None
    compiled: Dict[str, Tuple[str, int]] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute) \
                and node.value.func.attr == "compile" and isinstance(node.value.func.value, ast.Name) \
                and node.value.func.value.id == "re":
            pattern_node, flags_node = _call_args(node.value)
            if len(node.value.args) > 1:
                flags_node = node.value.args[1]
            pattern, flags = _constant_string(pattern_node), _flags_value(flags_node)
            if pattern is not None and flags is not None:
                compiled[node.targets[0].id] = (pattern, flags)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or getattr(node, "lineno", None) != line:
            continue
        func = node.func
        if not isinstance(func, ast.Attribute) or func.attr != method:
            continue
        if isinstance(func.value, ast.Name) and func.value.id == "re":
            pattern_node, flags_node = _call_args(node)
            index = _SUBJECT_INDEX.get(method, 1)
            if len(node.args) > index + 1 and flags_node is None:
                flags_node = node.args[index + 1] if method not in ("sub", "subn", "split") else None
            pattern, flags = _constant_string(pattern_node), _flags_value(flags_node)
            if pattern is None and isinstance(pattern_node, ast.Name):
                pattern = _bound_string(tree, line, pattern_node.id)
            if pattern is not None and flags is not None:
                return pattern, flags, method
            return None
        if isinstance(func.value, ast.Name) and func.value.id in compiled:
            pattern, flags = compiled[func.value.id]
            return pattern, flags, method
    return None


class RedosVerifier(FamilyVerifier):
    id = "redos"
    families = ("redos",)
    oracle_kinds = (ORACLE_KIND,)

    def _resolve(self, descriptor: FindingDescriptor, project_root: Any) -> Optional[Tuple[str, int, str]]:
        source = read_project_file(project_root, descriptor.file_path)
        call = descriptor.sink.call if descriptor.sink is not None else ""
        if source is None or not call:
            return None
        return resolve_pattern(source, descriptor.line_number, call)

    def static_refusal(self, descriptor: FindingDescriptor, project_root: Any) -> Optional[str]:
        resolved = self._resolve(descriptor, project_root)
        if resolved is None:
            return "the regular expression is not a constant the scanner can read"
        pattern, flags, method = resolved
        if not _redos.suspicious(pattern, flags) and not _redos.scans_quadratically(pattern, flags, method):
            return "the pattern cannot backtrack catastrophically (no repeat nested in a repeat, no adjacent " \
                   "unbounded repeats, no unbounded repeat a scanning method retries from every position)"
        return None

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        resolved = self._resolve(ctx.descriptor, ctx.project_root)
        if resolved is None:
            ctx.notes.append("the regular expression is not a constant the scanner can read")
            return []
        pattern, flags, method = resolved
        factory = ctx.canary_factory
        token = factory.token("redos").token
        attack = _calibrated(_redos.calibrate, pattern, flags, method, token)
        quadratic = False
        if attack is None and _redos.scans_quadratically(pattern, flags, method) \
                and not any(v in BODY_VARIANTS for v in ctx.variants()):
            ctx.notes.append("%r is retried from every position of a long input, but this route carries no request "
                             "body for an attack string that long" % pattern)
            return []
        if attack is None and _redos.scans_quadratically(pattern, flags, method):
            # a single unbounded repeat retried from every position: quadratic, so the attack string is long and
            # only a request body carries it
            attack = _calibrated(_redos.calibrate_quadratic, pattern, flags, method, token)
            quadratic = attack is not None
            if attack is None:
                ctx.notes.append("no input of at most %d characters makes %r take %.0f s on the host"
                                 % (_redos.BODY_MAX_LENGTH, pattern, TARGET_S))
                return []
        if attack is None:
            ctx.notes.append("no input of at most %d characters makes %r backtrack for %.0f s on the host"
                             % (_redos.MAX_LENGTH, pattern, TARGET_S))
            return []
        plans: List[ExploitPlan] = []
        for variant in ctx.variants():
            if len(plans) >= ctx.limit:
                break
            if quadratic and variant not in BODY_VARIANTS:
                ctx.notes.append("variant %r skipped: the %d-character attack string travels only in a request body"
                                 % (variant, len(attack.payload)))
                continue
            if plans:
                token = factory.token("redos").token
            control_token = factory.token("ctl").token
            payload = attack.payload_with(token)
            control_value = attack.control_with(control_token)
            try:
                malicious = ctx.request(payload, variant)
                negative = ControlSpec(name="negative", kind="negative", request=ctx.request(control_value, variant))
                legit = legitimate_control(ctx, "test", variant, expect_status=list(range(200, 500)))
            except Exception as exc:  # the adapter cannot express this variant for the route
                ctx.notes.append("variant %r skipped: %s" % (variant, exc))
                continue
            for request in (malicious, negative.request):
                request.timeout_s = max(request.timeout_s, REQUEST_TIMEOUT_S)
            params = {"tokens": [token, control_token], "pattern": pattern, "flags": flags, "method": method,
                      "calibrated_s": round(attack.seconds, 3), "growth": round(attack.growth, 2),
                      "min_effect_s": MIN_EFFECT_S, "length": len(payload), "prefix": attack.prefix,
                      "pump": attack.pump, "repeats": attack.repeats, "suffix": attack.suffix,
                      "quadratic": quadratic, "controls": {"negative": {"tokens": [control_token]}}}
            plans.append(new_plan(ctx, verifier=self, request=malicious,
                                  oracle=OracleSpec(kind=ORACLE_KIND, params=params), controls=[negative, legit],
                                  shape={"payload": "pumped-run", "pump": attack.pump}))
        if not plans and not ctx.notes:
            ctx.notes.append("no request variant could carry the attack string for this route")
        return plans

    def rebind_payloads(self, plan: ExploitPlan, rebind) -> List[Tuple[str, str]]:
        return []                    # the token is appended verbatim: substring rebinding reaches it

    def explain(self, plan: ExploitPlan) -> Optional[str]:
        p = plan.oracle.params
        if p.get("quadratic"):
            return ("%d characters: %r, %r repeated %s times, then %r: %s retries %r from each position of the run, and "
                    "each try reads to its end before it fails (about %.1f s on the host, against %s ms for the same "
                    "length without the run)" % (p.get("length", 0), p.get("prefix", ""), p.get("pump", ""),
                                                  p.get("repeats", "?"), p.get("suffix", ""), p.get("method", "?"),
                                                  p.get("pattern", ""), float(p.get("calibrated_s") or 0), "a few"))
        return ("%d characters: %r, %r repeated %s times, then %r, which %r cannot match, so it tries every way of "
                "splitting the run (about %.1f s on the host, against %s ms for the same length it accepts)"
                % (p.get("length", 0), p.get("prefix", ""), p.get("pump", ""), p.get("repeats", "?"),
                   p.get("suffix", ""), p.get("pattern", ""), float(p.get("calibrated_s") or 0), "a few"))

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        response = ctx.response
        floor = float(ctx.params.get("min_effect_s") or MIN_EFFECT_S)
        if response is None:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail="no response"))
        elapsed = float(response.elapsed_s or 0.0)
        timed_out = response.status == 0 and "timeout" in str(response.error or "").lower()
        observed = elapsed >= floor or timed_out
        what = "the control" if ctx.control is not None else "the attack string"
        if timed_out:
            detail = "%s kept the app matching past the %.0f s request timeout" % (what, elapsed)
        else:
            detail = "%s was answered in %.2f s (status %s; the effect needs %.1f s)" % (
                what, elapsed, response.status, floor)
        return EvalOutcome(observed, OracleEvidence(kind=ORACLE_KIND, observed=observed, detail=detail,
                                                    data={"elapsed_s": round(elapsed, 3), "status": response.status,
                                                          "calibrated_s": ctx.params.get("calibrated_s")}))


VERIFIER = RedosVerifier()
