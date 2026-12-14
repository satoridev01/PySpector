"""Log-injection family verifier (verifier id ``log``, family ``log-injection``).

Sinks: ``logging.info/warning/error/debug/critical/exception/log`` and the same methods on a logger object
(``logger.info``, ``app.logger.warning`` ...), with the attacker value either the message itself or one of
the ``%``-style arguments.

What is proven
    A *forged record*: CR/LF in the attacker value ends the genuine record and the text after it starts a
    NEW line of the captured log stream - a line that begins with the forged record prefix
    ``INFO:pysforged:`` followed by THIS plan's fresh token.  The stream is the application's stdout/stderr
    (``RunningApp.logs()``) plus every log file the project statically configures
    (``FileHandler`` / ``basicConfig(filename=...)``).  ``log-stream`` oracle.

Planning
    :func:`analyze_log_context` statically works out how the value is formatted (message / ``%s`` argument
    / f-string / concatenation / ``str.format``), whether the conversion escapes it (``%r`` / ``!r`` /
    ``%a``), whether it cannot carry text at all (numeric ``%d``/``%f`` conversions: refused cleanly), and
    which log files the project writes.  :func:`payload_specs` then yields the separators in order
    ``LF``, ``CRLF``, ``CR`` (a recipe may prefer ``crlf``).  Header and cookie variants are never planned:
    a CR/LF cannot be carried there without breaking HTTP framing.

Invariants
    * The payload is HARMLESS: one benign word, a line separator and a printable forged-record text with
      the run token.  Nothing is written outside the application's own log.
    * The negative control sends the SAME forged text on ONE line (a space instead of CR/LF): a line that
      merely *contains* the forged text is not a forged record, so the control must never match.
    * ``evaluate`` requires the forged line to start at a line boundary (start of stream, or right after
      ``\\n`` / ``\\r``), to carry this plan's token, and - for the exploit - the probe observation of THIS
      request to be at the planned sink carrying the token.  Echoing the payload in the HTTP response, or
      a handler that prints it without going through the planned logging call, never verifies.
    * ``precheck`` discards an attempt whose forged line already exists before the request (stale
      evidence).

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import posixpath
import re
from dataclasses import dataclass, field
from typing import List, Optional

from pyspector._ast_encode import parse_source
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
from pyspector.verify.families.command import _danger_node, _enclosing_function, _find_call, tainted_names
from pyspector.verify.models import ExploitPlan, OracleEvidence, OracleSpec

ORACLE_KIND = "log-stream"
FORGE_PREFIX = "INFO:pysforged:"
BENIGN_WORD = "pyslogbenign"
LEGIT_VALUE = "alice"

LOG_METHODS = ("debug", "info", "warning", "warn", "error", "critical", "fatal", "exception", "log")
_NUMERIC_CONV = set("diouxXeEfFgGc")
_PCT_RE = re.compile(r"%(?:\([^)]*\))?[#0\- +]*(?:\*|\d+)?(?:\.(?:\*|\d+))?[hlL]?([a-zA-Z%])")


# --------------------------------------------------------------------------------------------
# context
# --------------------------------------------------------------------------------------------

@dataclass
class LogContext:
    """How the attacker value reaches the log record."""

    method: str = ""                    # 'info' | 'warning' | ...
    style: str = "unknown"              # 'direct' | 'percent-arg' | 'fstring' | 'concat' | 'format' | 'unknown'
    escaped: bool = False               # a repr-style conversion (%r / !r / %a) escapes CR/LF
    json_encoded: bool = False          # the value is json.dumps()-ed before logging
    log_files: List[str] = field(default_factory=list)
    source: str = "fallback"            # 'ast' | 'expression' | 'fallback'
    notes: List[str] = field(default_factory=list)
    refusal: Optional[str] = None


def log_method(call: str) -> Optional[str]:
    last = re.sub(r"\s+", "", call or "").rsplit(".", 1)[-1]
    return last if last in LOG_METHODS else None


def _conversions(template: str) -> List[str]:
    return [m.group(1) for m in _PCT_RE.finditer(template) if m.group(1) != "%"]


def _contains(node: ast.AST, names: "set[str]") -> bool:
    return any(isinstance(n, ast.Name) and n.id in names for n in ast.walk(node))


def _has_call(node: ast.AST, dotted_suffix: str) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            try:
                text = ast.unparse(n.func)
            except Exception:  # pragma: no cover
                continue
            if text == dotted_suffix or text.endswith("." + dotted_suffix):
                return True
    return False


def static_log_files(tree: ast.AST) -> List[str]:
    """Constant file names of ``FileHandler``-style handlers and ``basicConfig(filename=...)``."""
    out: List[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        try:
            name = ast.unparse(node.func)
        except Exception:  # pragma: no cover
            continue
        last = name.rsplit(".", 1)[-1]
        target: Optional[ast.AST] = None
        if last in ("FileHandler", "WatchedFileHandler", "RotatingFileHandler", "TimedRotatingFileHandler"):
            target = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "filename"), None)
        elif last == "basicConfig":
            target = next((k.value for k in node.keywords if k.arg == "filename"), None)
        if isinstance(target, ast.Constant) and isinstance(target.value, str) and target.value not in out:
            out.append(target.value)
    return out


def analyze_log_context(descriptor: FindingDescriptor, source_text: Optional[str] = None) -> LogContext:
    """Static analysis of the logging call around the tainted value (see the module docstring)."""
    method = log_method(descriptor.sink.call)
    lc = LogContext(method=method or "")
    if method is None:
        lc.refusal = "sink %r is not a logging call (info/warning/error/debug/critical/exception/log)" % (
            descriptor.sink.call,)
        return lc
    if not source_text:
        lc.style = "direct" if descriptor.flow_shape == "direct" else "unknown"
        return lc
    try:
        tree = parse_source(source_text)
    except (SyntaxError, ValueError):
        return lc
    lc.log_files = static_log_files(tree)
    call = _find_call(tree, descriptor)
    if call is None:
        return lc
    lc.source = "ast"
    tainted = tainted_names(descriptor)
    func = _enclosing_function(tree, call.lineno)
    if func is not None:       # variables assigned from a json encoder / repr earlier in the handler
        for stmt in ast.walk(func):
            if isinstance(stmt, ast.Assign) and stmt.lineno < call.lineno and len(stmt.targets) == 1 \
                    and isinstance(stmt.targets[0], ast.Name) and _contains(stmt.value, tainted):
                if _has_call(stmt.value, "json.dumps") or _has_call(stmt.value, "dumps"):
                    lc.json_encoded = True
    arg = descriptor.sink.argument
    idx = arg.index
    if idx is not None and idx >= 1 and call.args:
        template = call.args[0]
        if isinstance(template, ast.Constant) and isinstance(template.value, str):
            convs = _conversions(template.value)
            pos = idx - 1
            lc.style = "percent-arg"
            if pos < len(convs):
                conv = convs[pos]
                if conv in _NUMERIC_CONV:
                    lc.refusal = ("the %%%s conversion renders the value as a number: it cannot carry a "
                                  "line break" % conv)
                elif conv in ("r", "a"):
                    lc.escaped = True
                    lc.notes.append("%%%s conversion escapes line breaks" % conv)
        return lc
    node = _danger_node(call, descriptor) if call.args or call.keywords else None
    if node is None:
        return lc
    if _has_call(node, "json.dumps") or _has_call(node, "dumps"):
        lc.json_encoded = True
    if isinstance(node, ast.JoinedStr):
        lc.style = "fstring"
        for value in node.values:
            if isinstance(value, ast.FormattedValue) and value.conversion in (114, 97) \
                    and _contains(value.value, tainted):
                lc.escaped = True
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        lc.style = "percent-arg"
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            convs = _conversions(node.left.value)
            if any(c in ("r", "a") for c in convs):
                lc.escaped = True
            if convs and all(c in _NUMERIC_CONV for c in convs):
                lc.refusal = "every conversion of the log template is numeric: it cannot carry a line break"
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        lc.style = "concat"
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        lc.style = "format"
        if isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str) \
                and re.search(r"!\s*[ra]\b", node.func.value.value):
            lc.escaped = True
    elif isinstance(node, (ast.Name, ast.Subscript, ast.Attribute)):
        lc.style = "direct"
    if lc.escaped:
        lc.notes.append("a repr-style conversion escapes CR/LF: the forged record is not expected to appear")
    if lc.json_encoded:
        lc.notes.append("the value is JSON-encoded before logging: control characters are escaped")
    return lc


# --------------------------------------------------------------------------------------------
# payloads
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class SepSpec:
    shape_id: str          # 'lf' | 'crlf' | 'cr'
    separator: str


_SEPARATORS = (SepSpec("lf", "\n"), SepSpec("crlf", "\r\n"), SepSpec("cr", "\r"))


def forged_record(token: str) -> str:
    """The forged record text (what must end up at the start of a log line)."""
    return FORGE_PREFIX + token


def render_value(spec: SepSpec, token: str) -> str:
    """Attacker value: a benign word, the line separator, the forged record."""
    return BENIGN_WORD + spec.separator + forged_record(token)


def single_line_value(token: str) -> str:
    """The negative control value: the same forged text on ONE line (no CR/LF)."""
    return "%s %s" % (BENIGN_WORD, forged_record(token))


def payload_specs(prefer: Optional[str] = None) -> List[SepSpec]:
    specs = list(_SEPARATORS)
    if prefer:
        specs.sort(key=lambda s: 0 if s.shape_id == str(prefer).lower() else 1)
    return specs


def forged_lines(text: str, token: str) -> List[str]:
    """Lines of ``text`` (split on CR/LF/CRLF) that START with the forged record carrying ``token``."""
    needle = forged_record(token)
    return [ln for ln in re.split(r"\r\n|\r|\n", text or "") if ln.startswith(needle)]


# --------------------------------------------------------------------------------------------
# the verifier
# --------------------------------------------------------------------------------------------

class LogVerifier(FamilyVerifier):
    id = "log"
    families = ("log-injection",)
    oracle_kinds = (ORACLE_KIND,)

    def context_for(self, ctx: PlanContext) -> LogContext:
        loc = ctx.descriptor.sink.location
        source = ctx.read_project_file(loc.file or ctx.descriptor.file_path)
        return analyze_log_context(ctx.descriptor, source)

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        lc = self.context_for(ctx)
        if lc.refusal:
            ctx.notes.append(lc.refusal)
            return []
        variants = [v for v in ctx.variants() if v not in ("header", "cookie")]
        if not variants:
            ctx.notes.append("a CR/LF cannot be carried by a header or cookie request without breaking HTTP framing")
            return []
        files = self._log_file_candidates(ctx, lc)
        plans: List[ExploitPlan] = []
        for spec in payload_specs(ctx.recipe.payload_family):
            for variant in variants:
                if len(plans) >= ctx.limit:
                    return plans
                plan = self._plan(ctx, lc, spec, variant, files)
                if plan is not None:
                    plans.append(plan)
        return plans

    @staticmethod
    def _log_file_candidates(ctx: PlanContext, lc: LogContext) -> List[str]:
        out: List[str] = []
        app_dir = (ctx.app.app_dir or ".")
        for name in lc.log_files:
            out.append(name)
            if app_dir not in (".", "") and not posixpath.isabs(name):
                out.append(posixpath.join(app_dir, name))
        return list(dict.fromkeys(out))

    def _plan(self, ctx: PlanContext, lc: LogContext, spec: SepSpec, variant: str,
              files: List[str]) -> Optional[ExploitPlan]:
        factory = ctx.canary_factory
        token = factory.token("log").token
        control_token = factory.token("ctl").token
        value = render_value(spec, token)
        try:
            malicious = ctx.request(value, variant)
            negative = negative_control(ctx, single_line_value(control_token), variant)
            legit = legitimate_control(ctx, LEGIT_VALUE, variant, expect_status=self.legitimate_expect())
        except Exception as exc:  # adapter cannot express this variant for the route
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        oracle = OracleSpec(kind=ORACLE_KIND, params={
            "tokens": [token, control_token],
            "canary_dir": ctx.canary_dir,
            "prefix": FORGE_PREFIX,
            "log_files": list(files),
            "controls": {"negative": {"tokens": [control_token]}},
        })
        return new_plan(ctx, verifier=self, request=malicious, oracle=oracle, controls=[negative, legit],
                        shape={"payload": spec.shape_id, "style": lc.style, "separator": spec.shape_id,
                               "escaped": str(lc.escaped).lower()})

    # -- evaluation ---------------------------------------------------------------------------
    @staticmethod
    def _stream(ctx: EvalContext) -> str:
        parts: List[str] = []
        try:
            parts.append(ctx.run.logs() or "")
        except Exception:  # noqa: BLE001 - an unreadable stream is "no evidence"
            pass
        for path in ctx.params.get("log_files") or []:
            try:
                if ctx.run.file_exists(str(path)):
                    data = ctx.run.read_file(str(path))
                    if data:
                        parts.append(data.decode("utf-8", "replace"))
            except Exception:  # noqa: BLE001
                continue
        return "\n".join(parts) if len(parts) > 1 else (parts[0] if parts else "")

    def precheck(self, ctx: EvalContext) -> Optional[str]:
        tokens = [str(t) for t in (ctx.params.get("tokens") or [])]
        if not tokens:
            return None
        stream = self._stream(ctx)
        for token in tokens:
            if forged_lines(stream, token):
                return "a forged record carrying %r already exists in the log before this attempt" % token
        return None

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        params = ctx.params if ctx.control is None else ctx.control_params()
        tokens = [str(t) for t in (params.get("tokens") or [])]
        token = tokens[0] if tokens else None
        if not token:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail="no token recorded"))
        stream = self._stream(ctx)
        lines = forged_lines(stream, token)
        seen = token in stream
        if not lines:
            detail = ("token present only inside another record (no new line was started)" if seen
                      else "token not present in the captured log stream")
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail=detail,
                                                      data={"token_seen": seen}))
        notes: List[str] = []
        if ctx.control is None:
            obs = ctx.observation
            if obs is None or not (obs.matched_planned_sink and obs.carries_canary):
                return EvalOutcome(False, OracleEvidence(
                    kind=ORACLE_KIND, observed=False, data={"token_seen": True},
                    detail="a forged line exists but the planned logging call did not carry this run's canary"))
            notes.append("logging call at %s:%s carried the canary" % (obs.file, obs.line))
        evidence = OracleEvidence(kind=ORACLE_KIND, observed=True, data={"token_seen": True, "forged_lines": len(lines)},
                                  detail="forged record %r starts a new line of the log stream" % forged_record(token))
        return EvalOutcome(True, evidence, notes)


VERIFIER = LogVerifier()
