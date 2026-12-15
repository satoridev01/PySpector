"""Call-site instrumentation: rewrite ONLY the planned call expression in a sandbox copy of a project.

Purpose
    Bind runtime observations to the static finding.  ``f(args)`` becomes::

        __pyspector_probe__.wrap(sink_id, rel_file, line, call_text, arg_index, arg_keyword)(f)(args)

    and ``import pyspector_probe as __pyspector_probe__`` is added to the module (appended to the
    docstring/``__future__`` header line, or prepended to the first simple statement, so line numbers do
    not move; only when the first statement is compound is a new line inserted and the shift recorded).

Invariants
    * Only the located ``Call`` node is touched; everything else keeps its exact bytes (LibCST is
      format preserving; CRLF, tabs, BOM and non-UTF-8 encodings round-trip).
    * Semantics are preserved: ``f`` is evaluated exactly once, before the arguments, exactly where it
      was; arguments, ``*args``/``**kwargs``, keywords, ``await`` and the result are untouched (the
      proxy returns whatever ``f`` returns, an awaitable included).  Frame-sensitive builtins are
      handled: bare ``eval``/``exec`` get explicit ``globals(), locals()`` (their implicit namespace
      would otherwise be the proxy's frame); ``super``/``locals``/``globals``/``vars()``/``dir()``/
      ``sys._getframe`` and friends have no safe rewrite and are refused.
    * Never guesses: when the call cannot be located unambiguously (several equally good calls on the
      line, no call with that name, syntax error, f-string quoting that cannot hold the wrapper,
      decorator call for Python < 3.9) the sink is reported in ``failed`` with a reason and the file
      is left alone for that sink.
    * Idempotent: a call already wrapped for the same ``sink_id`` is reported as rewritten without being
      wrapped again; different sinks bound to the same call nest their wrappers.
    * The original tree is never written: files are replaced via a temp file + ``os.replace`` in the
      directory of the copy (breaking hard links) and paths escaping the root are refused.
    * AST columns are UTF-8 BYTE offsets while LibCST columns are CHARACTER offsets; they are converted
      per line before comparison.

The recorded ``call_text`` and ``line`` are the PLANNED ``SinkTarget.call``/``line``: the static binding
(file + span + call name) was verified here, and the runtime event then carries it for ``events.py``.

Assignment sinks
    A sink planned as ``container["key"]`` (the call text the scanner gives a subscript-assignment sink, such as
    ``response.headers["Access-Control-Allow-Origin"]``) is no call: the assignment's value is wrapped instead,
    ``container["key"] = value`` becoming ``container["key"] = __pyspector_probe__.wrap(...)(
    __pyspector_probe__.passthrough)(value)``.  The value is evaluated exactly once, where it was, and assigned
    unchanged; the target is located by its span and by its container and key (compared without regard to case).
"""
from __future__ import annotations

import ast
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Sequence, Set, Tuple, Union, cast

import libcst as cst
from libcst.metadata import BuiltinAssignment, MetadataWrapper, PositionProvider, ScopeProvider

from pyspector.verify.models import SinkTarget

PROBE_ALIAS = "__pyspector_probe__"
PROBE_MODULE = "pyspector_probe"

_LINE_SPLIT = re.compile(r"\r\n|\r|\n")
_FRAME_BARE_ALWAYS = {"super", "locals", "globals"}
_FRAME_BARE_NOARGS = {"vars", "dir"}
_FRAME_DOTTED = {
    "sys._getframe", "sys._current_frames", "inspect.currentframe", "inspect.stack", "inspect.trace",
    "inspect.getouterframes", "inspect.getinnerframes", "inspect.getframeinfo",
}
_FSTRING_SAFE = re.compile(r"^[A-Za-z0-9_./ \-\[\]()@+*,=<>:%|&^~$?;]*$")
#: the call text of a subscript-assignment sink: ``container["key"]`` (the key quoted as JSON writes it)
_SUBSCRIPT_SINK = re.compile(r'^(?P<container>.*)\[(?P<key>"(?:[^"\\]|\\.)*")\]$', re.S)
PASSTHROUGH = "passthrough"


class InstrumentError(Exception):
    """A sink cannot be rewritten safely (the message is the reason reported in ``failed``)."""


# --------------------------------------------------------------------------------------------
# result types
# --------------------------------------------------------------------------------------------

@dataclass
class SourceResult:
    """Outcome of instrumenting one source file."""

    data: bytes
    rewritten: List[str] = field(default_factory=list)          # sink ids now wrapped (incl. already wrapped)
    failed: List[Tuple[str, str]] = field(default_factory=list)  # (sink_id, reason)
    changed: bool = False
    line_shift: Optional[Tuple[int, int]] = None                 # (old line pushed down, delta) if a line was inserted


@dataclass
class TreeResult:
    """Outcome of instrumenting a tree."""

    rewritten: List[str] = field(default_factory=list)
    failed: List[Tuple[str, str]] = field(default_factory=list)
    files: List[str] = field(default_factory=list)               # relative paths written
    line_shifts: Dict[str, Tuple[int, int]] = field(default_factory=dict)


# --------------------------------------------------------------------------------------------
# name matching
# --------------------------------------------------------------------------------------------

def normalise_call(text: str) -> str:
    """Whitespace-free form of a call name used for comparisons."""
    return re.sub(r"\s+", "", text or "")


def _tail(text: str) -> Optional[str]:
    m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)$", text)
    return m.group(1) if m else None


def name_rank(code_text: str, planned: str) -> int:
    """3 exact, 2 dotted-suffix either way, 1 same final identifier, 0 different."""
    a, b = normalise_call(code_text), normalise_call(planned)
    if not a or not b:
        return 0
    if a == b:
        return 3
    if a.endswith("." + b) or b.endswith("." + a):
        return 2
    ta, tb = _tail(a), _tail(b)
    if ta and ta == tb:
        return 1
    return 0


# --------------------------------------------------------------------------------------------
# collection
# --------------------------------------------------------------------------------------------

@dataclass
class _CallInfo:
    node: cst.Call
    start: Tuple[int, int]          # (line, byte column) as in ast
    end: Tuple[int, int]
    func_expr: cst.BaseExpression   # innermost function expression (wrappers peeled)
    func_text: str
    wrapped_ids: List[str]
    fquotes: Tuple[str, ...]
    fdebug: bool                    # inside an f-string replacement field using the "=" specifier
    shadowed: Tuple[str, ...]       # of the callee name/globals/locals: names rebound in scope (not builtins)
    scope_known: bool               # False when LibCST gave no scope (shadowing then cannot be decided)
    is_decorator: bool


@dataclass
class _AssignInfo:
    """An assignment whose target is a subscript with a constant string key (``container["key"] = value``)."""

    node: cst.Assign
    start: Tuple[int, int]          # (line, byte column) of the target subscript, as in ast
    end: Tuple[int, int]
    container: str                  # normalised source text of the subscripted container
    key: str
    wrapped_ids: List[str]          # sink ids already wrapping the value
    fquotes: Tuple[str, ...] = ()   # a statement is never inside an f-string


def subscript_sink(call: str) -> Optional[Tuple[str, str]]:
    """``(container, key)`` of a planned subscript-assignment sink (``response.headers["Origin-Key"]``), else None."""
    match = _SUBSCRIPT_SINK.match((call or "").strip())
    if not match:
        return None
    try:
        key = json.loads(match.group("key"))
    except ValueError:
        return None
    return normalise_call(match.group("container")), str(key)


def _is_passthrough(node: cst.BaseExpression) -> bool:
    return (isinstance(node, cst.Attribute) and isinstance(node.value, cst.Name)
            and node.value.value == PROBE_ALIAS and node.attr.value == PASSTHROUGH)


def _is_wrap_call(node: cst.CSTNode) -> bool:
    return (isinstance(node, cst.Call) and isinstance(node.func, cst.Attribute)
            and isinstance(node.func.value, cst.Name) and node.func.value.value == PROBE_ALIAS
            and node.func.attr.value == "wrap")


def _peel(call: cst.Call) -> Tuple[cst.BaseExpression, List[str], List[cst.Call]]:
    """Peel ``wrap(...)(f)`` layers off ``call.func``: returns (inner func, sink ids, internal calls)."""
    func: cst.BaseExpression = call.func
    ids: List[str] = []
    internal: List[cst.Call] = []
    while (isinstance(func, cst.Call) and _is_wrap_call(func.func) and len(func.args) == 1
           and func.args[0].keyword is None and not func.args[0].star):
        w = cast(cst.Call, func.func)
        first = w.args[0].value if w.args else None
        if isinstance(first, cst.SimpleString):
            try:
                ids.append(str(ast.literal_eval(first.value)))
            except Exception:
                ids.append("")
        internal.extend([func, w])
        func = func.args[0].value
    return func, ids, internal


class _Collector(cst.CSTVisitor):
    METADATA_DEPENDENCIES = (PositionProvider, ScopeProvider)

    def __init__(self, wrapper: MetadataWrapper, lines: List[str]) -> None:
        super().__init__()
        self._pos = wrapper.resolve(PositionProvider)
        self._scope = wrapper.resolve(ScopeProvider)
        self._module = wrapper.module
        self._lines = lines
        self._fquotes: List[str] = []
        self._fdebug: List[bool] = []
        self._decorators: Set[int] = set()
        self._internal: Set[int] = set()
        self.calls: List[_CallInfo] = []
        self.assigns: List[_AssignInfo] = []

    def _shadowed(self, node: cst.CSTNode, names: Sequence[str]) -> Tuple[str, ...]:
        """Names that resolve, from ``node``'s scope, to something other than the builtin."""
        scope = self._scope.get(node)
        if scope is None:
            return tuple(names)  # unknown scope: be conservative
        out = []
        for name in names:
            try:
                found = scope[name]
            except Exception:
                found = ()
            if any(not isinstance(a, BuiltinAssignment) for a in found):
                out.append(name)
        return tuple(out)

    # -- f-strings / decorators ---------------------------------------------------------------
    def visit_FormattedString(self, node: cst.FormattedString) -> bool:
        quote = next((c for c in node.start if c in "'\""), '"')
        self._fquotes.append(quote)
        return True

    def leave_FormattedString(self, original_node: cst.FormattedString) -> None:
        self._fquotes.pop()

    def visit_FormattedStringExpression(self, node: cst.FormattedStringExpression) -> bool:
        self._fdebug.append(node.equal is not None)
        return True

    def leave_FormattedStringExpression(self, original_node: cst.FormattedStringExpression) -> None:
        self._fdebug.pop()

    def visit_Decorator(self, node: cst.Decorator) -> None:
        self._decorators.add(id(node.decorator))

    # -- subscript assignments (assignment sinks) ---------------------------------------------
    def visit_Assign(self, node: cst.Assign) -> None:
        wrapped: List[str] = []
        if isinstance(node.value, cst.Call):
            inner, ids, _internal = _peel(node.value)
            if _is_passthrough(inner):
                wrapped = ids
        for target in node.targets:
            sub = target.target
            if not isinstance(sub, cst.Subscript) or len(sub.slice) != 1:
                continue
            index = sub.slice[0].slice
            if not isinstance(index, cst.Index) or not isinstance(index.value, (cst.SimpleString,
                                                                                cst.ConcatenatedString)):
                continue
            try:
                key = ast.literal_eval(self._module.code_for_node(index.value))
            except (ValueError, SyntaxError):
                continue
            pos = self._pos.get(sub)
            if pos is None or not isinstance(key, str):
                continue
            self.assigns.append(_AssignInfo(
                node=node,
                start=(pos.start.line, self._byte_col(pos.start.line, pos.start.column)),
                end=(pos.end.line, self._byte_col(pos.end.line, pos.end.column)),
                container=normalise_call(self._module.code_for_node(sub.value)), key=key, wrapped_ids=wrapped,
            ))

    # -- calls -------------------------------------------------------------------------------
    def _byte_col(self, line: int, char_col: int) -> int:
        try:
            text = self._lines[line - 1]
        except IndexError:
            return char_col
        return len(text[:char_col].encode("utf-8", "surrogatepass"))

    def visit_Call(self, node: cst.Call) -> None:
        pos = self._pos.get(node)
        if pos is None or id(node) in self._internal:
            return
        inner, ids, internal = _peel(node)
        for n in internal:
            self._internal.add(id(n))
        if _is_wrap_call(node):
            return  # the wrapper machinery itself, not an application call
        text = self._module.code_for_node(inner)
        probe_names = ["globals", "locals"] + ([inner.value] if isinstance(inner, cst.Name) else [])
        self.calls.append(_CallInfo(
            node=node,
            start=(pos.start.line, self._byte_col(pos.start.line, pos.start.column)),
            end=(pos.end.line, self._byte_col(pos.end.line, pos.end.column)),
            func_expr=inner, func_text=normalise_call(text), wrapped_ids=ids,
            fquotes=tuple(self._fquotes), fdebug=any(self._fdebug),
            shadowed=self._shadowed(node, probe_names), scope_known=node in self._scope,
            is_decorator=id(node) in self._decorators,
        ))


# --------------------------------------------------------------------------------------------
# resolution
# --------------------------------------------------------------------------------------------

def _resolve(sink: SinkTarget, calls: Sequence[_CallInfo]) -> _CallInfo:
    """The one call bound to ``sink`` or :class:`InstrumentError` (never guesses)."""
    for ci in calls:
        if sink.sink_id and sink.sink_id in ci.wrapped_ids:
            return ci
    named = [(name_rank(ci.func_text, sink.call), ci) for ci in calls]
    named = [(r, ci) for r, ci in named if r > 0]
    if not named:
        near = [ci for ci in calls if ci.start[0] <= sink.line <= ci.end[0]]
        if not near:
            return _fail("no call expression covers line %d" % sink.line)
        return _fail("no call named %r at line %d" % (sink.call, sink.line))
    last = sink.end_line or sink.line
    # 1. exact span when columns are known
    if sink.col is not None:
        at = [(r, ci) for r, ci in named if ci.start == (sink.line, sink.col)
              and (sink.end_col is None or ci.end == (last, sink.end_col))]
        if len(at) == 1:
            return at[0][1]
        if len(at) > 1:
            return _fail("%d calls share the span at %d:%d" % (len(at), sink.line, sink.col))
    # 2. line span
    inside = [(r, ci) for r, ci in named if ci.start[0] <= sink.line <= ci.end[0]]
    if not inside:
        return _fail("no call named %r covers line %d" % (sink.call, sink.line))

    def tier(ci: _CallInfo) -> int:
        if ci.start[0] == sink.line and (sink.end_line is None or ci.end[0] == last):
            return 2
        return 1 if ci.start[0] == sink.line else 0
    scored = sorted(((tier(ci), r, ci) for r, ci in inside), key=lambda t: (-t[0], -t[1]))
    best = [t for t in scored if (t[0], t[1]) == (scored[0][0], scored[0][1])]
    if sink.col is not None and best[0][1] < 3:
        return _fail("no call named %r at %d:%d" % (sink.call, sink.line, sink.col))
    if len(best) > 1:
        return _fail("ambiguous: %d calls named %r match line %d" % (len(best), sink.call, sink.line))
    return best[0][2]


def _fail(reason: str) -> _CallInfo:
    raise InstrumentError(reason)


def _resolve_assign(sink: SinkTarget, assigns: Sequence[_AssignInfo]) -> _AssignInfo:
    """The one subscript assignment bound to the assignment sink ``sink`` or :class:`InstrumentError`."""
    planned = subscript_sink(sink.call)
    if planned is None:
        raise InstrumentError("%r is no subscript sink" % (sink.call,))
    container, key = planned
    same_key = [ai for ai in assigns if ai.key.lower() == key.lower()]
    for ai in same_key:
        if sink.sink_id and sink.sink_id in ai.wrapped_ids:
            return ai
    named = [ai for ai in same_key if name_rank(ai.container, container) > 0]
    if not named:
        raise InstrumentError("no assignment to %s[%r] at line %d" % (container, key, sink.line))
    if sink.col is not None:
        at = [ai for ai in named if ai.start == (sink.line, sink.col)]
        if len(at) == 1:
            return at[0]
        if len(at) > 1:
            raise InstrumentError("%d assignments share the span at %d:%d" % (len(at), sink.line, sink.col))
    on_line = [ai for ai in named if ai.start[0] == sink.line]
    if len(on_line) == 1:
        return on_line[0]
    if not on_line:
        raise InstrumentError("no assignment to %s[%r] at line %d" % (container, key, sink.line))
    raise InstrumentError("ambiguous: %d assignments to %s[%r] at line %d" % (len(on_line), container, key,
                                                                              sink.line))


# --------------------------------------------------------------------------------------------
# rewriting
# --------------------------------------------------------------------------------------------

def _literal(text: str, fquotes: Tuple[str, ...]) -> cst.SimpleString:
    if not fquotes:
        return cst.SimpleString(ascii(text))
    if not _FSTRING_SAFE.match(text):
        raise InstrumentError("call inside an f-string and %r cannot be quoted there" % (text[:40],))
    for q in ("'", '"'):
        if q not in fquotes:
            return cst.SimpleString(q + text + q)
    raise InstrumentError("call inside nested f-strings using both quote styles")


def _arg(value: cst.BaseExpression) -> cst.Arg:
    return cst.Arg(value=value)


def _wrap_func(sink: SinkTarget, ci: Union[_CallInfo, _AssignInfo], func: cst.BaseExpression) -> cst.Call:
    wrap_call = cst.Call(
        func=cst.Attribute(value=cst.Name(PROBE_ALIAS), attr=cst.Name("wrap")),
        args=[
            _arg(_literal(sink.sink_id, ci.fquotes)),
            _arg(_literal(sink.file, ci.fquotes)),
            _arg(cst.Integer(str(int(sink.line)))),
            _arg(_literal(sink.call, ci.fquotes)),
            _arg(cst.Integer(str(int(sink.argument_index))) if sink.argument_index is not None
                 else cst.Name("None")),
            _arg(_literal(sink.argument_keyword, ci.fquotes) if sink.argument_keyword is not None
                 else cst.Name("None")),
        ] + ([_arg(cst.Name("True"))] if getattr(sink, "observe_result", False) else []),
    )
    return cst.Call(func=wrap_call, args=[_arg(func)])


def _bare_name(expr: cst.BaseExpression) -> Optional[str]:
    if isinstance(expr, cst.Name):
        return expr.value
    if (isinstance(expr, cst.Attribute) and isinstance(expr.value, cst.Name)
            and expr.value.value in ("builtins", "__builtins__")):
        return expr.attr.value
    return None


def _check_frame_sensitivity(ci: _CallInfo) -> Optional[str]:
    """Reason to refuse (frame-dependent callee) or None."""
    text = ci.func_text
    name = _bare_name(ci.func_expr)
    if text in _FRAME_DOTTED:
        return "callee %s depends on the caller's frame" % text
    if isinstance(ci.func_expr, cst.Name) and name not in ci.shadowed:
        if name in _FRAME_BARE_ALWAYS:
            return "builtin %s() depends on the caller's frame" % name
        if name in _FRAME_BARE_NOARGS and not ci.node.args:
            return "builtin %s() without arguments depends on the caller's frame" % name
    return None


def _implicit_namespace_args(ci: _CallInfo) -> Optional[Tuple[int, List[cst.Arg]]]:
    """For bare ``eval``/``exec``: (insert position, extra args) so the namespace stays the caller's."""
    name = _bare_name(ci.func_expr)
    if name not in ("eval", "exec"):
        return None
    if isinstance(ci.func_expr, cst.Name) and not ci.scope_known:
        raise InstrumentError("cannot decide whether %s() is the builtin (unknown scope)" % name)
    if isinstance(ci.func_expr, cst.Name) and name in ci.shadowed:
        return None  # a user-defined eval/exec, not the builtin
    args = list(ci.node.args)
    if any(a.star for a in args):
        raise InstrumentError("%s() with starred arguments: implicit namespace cannot be reproduced" % name)
    positional = [a for a in args if a.keyword is None]
    keywords = {a.keyword.value for a in args if a.keyword is not None}
    p = len(positional)
    if p >= 2 or "globals" in keywords:
        return None
    if p == 0:
        raise InstrumentError("%s() without positional source: implicit namespace cannot be reproduced" % name)
    extras = [_arg(cst.Call(func=cst.Name("globals")))]
    if "locals" not in keywords:
        extras.append(_arg(cst.Call(func=cst.Name("locals"))))
    for n in ("globals", "locals"):
        if n in ci.shadowed:
            raise InstrumentError("%s is shadowed here; cannot add explicit namespace" % n)
    return p, extras


class _Rewriter(cst.CSTTransformer):
    def __init__(self, plan: Dict[int, List[Tuple[SinkTarget, _CallInfo]]],
                 extras: Dict[int, Tuple[int, List[cst.Arg]]],
                 assign_plan: Optional[Dict[int, List[Tuple[SinkTarget, _AssignInfo]]]] = None) -> None:
        super().__init__()
        self._plan = plan
        self._extras = extras
        self._assign_plan = assign_plan or {}

    def leave_Assign(self, original_node: cst.Assign, updated_node: cst.Assign) -> cst.Assign:
        items = self._assign_plan.get(id(original_node))
        if not items:
            return updated_node
        value = updated_node.value
        if isinstance(value, cst.Tuple) and not value.lpar:
            # `x[k] = a, b` assigns a tuple: as one argument it needs its parentheses
            value = value.with_changes(lpar=[cst.LeftParen()], rpar=[cst.RightParen()])
        func: cst.BaseExpression = cst.Attribute(value=cst.Name(PROBE_ALIAS), attr=cst.Name(PASSTHROUGH))
        for sink, ai in items:
            func = _wrap_func(sink, ai, func)
        return updated_node.with_changes(value=cst.Call(func=func, args=[_arg(value)]))

    def leave_Call(self, original_node: cst.Call, updated_node: cst.Call) -> cst.BaseExpression:
        items = self._plan.get(id(original_node))
        if not items:
            return updated_node
        args = list(updated_node.args)
        extra = self._extras.get(id(original_node))
        if extra is not None:
            at, new_args = extra
            if at == len(args):  # appended at the end: keep the closing whitespace after the last arg
                tail_ws = args[-1].whitespace_after_arg
                args[-1] = args[-1].with_changes(whitespace_after_arg=cst.SimpleWhitespace(""))
                new_args[-1] = new_args[-1].with_changes(whitespace_after_arg=tail_ws)
            args = args[:at] + new_args + args[at:]
        func = updated_node.func
        for sink, ci in items:
            func = _wrap_func(sink, ci, func)
        return updated_node.with_changes(func=func, args=args)


# --------------------------------------------------------------------------------------------
# module-level import insertion
# --------------------------------------------------------------------------------------------

def _probe_import() -> cst.BaseSmallStatement:
    return cst.Import(names=[cst.ImportAlias(
        name=cst.Name(PROBE_MODULE), asname=cst.AsName(name=cst.Name(PROBE_ALIAS)))])


def _has_probe_import(module: cst.Module) -> bool:
    for stmt in module.body:
        if isinstance(stmt, cst.SimpleStatementLine):
            for small in stmt.body:
                if isinstance(small, cst.Import):
                    for alias in small.names:
                        if (isinstance(alias.name, cst.Name) and alias.name.value == PROBE_MODULE
                                and alias.asname is not None
                                and isinstance(alias.asname.name, cst.Name)
                                and alias.asname.name.value == PROBE_ALIAS):
                            return True
    return False


def _is_docstring(stmt: cst.CSTNode) -> bool:
    return (isinstance(stmt, cst.SimpleStatementLine) and len(stmt.body) >= 1
            and isinstance(stmt.body[0], cst.Expr)
            and isinstance(stmt.body[0].value, (cst.SimpleString, cst.ConcatenatedString)))


def _is_future(stmt: cst.CSTNode) -> bool:
    if not isinstance(stmt, cst.SimpleStatementLine):
        return False
    return any(isinstance(s, cst.ImportFrom) and isinstance(s.module, cst.Name)
               and s.module.value == "__future__" and not s.relative for s in stmt.body)


def _insert_import(module: cst.Module) -> cst.Module:
    body = list(module.body)
    header_end = -1
    idx = 0
    if body and _is_docstring(body[0]):
        header_end = 0
        idx = 1
    while idx < len(body) and _is_future(body[idx]):
        header_end = idx
        idx += 1
    if header_end >= 0:
        line = cast(cst.SimpleStatementLine, body[header_end])
        body[header_end] = line.with_changes(body=list(line.body) + [_probe_import()])
    elif body and isinstance(body[0], cst.SimpleStatementLine):
        line = body[0]
        body[0] = line.with_changes(body=[_probe_import()] + list(line.body))
    else:
        body.insert(0, cst.SimpleStatementLine(body=[_probe_import()]))
    return module.with_changes(body=body)


def _first_difference(old: List[str], new: List[str]) -> int:
    for i, (a, b) in enumerate(zip(old, new)):
        if a != b:
            return i
    return min(len(old), len(new))


# --------------------------------------------------------------------------------------------
# public API
# --------------------------------------------------------------------------------------------

def instrument_source(source: Union[bytes, str], sinks: Sequence[SinkTarget], *,
                      py_version: Tuple[int, int] = (3, 9)) -> SourceResult:
    """Instrument the calls of ``sinks`` (all targeting this one file) in ``source``.

    ``py_version`` is the interpreter that will run the sandbox copy; it only gates constructs whose
    rewritten form is invalid on older versions (call decorators before 3.9).
    """
    raw = source.encode("utf-8") if isinstance(source, str) else source
    result = SourceResult(data=raw)
    try:
        module = cst.parse_module(raw)
        wrapper = MetadataWrapper(module)
    except Exception as exc:  # parse errors, undecodable source
        reason = "cannot parse: %s" % (str(exc).splitlines()[0] if str(exc) else type(exc).__name__)
        result.failed = [(s.sink_id, reason) for s in sinks]
        return result
    code = wrapper.module.code
    lines = _LINE_SPLIT.split(code)
    collector = _Collector(wrapper, lines)
    wrapper.module.visit(collector)

    plan: Dict[int, List[Tuple[SinkTarget, _CallInfo]]] = {}
    extras: Dict[int, Tuple[int, List[cst.Arg]]] = {}
    assign_plan: Dict[int, List[Tuple[SinkTarget, _AssignInfo]]] = {}
    for sink in sinks:
        try:
            if not sink.sink_id:
                raise InstrumentError("sink without sink_id")
            if sink.line <= 0:
                raise InstrumentError("invalid line %r" % (sink.line,))
            if subscript_sink(sink.call) is not None:
                ai = _resolve_assign(sink, collector.assigns)
                if sink.sink_id in ai.wrapped_ids:
                    result.rewritten.append(sink.sink_id)  # idempotent: already instrumented
                    continue
                items = assign_plan.setdefault(id(ai.node), [])
                if not any(prev.sink_id == sink.sink_id for prev, _ in items):
                    _wrap_func(sink, ai, cst.Name(PASSTHROUGH))   # every literal can be emitted
                    items.append((sink, ai))
                continue
            ci = _resolve(sink, collector.calls)
            if sink.sink_id in ci.wrapped_ids:
                result.rewritten.append(sink.sink_id)  # idempotent: already instrumented
                continue
            if ci.fdebug:
                raise InstrumentError("call inside an f-string '=' replacement field (its source text is printed)")
            if ci.is_decorator and py_version < (3, 9):
                raise InstrumentError("decorator call cannot be wrapped before Python 3.9")
            refusal = _check_frame_sensitivity(ci)
            if refusal:
                raise InstrumentError(refusal)
            key = id(ci.node)
            if any(prev.sink_id == sink.sink_id for prev, _ in plan.get(key, [])):
                continue  # duplicate sink entry for the same call
            if key not in extras:
                implicit = _implicit_namespace_args(ci)
                if implicit is not None:
                    extras[key] = implicit
            # validate that every literal can be emitted here before committing
            _wrap_func(sink, ci, ci.func_expr)
            plan.setdefault(key, []).append((sink, ci))
        except InstrumentError as exc:
            result.failed.append((sink.sink_id, str(exc)))
    for items in plan.values():
        result.rewritten.extend(s.sink_id for s, _ in items)
    for assigned in assign_plan.values():
        result.rewritten.extend(s.sink_id for s, _ in assigned)
    needs_import = bool(plan) or bool(assign_plan) or any(ci.wrapped_ids for ci in collector.calls)
    if not plan and not assign_plan and not (needs_import and not _has_probe_import(wrapper.module)):
        return result
    new_module = (wrapper.module.visit(_Rewriter(plan, extras, assign_plan)) if plan or assign_plan
                  else wrapper.module)
    if needs_import and not _has_probe_import(new_module):
        new_module = _insert_import(new_module)
    new_code = new_module.code
    new_lines = _LINE_SPLIT.split(new_code)
    if len(new_lines) == len(lines) + 1:
        at = _first_difference(lines, new_lines)
        result.line_shift = (at + 1, 1)
    result.data = new_module.bytes
    result.changed = result.data != raw
    return result


def _normalise_rel(file: str, root: Path) -> str:
    text = (file or "").replace("\\", "/")
    p = PurePosixPath(text)
    if p.is_absolute():
        try:
            return str(PurePosixPath(Path(text).resolve().relative_to(root.resolve())))
        except (ValueError, OSError):
            raise InstrumentError("path %r is outside the project root" % file)
    parts = [x for x in p.parts if x not in ("", ".")]
    if not parts or ".." in parts:
        raise InstrumentError("path %r escapes the project root" % file)
    return "/".join(parts)


def _inside(child: Path, root: Path) -> bool:
    try:
        return os.path.commonpath([str(child), str(root)]) == str(root)
    except ValueError:
        return False


def _atomic_write(path: Path, data: bytes) -> None:
    st = path.stat()
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".pyspector-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, st.st_mode & 0o7777 | 0o200)
        os.replace(tmp, str(path))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def instrument_file(path: Path, sinks: Sequence[SinkTarget], *,
                    py_version: Tuple[int, int] = (3, 9)) -> SourceResult:
    """Instrument ``path`` in place (atomically; hard links are broken, never written through)."""
    data = Path(path).read_bytes()
    result = instrument_source(data, sinks, py_version=py_version)
    if result.changed:
        _atomic_write(Path(path), result.data)
    return result


def instrument_tree(root: Path, sinks: Sequence[SinkTarget], *,
                    py_version: Tuple[int, int] = (3, 9)) -> TreeResult:
    """Instrument every sink in the sandbox copy rooted at ``root`` (sinks grouped per file)."""
    root = Path(root).resolve()
    out = TreeResult()
    by_file: Dict[str, List[SinkTarget]] = {}
    for sink in sinks:
        try:
            rel = _normalise_rel(sink.file, root)
        except InstrumentError as exc:
            out.failed.append((sink.sink_id, str(exc)))
            continue
        if not rel.endswith((".py", ".pyw")):
            out.failed.append((sink.sink_id, "not a Python source file: %s" % rel))
            continue
        by_file.setdefault(rel, []).append(sink)
    for rel, group in by_file.items():
        path = root / rel
        try:
            real = path.resolve()
        except OSError:
            real = path
        if not path.is_file():
            out.failed.extend((s.sink_id, "file not found: %s" % rel) for s in group)
            continue
        if not _inside(real, root):
            out.failed.extend((s.sink_id, "%s resolves outside the project root" % rel) for s in group)
            continue
        # the wrapper records the normalised relative path, not whatever spelling the sink used
        norm_group = [_with_file(s, rel) for s in group]
        try:
            res = instrument_file(path, norm_group, py_version=py_version)
        except OSError as exc:
            out.failed.extend((s.sink_id, "cannot write %s: %s" % (rel, exc)) for s in group)
            continue
        out.rewritten.extend(res.rewritten)
        out.failed.extend(res.failed)
        if res.changed:
            out.files.append(rel)
        if res.line_shift:
            out.line_shifts[rel] = res.line_shift
    return out


def _with_file(sink: SinkTarget, rel: str) -> SinkTarget:
    if sink.file == rel:
        return sink
    return SinkTarget.from_dict({**sink.to_dict(), "file": rel})
