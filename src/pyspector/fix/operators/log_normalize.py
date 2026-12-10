"""Operator ``normalize-log-crlf`` (family ``log-injection``).

Neutralises CR/LF (and other control characters) in attacker-controlled data before it reaches a logging
call, keeping the call structured (lazy ``%``-arguments stay ``%``-arguments, ``extra=``/``exc_info=``
untouched)::

    logging.info("login attempt for user %s", user)  ->  logging.info("login attempt for user %s", _log_safe(user))
    logger.warning("search: " + q)                   ->  logger.warning("search: " + _log_safe(q))
    log.error(f"bad token {token} from {ip}")        ->  log.error(f"bad token {_log_safe(token)} from {_log_safe(ip)}")
    logger.info("user %s", name)  [mode=repr]        ->  logger.info("user %r", name)

Modes (parameter ``mode``)
    ``escape`` (default): injected helper ``_log_safe(value)`` returns ``str(value)`` with CR, LF, tab, the
        other C0/C1 controls, DEL (ANSI ``ESC`` included) and U+2028/2029 turned into visible escapes
        (``\\n``, ``\\r``, ``\\x1b``...): printable values come out byte-identical.
    ``strip``: injected ``_log_strip(value)`` removes those characters.
    ``repr``: no helper; ``%s`` conversions of the literal format string become ``%r`` and f-string fields get
        ``!r`` (the value is shown quoted with escapes).  Only ``%``-arguments of a literal format string and
        f-strings are supported in this mode.

What is wrapped
    Every non-constant interpolation of the message (f-string fields, ``+`` operands, ``%`` / ``str.format``
    arguments) and every ``%s``-converted logging argument.  Numeric conversions (``%d``/``%f``...), ``%r``/``%a``
    (already escaped), literals, ``int()/len()/float()/bool()`` results and values already wrapped are left alone.
    A message that is a plain variable/expression (``logging.info(msg)``) is wrapped as a whole.

Refuses (:class:`NoSafeFix`) when the call is not recognisably a logging call, ``*args``/``**kwargs`` are used,
the format string of a ``%``-argument call is not a literal (the conversions are unknown), mapping arguments
(``%(name)s``), ``*`` widths or ``%c`` are present, the message is built *and* has format arguments, structured
keyword fields other than ``exc_info/stack_info/stacklevel/extra`` are passed (their renderer decides the
escaping), ``mode='repr'`` meets an unsupported shape, nothing remains to wrap (all constants), the helper name is
bound to something else, or comments inside the message expression would be lost.

Behavioural notes
    * The values are converted with ``str()`` when the call runs instead of lazily when the record is
      formatted (they were already evaluated at call time).
    * Output for printable values is unchanged in ``escape``/``strip`` mode; control characters change by design.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

import libcst as cst
from libcst.metadata import BuiltinAssignment

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.registry import validate_params

OPERATOR_ID = "normalize-log-crlf"

LOG_METHODS = ("debug", "info", "warning", "warn", "error", "critical", "fatal", "exception", "log")
ALLOWED_KEYWORDS = ("exc_info", "stack_info", "stacklevel", "extra")
SAFE_CALLS = ("int", "len", "float", "bool", "id", "repr", "ascii", "ord", "hash", "round", "abs")

ESCAPE_NAME = "_log_safe"
STRIP_NAME = "_log_strip"
ESCAPE_SOURCE = r'''def _log_safe(value):
    """Return ``str(value)`` with CR, LF and other control characters escaped (log-forging guard)."""
    out = []
    for ch in str(value):
        code = ord(ch)
        if code < 32 or 127 <= code < 160 or code in (0x2028, 0x2029):
            if ch == "\n":
                out.append("\\n")
            elif ch == "\r":
                out.append("\\r")
            elif ch == "\t":
                out.append("\\t")
            else:
                out.append("\\x%02x" % code if code < 256 else "\\u%04x" % code)
        else:
            out.append(ch)
    return "".join(out)
'''
STRIP_SOURCE = r'''def _log_strip(value):
    """Return ``str(value)`` without CR, LF and other control characters (log-forging guard)."""
    return "".join(ch for ch in str(value)
                   if not (ord(ch) < 32 or 127 <= ord(ch) < 160 or ord(ch) in (0x2028, 0x2029)))
'''

_SPEC_RE = re.compile(r"%(?:\((?P<key>[^)]*)\))?(?P<flags>[#0\- +]*)(?P<width>\*|\d+)?(?:\.(?P<prec>\*|\d+))?"
                      r"[hlL]?(?P<conv>[a-zA-Z%])")


def _conversions(fmt: str) -> List[str]:
    """Conversion characters of a ``%``-format string in argument order; ``ValueError`` for shapes we refuse."""
    out: List[str] = []
    pos = 0
    while True:
        i = fmt.find("%", pos)
        if i < 0:
            return out
        m = _SPEC_RE.match(fmt, i)
        if m is None:
            raise ValueError("unparsable %-format")
        if m.group("key") is not None:
            raise ValueError("mapping %(name)s conversion")
        if m.group("width") == "*" or m.group("prec") == "*":
            raise ValueError("'*' width/precision consumes an argument")
        conv = m.group("conv")
        if conv != "%":
            out.append(conv)
        pos = m.end()


class LogNormalizeOperator(FixOperator):
    id = OPERATOR_ID
    families = ("log-injection",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "mode": {
                "type": "string",
                "enum": ["escape", "strip", "repr"],
                "default": "escape",
                "description": "escape control characters visibly, strip them, or format with %r / !r",
            },
        },
        "additionalProperties": False,
    }
    priority = 10

    def describe(self) -> str:
        return ("Neutralise CR/LF and other control characters in attacker data passed to logging calls "
                "(escape/strip helper or %r), keeping lazy %-style logging")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)

        def accept(call: cst.Call) -> bool:
            return isinstance(call.func, cst.Attribute) and call.func.attr.value in LOG_METHODS

        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col, accept)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
        assert isinstance(call.func, cst.Attribute)
        if not self._is_logger(parsed, call.func.value):
            return None
        method = call.func.attr.value
        if cstutil.has_star_args(call):
            raise NoSafeFix("the call uses *args/**kwargs: the log message and arguments cannot be determined",
                            self.id)
        for arg in call.args:
            if arg.keyword is not None and arg.keyword.value not in ALLOWED_KEYWORDS:
                raise NoSafeFix("structured keyword field %r: the log renderer decides how it is escaped"
                                % arg.keyword.value, self.id)
        positional = [a for a in call.args if a.keyword is None]
        msg_pos = 1 if method == "log" else 0
        if len(positional) <= msg_pos:
            raise NoSafeFix("the logging call has no message argument", self.id)
        message = positional[msg_pos]
        rest = positional[msg_pos + 1:]
        return Match(operator=self.id, file=ctx.file, node=call,
                     description="logging %s: normalise control characters" % method,
                     info={"parsed": parsed, "call": call, "message": message, "args": rest})

    def _is_logger(self, parsed: cstutil.ParsedSource, receiver: cst.BaseExpression) -> bool:
        qualified = parsed.imported_name(receiver)
        if qualified == "logging":
            return True
        if isinstance(receiver, cst.Call) and (parsed.imported_name(receiver.func) or "") in (
                "logging.getLogger", "structlog.get_logger"):
            return True
        dotted = cstutil.dotted_name(receiver) or ""
        if "log" in dotted.lower():
            return True
        if isinstance(receiver, cst.Name):
            from pyspector.fix.operators.sql_param import _DriverResolver, _assigned_values
            scope = _DriverResolver(parsed).enclosing(receiver)
            values = _assigned_values(scope, receiver.value) + (
                _assigned_values(parsed.module, receiver.value) if scope is not parsed.module else [])
            for value in values:
                if isinstance(value, cst.Call) and (parsed.imported_name(value.func) or "") in (
                        "logging.getLogger", "structlog.get_logger", "logging.LoggerAdapter"):
                    return True
        return False

    # ---------------------------------------------------------------------------------------
    @staticmethod
    def _safe(node: cst.BaseExpression, helper: str) -> bool:
        """Values that cannot carry a control character (or are already guarded)."""
        if cstutil.literal_value(node) is not None or isinstance(node, (cst.Integer, cst.Float)):
            return True
        if isinstance(node, cst.Name) and node.value in ("None", "True", "False"):
            return True
        if isinstance(node, cst.Call) and isinstance(node.func, cst.Name):
            if node.func.value in SAFE_CALLS or (helper and node.func.value == helper):
                return True
            if node.func.value == "str" and len(node.args) == 1 and not node.args[0].star \
                    and node.args[0].keyword is None:
                return LogNormalizeOperator._safe(node.args[0].value, helper)       # str(len(x)) etc.
        return False

    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        message: cst.Arg = info["message"]
        rest: List[cst.Arg] = info["args"]
        mode: str = params["mode"]
        helper = {"escape": ESCAPE_NAME, "strip": STRIP_NAME, "repr": ""}[mode]
        if mode != "repr" and any(not isinstance(a, BuiltinAssignment)
                                  for a in cstutil._assignments_at(parsed, call, "str")):
            raise NoSafeFix("the builtin 'str' is shadowed at the call site", self.id)

        expr = message.value
        pairs: List[Tuple[cst.CSTNode, cst.CSTNode]] = []
        wrapped = 0

        def wrap(node: cst.BaseExpression) -> cst.BaseExpression:
            return cstutil.call_node(cst.Name(helper), [node])

        literal = cstutil.literal_value(expr)
        if literal is not None:
            # a literal format string: map the %-arguments to their conversions
            if not rest:
                raise NoSafeFix("the message is a constant and has no arguments: nothing to normalise", self.id)
            try:
                convs = _conversions(literal)
            except ValueError as exc:
                raise NoSafeFix("cannot map the logging arguments to conversions: %s" % exc, self.id)
            if "c" in convs:
                raise NoSafeFix("a %c conversion can print a control character from an integer/char", self.id)
            if len(convs) != len(rest):
                raise NoSafeFix("the format string has %d conversion(s) but %d argument(s) are given"
                                % (len(convs), len(rest)), self.id)
            chosen = [c == "s" and not self._safe(a.value, helper) for a, c in zip(rest, convs)]
            targets = [a for a, flag in zip(rest, chosen) if flag]
            if mode == "repr":
                pairs.append((expr, self._repr_format(expr, convs, chosen)))
                wrapped = len(targets)
            else:
                for a in targets:
                    pairs.append((a.value, wrap(a.value)))
                    wrapped += 1
        else:
            try:
                build = cstutil.analyze_string_build(expr, parsed.imported_name)
            except cstutil.NotStringBuild:
                build = None
            except cstutil.StringFormError as exc:
                raise NoSafeFix("the log message cannot be decomposed safely: %s" % exc, self.id)
            if rest and build is None:
                raise NoSafeFix("the format string is not a literal: the conversions of the logging arguments "
                                "cannot be mapped", self.id)
            if rest:
                raise NoSafeFix("the message is built from interpolation and also has format arguments: the "
                                "conversions cannot be mapped", self.id)
            if build is None:
                # a plain variable / call result used as the message
                if mode == "repr":
                    raise NoSafeFix("repr mode supports %-arguments of a literal format string and f-strings only",
                                    self.id)
                if not self._safe(expr, helper):
                    pairs.append((expr, wrap(expr)))
                    wrapped += 1
            else:
                if cstutil.comments_in(expr):
                    raise NoSafeFix("comments inside the message expression would be lost", self.id)
                if mode == "repr" and build.kind != "f-string":
                    raise NoSafeFix("repr mode supports %-arguments of a literal format string and f-strings only",
                                    self.id)
                for part in build.expressions:
                    node = part.node
                    assert node is not None
                    if part.conversion == "int" or self._safe(node, helper):
                        continue
                    if mode == "repr":
                        holder = parsed.parent_of(node)
                        if not isinstance(holder, cst.FormattedStringExpression):
                            raise NoSafeFix("repr mode: the interpolation is not an f-string field", self.id)
                        pairs.append((holder, holder.with_changes(conversion="r")))
                    else:
                        pairs.append((node, wrap(node)))
                    wrapped += 1
        if wrapped == 0:
            raise NoSafeFix("nothing to normalise: every logged value is a constant or numeric", self.id)

        module = cstutil.replace_nodes(parsed.module, pairs)
        notes: List[str] = []
        if mode == "escape":
            sources = [ESCAPE_SOURCE]
        elif mode == "strip":
            sources = [STRIP_SOURCE]
        else:
            sources = []
        for source in sources:
            try:
                module = cstutil.add_module_function(module, source)
            except cstutil.ImportConflict as exc:
                raise NoSafeFix(str(exc), self.id)
        notes.append("%d logged value(s) are %s" % (wrapped, {
            "escape": "escaped by %s (CR/LF/control characters become visible escapes)" % ESCAPE_NAME,
            "strip": "stripped of control characters by %s" % STRIP_NAME,
            "repr": "formatted with %r (shown quoted, control characters escaped)"}[mode]))
        notes.append("values are converted with str() when the call runs, not when the record is formatted")
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    def _repr_format(self, expr: cst.BaseExpression, convs: List[str], chosen: List[bool]) -> cst.BaseExpression:
        if not isinstance(expr, cst.SimpleString) or "\\" in expr.value:
            raise NoSafeFix("repr mode needs a plain single-literal format string without escapes", self.id)
        text = expr.value
        prefix_len = len(text) - len(text.lstrip("rRuU"))
        body = text[prefix_len:]
        out: List[str] = []
        pos = 0
        index = 0
        while True:
            i = body.find("%", pos)
            if i < 0:
                out.append(body[pos:])
                break
            m = _SPEC_RE.match(body, i)
            if m is None:
                raise NoSafeFix("unparsable format string", self.id)
            out.append(body[pos:m.start("conv")])
            conv = m.group("conv")
            if conv == "%":
                out.append(conv)
            else:
                out.append("r" if chosen[index] else conv)
                index += 1
            pos = m.end()
        return expr.with_changes(value=text[:prefix_len] + "".join(out))

    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        if params.get("mode", "escape") == "escape" and ESCAPE_NAME not in edit.new_source:
            return ["the escape helper is not used"]
        if params.get("mode") == "strip" and STRIP_NAME not in edit.new_source:
            return ["the strip helper is not used"]
        return []


OPERATOR = LogNormalizeOperator()
