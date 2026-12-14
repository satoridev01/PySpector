"""Operator ``safe-parse-instead-of-eval`` (family ``code-injection``).

Replaces ``eval(<request value>)`` by a *parser* of exactly the data the code expects, chosen from the usage
contract::

    int(eval(request.args["n"]))                 ->  int(request.args["n"])                 (numeric wrapper)
    float(eval(x))                               ->  float(x)
    n = eval(request.args.get("n", "2"))         ->  n = _safe_literal_eval(request.args.get("n", "2"))
    cfg = eval(body); cfg["k"]                   ->  cfg = _safe_literal_eval(body); cfg["k"]  (container usage)

How
    * ``int(eval(x))`` / ``float(eval(x))``: the wrapper IS the contract; ``eval`` is dropped and the value is
      parsed strictly by the wrapper itself (``int("0x10")`` and ``int("3.7")`` are rejected instead of
      evaluated).
    * Otherwise the value is a Python *data literal*: ``ast.literal_eval`` through a tiny injected helper
      ``_safe_literal_eval`` that also (``strict_types``, default) accepts only ``None``/``bool``/``int``/
      ``float``/``str`` and ``list``/``tuple``/``dict`` of them (no ``bytes``, ``complex``, ``set``),
      decodes ``bytes`` input, and turns ``RecursionError``/``MemoryError`` of hostile nesting into
      ``ValueError``.  The helper imports ``ast`` inside itself, so no module-level name can clash.

Contract inference (never guessed)
    ``parser="auto"`` needs POSITIVE evidence that the value is data and not an expression: a numeric wrapper,
    a constant fallback that is a valid literal (``request.args.get("n", "2")``, ``... or "[]"``), or the result
    being used as a container (subscripted, iterated, ``.items()``...).  An explicit ``parser`` (recipe) skips
    the need for positive evidence but never the negative evidence below.

Refuses (:class:`NoSafeFix`)
    * ``exec`` / ``compile`` / ``ImageMath.eval`` sinks (statements/programs have no data parser);
    * ``eval(x, globals[, locals])`` (the expression uses names), starred/keyword arguments, a shadowed
      ``eval``/``int``/``float``;
    * the evaluated text is built from constant text (``"[" + x + "]"``, ``"%s*2" % x``): the code computes;
    * a constant fallback is not accepted by the chosen parser (``request.args.get("e", "1+1")``): the
      application relies on expression evaluation (a calculator), which no parser preserves;
    * ``parser="auto"`` without any positive evidence.

Parameters (typed, recipe-selectable)
    ``parser`` (``auto`` | ``literal`` | ``int`` | ``float`` | ``json``, default ``auto``), ``strict_types``
    (bool, default ``True``; ``False`` uses ``ast.literal_eval`` directly with ``import ast``).

Behavioural notes (also reported in ``Edit.notes``)
    Inputs that are not literals (``1+1``, names, calls, attribute access) raise ``ValueError``/``SyntaxError``
    instead of being evaluated; ``int()``/``float()`` accept decimal text only.
"""
from __future__ import annotations

import ast
from typing import Any, Dict, List, Optional, Tuple

import libcst as cst

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.operators.template import builtin_shadowed, insert_helper
from pyspector.fix.registry import validate_params

OPERATOR_ID = "safe-parse-instead-of-eval"

HELPER_NAME = "_safe_literal_eval"
HELPER_SOURCE = '''def _safe_literal_eval(value):
    """Parse a Python literal like ``eval`` would for data, but never execute code (strict types)."""
    import ast
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8")
    if not isinstance(value, str):
        raise TypeError("expected text, got %s" % type(value).__name__)
    try:
        result = ast.literal_eval(value.strip())
    except (RecursionError, MemoryError):
        raise ValueError("literal is nested too deeply")
    pending = [result]
    while pending:
        item = pending.pop()
        if isinstance(item, (list, tuple)):
            pending.extend(item)
        elif isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif item is not None and not isinstance(item, (bool, int, float, str)):
            raise ValueError("unsupported literal type: %s" % type(item).__name__)
    return result
'''

_CONTAINER_METHODS = frozenset({
    "items", "keys", "values", "get", "append", "extend", "pop", "update", "setdefault", "index", "count",
})
_CONTAINER_FUNCS = frozenset({"len", "sorted", "list", "dict", "tuple", "set", "sum", "max", "min", "enumerate",
                              "zip", "reversed"})
_DEFAULT_CALLS = frozenset({"get", "getlist", "getenv", "pop", "setdefault"})
_UNSUPPORTED_SINKS = {
    "exec": "exec() runs statements: there is no data parser that preserves it",
    "compile": "compile() builds code objects: there is no data parser that preserves it",
    "ImageMath.eval": "ImageMath.eval evaluates an image-math expression language, not a data literal",
}


def literal_defaults(expr: cst.BaseExpression) -> List[str]:
    """Constant string fallbacks of ``expr``: ``x.get(k, "d")``/``default="d"``, ``... or "d"``,
    ``"d" if c else y`` (the documented sample of what the value normally looks like)."""
    found: List[str] = []

    class _V(cst.CSTVisitor):
        def visit_Call(self, node: cst.Call) -> None:
            func = node.func
            name = func.attr.value if isinstance(func, cst.Attribute) else (
                func.value if isinstance(func, cst.Name) else "")
            if name in _DEFAULT_CALLS:
                positional = [a for a in node.args if a.keyword is None and not a.star]
                if len(positional) >= 2:
                    lit = cstutil.literal_value(positional[1].value)
                    if lit is not None:
                        found.append(lit)
                for a in node.args:
                    if a.keyword is not None and a.keyword.value == "default":
                        lit = cstutil.literal_value(a.value)
                        if lit is not None:
                            found.append(lit)

        def visit_BooleanOperation(self, node: cst.BooleanOperation) -> None:
            if isinstance(node.operator, cst.Or):
                lit = cstutil.literal_value(node.right)
                if lit is not None:
                    found.append(lit)

        def visit_IfExp(self, node: cst.IfExp) -> None:
            for branch in (node.body, node.orelse):
                lit = cstutil.literal_value(branch)
                if lit is not None:
                    found.append(lit)

    expr.visit(_V())
    return found


ARITHMETIC_HELPER_NAME = "_safe_arithmetic"
ARITHMETIC_HELPER_SOURCE = '''def _safe_arithmetic(value):
    """Evaluate an arithmetic expression of numbers (``7*7``, ``(1+2)/3``, ``-2**3``) as ``eval`` would, and nothing
    else: names, calls, attributes, strings and other operators raise ``ValueError``; so do outsized results."""
    import ast
    import operator
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8")
    if not isinstance(value, str):
        raise TypeError("expected text, got %s" % type(value).__name__)
    if len(value) > 1000:
        raise ValueError("expression is too long")
    binary = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
              ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: operator.pow}
    unary = {ast.UAdd: operator.pos, ast.USub: operator.neg}

    def evaluate(node, depth):
        if depth > 50:
            raise ValueError("expression is nested too deeply")
        if isinstance(node, ast.Constant) and type(node.value) in (int, float):
            result = node.value
        elif isinstance(node, ast.UnaryOp) and type(node.op) in unary:
            result = unary[type(node.op)](evaluate(node.operand, depth + 1))
        elif isinstance(node, ast.BinOp) and type(node.op) in binary:
            left, right = evaluate(node.left, depth + 1), evaluate(node.right, depth + 1)
            if isinstance(node.op, ast.Pow) and abs(right) > 100:
                raise ValueError("exponent is too large")
            result = binary[type(node.op)](left, right)
        else:
            raise ValueError("only numbers and arithmetic operators are evaluated")
        if isinstance(result, int) and result.bit_length() > 4096:
            raise ValueError("result is too large")
        return result

    return evaluate(ast.parse(value.strip(), mode="eval").body, 0)
'''
_ARITHMETIC_NAMESPACE: Dict[str, Any] = {}
exec(compile(ARITHMETIC_HELPER_SOURCE, "<safe-arithmetic>", "exec"), _ARITHMETIC_NAMESPACE)


def _accepts(parser: str, text: str) -> bool:
    try:
        if parser == "arithmetic":
            _ARITHMETIC_NAMESPACE[ARITHMETIC_HELPER_NAME](text)
        elif parser == "int":
            int(text)
        elif parser == "float":
            float(text)
        elif parser == "json":
            import json
            json.loads(text)
        else:
            ast.literal_eval(text.strip())
    except Exception:
        return False
    return True


def _builtin_eval_calls(parsed: cstutil.ParsedSource) -> int:
    return sum(1 for c, _ in parsed.calls() if isinstance(c.func, cst.Name) and c.func.value == "eval"
               and parsed.is_builtin(c.func))


class SafeParseOperator(FixOperator):
    id = OPERATOR_ID
    families = ("code-injection",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "parser": {
                "type": "string",
                "enum": ["auto", "literal", "int", "float", "json", "arithmetic"],
                "default": "auto",
                "description": "how the value is parsed instead of evaluated (auto = inferred from the usage "
                               "contract, refusing when it cannot be inferred)",
            },
            "strict_types": {
                "type": "boolean",
                "default": True,
                "description": "literal parser: accept only None/bool/int/float/str and list/tuple/dict of them",
            },
        },
        "additionalProperties": False,
    }
    priority = 10
    native_preconditions = ("value-type-inferable",)

    def describe(self) -> str:
        return ("Parse the value with ast.literal_eval / int() / float() / json.loads (strict types) instead of "
                "evaluating it with eval()")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        sink = (ctx.descriptor.sink.call or "").replace(" ", "")
        if sink in _UNSUPPORTED_SINKS:
            raise NoSafeFix(_UNSUPPORTED_SINKS[sink], self.id)
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)

        def accept(call: cst.Call) -> bool:
            return isinstance(call.func, cst.Name) and call.func.value == "eval"

        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col, accept)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
        if not parsed.is_builtin(call.func):  # type: ignore[arg-type]
            raise NoSafeFix("'eval' is not the builtin at this call site", self.id)
        if cstutil.has_star_args(call):
            raise NoSafeFix("eval() is called with *args/**kwargs", self.id)
        if len(call.args) != 1 or call.args[0].keyword is not None:
            raise NoSafeFix("eval() with an explicit namespace or keyword: the expression uses names, which no "
                            "data parser preserves", self.id)
        arg = call.args[0]
        self._check_descriptor_argument(ctx, arg)
        if cstutil.comments_in(call):
            raise NoSafeFix("comments inside the eval() call would be lost", self.id)
        value = arg.value
        self._reject_built_code(parsed, value)
        wrapper = self._numeric_wrapper(parsed, call)
        documented = [str(v) for v in (ctx.facts.get("documented_values") or []) if isinstance(v, str)]
        return Match(
            operator=self.id, file=ctx.file, node=wrapper[0] if wrapper else call,
            description="eval(%s) -> strict parser" % parsed.code_for(value)[:40],
            info={"parsed": parsed, "call": call, "arg": arg, "wrapper": wrapper, "value": value,
                  "documented": documented},
        )

    def _check_descriptor_argument(self, ctx: MatchContext, arg: cst.Arg) -> None:
        info = ctx.descriptor.sink.argument
        if info.receiver:
            raise NoSafeFix("the dangerous part is the call receiver, not the evaluated text", self.id)
        if info.index is not None and info.index != 0:
            raise NoSafeFix("the dangerous argument (index %d) is not the evaluated text" % info.index, self.id)
        span = ctx.argument_span()
        if span is not None:
            arg_span = ctx.parsed.span(arg.value)
            if not arg_span.overlaps(span) and arg_span != span:
                raise NoSafeFix("the dangerous argument is not the evaluated expression", self.id)

    def _reject_built_code(self, parsed: cstutil.ParsedSource, value: cst.BaseExpression) -> None:
        """Refuse when the evaluated text is assembled from constant text (the code computes, not parses)."""
        for expr in self._value_expressions(parsed, value):
            try:
                build = cstutil.analyze_string_build(expr, parsed.imported_name)
            except cstutil.StringFormError:
                continue
            if build.kind != "literal" and any(p.kind == "lit" and p.text for p in build.parts):
                raise NoSafeFix("the evaluated text is built from constant text and values (%s): the code "
                                "computes an expression, which no data parser preserves" % build.kind, self.id)

    def _value_expressions(self, parsed: cstutil.ParsedSource, value: cst.BaseExpression) -> List[cst.BaseExpression]:
        """``value`` itself plus, for a local name, every expression assigned to it."""
        out: List[cst.BaseExpression] = [value]
        if isinstance(value, cst.Name):
            scope = parsed.scope_of(value)
            try:
                assigns = list(scope[value.value]) if scope is not None else []
            except Exception:
                assigns = []
            for a in assigns:
                if not isinstance(a.node, cst.Name):
                    continue
                target = parsed.parent_of(a.node)
                assign = parsed.parent_of(target) if isinstance(target, cst.AssignTarget) else None
                if isinstance(assign, cst.Assign):
                    out.append(assign.value)
        return out

    def _numeric_wrapper(self, parsed: cstutil.ParsedSource, call: cst.Call
                         ) -> Optional[Tuple[cst.Call, str]]:
        """``(outer call, 'int'|'float')`` for ``int(eval(x))`` / ``float(eval(x))`` (builtins, one argument)."""
        arg = parsed.parent_of(call)
        outer = parsed.parent_of(arg) if isinstance(arg, cst.Arg) else None
        if not (isinstance(outer, cst.Call) and isinstance(outer.func, cst.Name)
                and outer.func.value in ("int", "float") and len(outer.args) == 1
                and outer.args[0] is arg and arg.keyword is None and not arg.star):
            return None
        if builtin_shadowed(parsed, outer, outer.func.value):
            raise NoSafeFix("the builtin %r is shadowed at the call site" % outer.func.value, self.id)
        return outer, outer.func.value

    # ---------------------------------------------------------------------------------------
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        try:
            return self._apply(match, params)
        except cst.CSTValidationError as exc:       # an unexpected tree shape: refuse, never emit broken code
            raise NoSafeFix("the rewritten tree is not valid: %s" % str(exc).splitlines()[0], self.id)

    def _apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        arg: cst.Arg = info["arg"]
        value: cst.BaseExpression = info["value"]
        wrapper: Optional[Tuple[cst.Call, str]] = info["wrapper"]
        requested = str(params["parser"])
        unwrap = False
        if wrapper is not None and requested in ("int", "float") and requested != wrapper[1]:
            raise NoSafeFix("the parser %r contradicts the %s(...) wrapper around the eval()" % (
                requested, wrapper[1]), self.id)
        arithmetic = requested == "auto" and wrapper is None and self._documents_arithmetic(info["documented"])
        if wrapper is not None and requested in ("auto", wrapper[1]):
            parser, unwrap = wrapper[1], True
        elif arithmetic:
            parser = "arithmetic"
        else:
            parser = "literal" if requested == "auto" else requested
        explicit = requested != "auto" or wrapper is not None or arithmetic
        self._check_evidence(parsed, call, value, parser, explicit_parser=explicit)
        if parser in ("int", "float") and builtin_shadowed(parsed, call, parser):
            raise NoSafeFix("the builtin %r is shadowed at the call site" % parser, self.id)

        notes: List[str] = []
        arg_plain = arg.with_changes(comma=cst.MaybeSentinel.DEFAULT, whitespace_after_arg=cst.SimpleWhitespace(""))
        module = parsed.module
        import_name = None
        if parser == "json":
            try:
                plan = cstutil.plan_module_import(parsed, "json", call)
            except cstutil.ImportConflict as exc:
                raise NoSafeFix(str(exc), self.id)
            import_name = plan
        if unwrap:
            assert wrapper is not None
            module = cstutil.replace_node(module, call, value)
            notes.append("%s(eval(x)) -> %s(x): the value is parsed strictly by %s() (no expression evaluation; "
                         "'0x10' and '3.7' are rejected for int)" % (parser, parser, parser))
        elif parser in ("int", "float"):
            new_call = cst.Call(func=cst.Name(parser), args=[arg_plain])
            module = cstutil.replace_node(module, call, new_call)
            notes.append("eval(x) -> %s(x): decimal text only" % parser)
        elif parser == "arithmetic":
            new_call = call.with_changes(func=cst.Name(ARITHMETIC_HELPER_NAME))
            module = cstutil.replace_node(module, call, new_call)
            try:
                module = insert_helper(module, ARITHMETIC_HELPER_SOURCE)
            except cstutil.ImportConflict as exc:
                raise NoSafeFix(str(exc), self.id)
            notes.append("eval(x) -> %s(x): the app evaluates arithmetic (its documented use is %r); numbers and "
                         "+ - * / // %% ** are evaluated as before, anything else raises ValueError"
                         % (ARITHMETIC_HELPER_NAME, info["documented"][0]))
        elif parser == "json":
            assert import_name is not None
            new_call = cst.Call(func=cstutil.attribute_node(import_name.local_name, "loads"), args=[arg_plain])
            module = cstutil.replace_node(module, call, new_call)
            if import_name.needs_insert:
                module = cstutil.add_module_import(module, "json")
            notes.append("eval(x) -> json.loads(x): strict JSON (double-quoted strings, true/false/null)")
        else:
            strict = bool(params["strict_types"])
            if strict:
                new_call = call.with_changes(func=cst.Name(HELPER_NAME))
                module = cstutil.replace_node(module, call, new_call)
                try:
                    module = insert_helper(module, HELPER_SOURCE)
                except cstutil.ImportConflict as exc:
                    raise NoSafeFix(str(exc), self.id)
                notes.append("eval(x) -> %s(x): only literals of None/bool/int/float/str/list/tuple/dict are "
                             "accepted" % HELPER_NAME)
            else:
                try:
                    plan = cstutil.plan_module_import(parsed, "ast", call)
                except cstutil.ImportConflict as exc:
                    raise NoSafeFix(str(exc), self.id)
                new_call = call.with_changes(func=cstutil.attribute_node(plan.local_name, "literal_eval"))
                module = cstutil.replace_node(module, call, new_call)
                if plan.needs_insert:
                    module = cstutil.add_module_import(module, "ast")
                notes.append("eval(x) -> ast.literal_eval(x)")
        if parser != "arithmetic":
            notes.append("non-literal input (for example '1+1') now raises ValueError/SyntaxError instead of being "
                         "evaluated")
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    @staticmethod
    def _documents_arithmetic(documented: List[str]) -> bool:
        """Whether the app's documented use of the input (a form placeholder such as ``e.g., 7*7``) is an arithmetic
        expression and not a data literal: the app evaluates arithmetic, which ``_safe_arithmetic`` preserves."""
        return any(_accepts("arithmetic", text) and not _accepts("literal", text) for text in documented)

    # -- contract evidence -------------------------------------------------------------------
    def _check_evidence(self, parsed: cstutil.ParsedSource, call: cst.Call, value: cst.BaseExpression,
                        parser: str, explicit_parser: bool) -> None:
        defaults: List[str] = []
        for expr in self._value_expressions(parsed, value):
            defaults.extend(literal_defaults(expr))
        # an empty fallback is neither an expression nor a literal: no evidence either way
        defaults = [text for text in defaults if text.strip()]
        for text in defaults:
            if not _accepts(parser, text):
                raise NoSafeFix("the fallback value %r is not accepted by the strict %s parser: the application "
                                "relies on expression evaluation" % (text[:30], parser), self.id)
        if explicit_parser:
            return
        if defaults:
            return                       # every fallback is a valid literal: documented sample of the contract
        if self._container_usage(parsed, call):
            return
        raise NoSafeFix("cannot tell data parsing from expression evaluation (no numeric wrapper, no literal "
                        "fallback, no container usage of the result): no safe parser can be chosen", self.id)

    def _container_usage(self, parsed: cstutil.ParsedSource, call: cst.Call) -> bool:
        assign = parsed.parent_of(call)
        if not (isinstance(assign, cst.Assign) and len(assign.targets) == 1
                and isinstance(assign.targets[0].target, cst.Name)):
            return False
        name = assign.targets[0].target
        scope = parsed.scope_of(name)
        try:
            assigns = list(scope[name.value]) if scope is not None else []
        except Exception:
            return False
        for a in assigns:
            if a.node is not name:
                continue
            for ref in a.references:
                parent = parsed.parent_of(ref.node)
                if isinstance(parent, cst.Subscript) and parent.value is ref.node:
                    return True
                if isinstance(parent, cst.Attribute) and parent.value is ref.node \
                        and parent.attr.value in _CONTAINER_METHODS:
                    return True
                if isinstance(parent, cst.Arg):
                    outer = parsed.parent_of(parent)
                    if isinstance(outer, cst.Call) and isinstance(outer.func, cst.Name) \
                            and outer.func.value in _CONTAINER_FUNCS:
                        return True
                if isinstance(parent, cst.For) and parent.iter is ref.node:
                    return True
                if isinstance(parent, cst.CompFor) and parent.iter is ref.node:
                    return True
        return False

    # ---------------------------------------------------------------------------------------
    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            new_parsed = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        before = _builtin_eval_calls(ctx.parsed)
        after = _builtin_eval_calls(new_parsed)
        if after >= before:
            return ["the number of eval() calls did not decrease (%d -> %d)" % (before, after)]
        return []


OPERATOR = SafeParseOperator()
