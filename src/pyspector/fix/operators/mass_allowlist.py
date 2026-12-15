"""Operator ``mass-assignment-allowlist`` (family ``mass-assignment``).

Keeps the route's write but lets through only the fields the route itself expects::

    Account(**data)                      ->  Account(**{name: value for name, value in data.items()
                                                        if name in ("username", "email")})
    Note.objects.create(**request.POST)  ->  Note.objects.create(**{name: value for name, value in request.POST.items()
                                                                    if name in ("title", "body")})

Where the allowlist comes from (never guessed)
    The fields the route names itself - the keys its handler reads off the mapping it unpacks or off the request body
    (``data["username"]``, ``data.get("email")``, ``"title" in data``, ``request.form["title"]``) - and the fields the
    model cannot store a record without (``nullable=False`` without a default, ...), each one a field the model
    declares (:mod:`pyspector.verify.model_fields`).  A route that names none of its fields gives no allowlist: the
    operator refuses rather than inventing one, and so it does when the model's fields cannot be read.

``.items()`` yields what ``**`` unpacks for the request mappings the scanner reports (a dict, Werkzeug's
``MultiDict`` and Django's ``QueryDict`` give the value ``mapping[key]`` gives), so the allowed fields reach the model
exactly as before; any other field is dropped instead of written.

Refuses (:class:`NoSafeFix`) a call that unpacks more than one mapping or also takes ``*args``, a route that names no
field, and a model whose fields cannot be read.

Python 3.9 compatible.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

import libcst as cst

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.registry import validate_params

OPERATOR_ID = "mass-assignment-allowlist"


def _code(node: cst.CSTNode) -> str:
    return cst.Module(body=[]).code_for_node(node)


def _unpacked(call: cst.Call) -> List[cst.Arg]:
    return [a for a in call.args if a.star == "**"]


def _filtered(value: cst.BaseExpression, allowed: List[str]) -> cst.BaseExpression:
    """``{name: value for name, value in <value>.items() if name in (<allowed>)}``."""
    source = _code(value)
    if not isinstance(value, (cst.Name, cst.Attribute, cst.Call, cst.Subscript)):
        source = "(%s)" % source
    names = ", ".join(cstutil.py_string_literal(name) for name in allowed)
    if len(allowed) == 1:
        names += ","
    return cst.parse_expression("{name: value for name, value in %s.items() if name in (%s)}" % (source, names))


class MassAssignmentAllowlistOperator(FixOperator):
    id = OPERATOR_ID
    families = ("mass-assignment",)
    param_schema: Dict[str, Any] = {"type": "object", "properties": {}, "additionalProperties": False}
    priority = 20

    def describe(self) -> str:
        return ("Write only the fields the route expects into the model: the mapping unpacked into it is filtered to "
                "the fields the route names and those the model requires")

    def match(self, ctx: MatchContext) -> Optional[Match]:
        from pyspector.verify.model_fields import find_model, route_named_fields

        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)
        try:
            call = cstutil.locate_call(ctx.parsed, line, col, end_line, end_col, lambda c: bool(_unpacked(c)))
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the model call: %s" % exc, self.id)
        unpacked = _unpacked(call)
        if len(unpacked) != 1 or any(a.star == "*" for a in call.args):
            raise NoSafeFix("the model call unpacks more than one mapping: which one carries the request is unknown",
                            self.id)
        model = find_model(ctx.project_root, ctx.descriptor)
        if model is None:
            raise NoSafeFix("the model's fields cannot be read from the source: no allowlist can be checked", self.id)
        named = [n for n in route_named_fields(ctx.project_root, ctx.descriptor) if model.get(n) is not None]
        if not named:
            raise NoSafeFix("the route names none of the fields of %s it expects: no allowlist can be derived from it"
                            % model.name, self.id)
        allowed = list(named) + [f.name for f in model.fields if f.required and f.name not in named]
        return Match(operator=self.id, file=ctx.file, node=unpacked[0].value,
                     description="write only %s into %s" % (", ".join(allowed), model.name),
                     info={"parsed": ctx.parsed, "arg": unpacked[0], "allowed": allowed, "model": model.name})

    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        validate_params(self.id, params)
        parsed: cstutil.ParsedSource = match.info["parsed"]
        arg: cst.Arg = match.info["arg"]
        allowed: List[str] = list(match.info["allowed"])
        module = cstutil.replace_node(parsed.module, arg.value, _filtered(arg.value, allowed))
        note = "only %s reach %s; any other field of the request is dropped" % (", ".join(allowed), match.info["model"])
        return Edit(file=match.file, new_source=module.code, notes=[note], encoding=parsed.encoding)

    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            new = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        line = ctx.sink_span()[0]
        problems: List[str] = []
        for call, span in new.calls():
            if span.line <= line <= span.end_line:
                for arg in _unpacked(call):
                    if not re.match(r"^\{\s*name\s*:\s*value\s+for\s+name\s*,\s*value\s+in\s",
                                    _code(arg.value)):
                        problems.append("the model call still unpacks the request mapping unfiltered")
        return problems


OPERATOR = MassAssignmentAllowlistOperator()
