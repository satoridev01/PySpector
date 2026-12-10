"""Operator ``orm-field-allowlist`` (family ``orm-injection``).

Closes ORM injection through attacker-controlled *field names* and raw SQL fragments of Django-style
querysets::

    Entry.objects.order_by(sort)          ->  Entry.objects.order_by(_allowed_field(sort, ("id", "title"), True))
    Entry.objects.values_list(field)      ->  Entry.objects.values_list(_allowed_field(field, ("id", "title")))
    Entry.objects.extra(order_by=[key])   ->  Entry.objects.extra(order_by=[_allowed_field(key, (...), True)])
    Entry.objects.raw("... '%s'" % title) ->  Entry.objects.raw("... %s", [str(title)])
    Entry.objects.extra(where=["a = '%s'" % v])  ->  Entry.objects.extra(where=["a = %s"], params=[str(v)])

How the allowlist is obtained (never guessed)
    1. ``allowed`` (recipe parameter, typed list of names) when given;
    2. otherwise **derived from the model**: the receiver chain of the sink (``Model.objects...``, a local
       variable assigned from one, ``module.Model``) is traced to a class in the same module or in a
       project module it imports (relative/absolute ``from x import Model``, ``__init__`` re-exports,
       abstract base classes); the class body's field declarations (``*Field(...)``, ``ForeignKey``,
       ``OneToOneField``, ``Column``, ``mapped_column``) give the names (a foreign key also contributes
       ``<name>_id``; Django models also allow ``pk`` and the implicit ``id``).
    The check is a small injected, idempotent helper ``_allowed_field(value, allowed, descending=False,
    fallback=None)``: it returns ``value`` unchanged when it is an allowed name (``-name`` too when
    ``descending``, i.e. ``order_by``/``extra(order_by=...)`` and ``allow_descending``), raises
    ``ValueError`` otherwise, or returns ``fallback`` when the recipe set one.  Relation traversals
    (``author__name``) are rejected unless listed in ``allowed``.

Raw fragments are not field names: ``raw()`` and ``extra(where=[...])`` built from interpolated values are
rewritten to ``%s`` placeholders + a parameter list with the machinery of
:mod:`pyspector.fix.operators.sql_param` (Django cursors use ``%s`` on every backend); an interpolated
*identifier* in ``raw()`` is guarded with ``allowed`` (``_allowed_identifier``).

Parameters (typed, recipe-selectable)
    ``allowed`` (array of strings, default none: derive), ``allow_descending`` (bool, default true),
    ``fallback`` (string, default none: raise; must be one of the allowed names).

Refuses (:class:`NoSafeFix`) when the model cannot be determined and no ``allowed`` list is given (receiver
is a parameter / ``self.model`` / ``get_queryset()`` / an unresolvable import, the class has no field
declarations), the dangerous argument is a constant, a ``values(**{...})`` alias form, the whole ``WHERE``
fragment (``extra(where=[cond])``) or ``select``/``tables`` mapping is request data (no
safe subset exists), the raw SQL is not a statically reconstructible build, parameters already exist but
cannot be merged, or the call shape is unsupported (``*args`` outside the dangerous argument, ...).

Behavioural notes
    * Requests with a field name outside the allowlist now fail with ``ValueError`` (Django raised
      ``FieldError`` / produced SQL errors for unknown fields anyway) or use the ``fallback``.
    * Expression objects (``F()``, ``Lower()``) passed through a *dangerous* argument are rejected; only
      the attacker-controlled argument is wrapped, other arguments stay untouched.
"""
from __future__ import annotations

import ast
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import libcst as cst
from libcst.metadata import BuiltinAssignment

from pyspector.fix import cstutil
from pyspector.fix.operators import attr_allowlist, sql_param
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.registry import validate_params

OPERATOR_ID = "orm-field-allowlist"

FIELD_METHODS = ("order_by", "values", "values_list")
ALL_METHODS = FIELD_METHODS + ("extra", "raw")

_SENSITIVE_FIELD_RE = re.compile(
    attr_allowlist._SENSITIVE_RE.pattern + r"|hash|salt|api_?key|ssn|otp|session|cvv|card_?num|signature",
    re.I)
HELPER_NAME = "_allowed_field"
HELPER_SOURCE = '''def _allowed_field(value, allowed, descending=False, fallback=None):
    """Return ``value`` when it names one of the ``allowed`` model fields (``-name`` too when ``descending``)."""
    name = value
    if descending and isinstance(name, str) and name.startswith("-"):
        name = name[1:]
    if isinstance(name, str) and name in allowed:
        return value
    if fallback is not None:
        return fallback
    raise ValueError("refusing field name %r: not in the allowlist" % (value,))
'''

_FIELD_CALLEES = {"ForeignKey", "OneToOneField", "Column", "mapped_column"}


class _Unknown(Exception):
    pass


# --------------------------------------------------------------------------------------------
# model field derivation (stdlib ast over project files; never executes anything)
# --------------------------------------------------------------------------------------------

class _ModelIndex:
    def __init__(self, project_root: Path) -> None:
        self.root = project_root
        self._cache: Dict[Path, Optional[ast.Module]] = {}

    def parse(self, path: Path) -> Optional[ast.Module]:
        if path not in self._cache:
            try:
                real = Path(os.path.realpath(str(path)))
                real.relative_to(self.root)
                self._cache[path] = ast.parse(real.read_bytes())
            except (OSError, SyntaxError, ValueError):
                self._cache[path] = None
        return self._cache[path]

    def module_file(self, from_file: Path, level: int, module: str) -> Optional[Path]:
        rel = module.replace(".", "/") if module else ""
        bases: List[Path] = []
        if level > 0:
            base = from_file.parent
            for _ in range(level - 1):
                base = base.parent
            bases.append(base)
        else:
            bases.extend([self.root, from_file.parent, self.root / "src"])
        for base in bases:
            for cand in ((base / (rel + ".py")), (base / rel / "__init__.py")) if rel else ((base / "__init__.py"),):
                if cand.is_file():
                    return cand
        return None

    def find_class(self, path: Path, name: str, depth: int = 0) -> Optional[Tuple[Path, ast.ClassDef]]:
        tree = self.parse(path)
        if tree is None or depth > 4:
            return None
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == name:
                return path, node
        for node in tree.body:
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if (alias.asname or alias.name) == name:
                        target = self.module_file(path, node.level or 0, node.module or "")
                        if target is not None and target != path:
                            found = self.find_class(target, alias.name, depth + 1)
                            if found is not None:
                                return found
        return None

    def module_for_name(self, path: Path, local: str) -> Optional[Path]:
        """File of the module that the local name ``local`` (``import x.y as local`` / ``from p import mod``) binds."""
        tree = self.parse(path)
        if tree is None:
            return None
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if (alias.asname or alias.name.split(".")[0]) == local:
                        return self.module_file(path, 0, alias.name if alias.asname else alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if (alias.asname or alias.name) == local:
                        joined = (node.module + "." if node.module else "") + alias.name
                        return self.module_file(path, node.level or 0, joined)
        return None

    def fields(self, path: Path, cls: ast.ClassDef, depth: int = 0) -> Tuple[Set[str], bool]:
        """``(field names, has explicit primary key)`` of ``cls`` including project-local base classes."""
        names: Set[str] = set()
        has_pk = False
        if depth <= 3:
            for base in cls.bases:
                base_name = base.id if isinstance(base, ast.Name) else None
                if base_name and base_name not in ("Model", "object"):
                    found = self.find_class(path, base_name)
                    if found is not None and found[1] is not cls:
                        sub, pk = self.fields(found[0], found[1], depth + 1)
                        names |= sub
                        has_pk = has_pk or pk
        for stmt in cls.body:
            target: Optional[str] = None
            value: Optional[ast.expr] = None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                target, value = stmt.targets[0].id, stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                target, value = stmt.target.id, stmt.value
            if target is None or not isinstance(value, ast.Call) or target.startswith("_"):
                continue
            callee = value.func.attr if isinstance(value.func, ast.Attribute) else (
                value.func.id if isinstance(value.func, ast.Name) else "")
            if callee in ("ManyToManyField", "relationship", "GenericRelation", "GenericForeignKey"):
                continue
            if not (callee.endswith("Field") or callee in _FIELD_CALLEES):
                continue
            names.add(target)
            if callee in ("ForeignKey", "OneToOneField"):
                names.add(target + "_id")
            for kw in value.keywords:
                if kw.arg == "primary_key" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    has_pk = True
        return names, has_pk


def _django_like(index: _ModelIndex, path: Path, cls: ast.ClassDef) -> bool:
    tree = index.parse(path)
    if tree is None:
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "django":
            return True
        if isinstance(node, ast.Import) and any(a.name.split(".")[0] == "django" for a in node.names):
            return True
    return False


# --------------------------------------------------------------------------------------------
# the operator
# --------------------------------------------------------------------------------------------

class OrmFieldAllowlistOperator(FixOperator):
    id = OPERATOR_ID
    families = ("orm-injection",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "allowed": {
                "type": "array",
                "items": {"type": "string", "minLength": 1, "maxLength": 80},
                "maxItems": 128,
                "default": [],
                "description": "field names the attacker-controlled argument may take (empty: derive them from "
                               "the model class; refuse when that is impossible)",
            },
            "allow_descending": {
                "type": "boolean",
                "default": True,
                "description": "order_by / extra(order_by=...): also accept '-name'",
            },
            "fallback": {
                "type": "string",
                "default": "",
                "maxLength": 80,
                "description": "value used instead of raising for a field outside the allowlist (must be allowed)",
            },
        },
        "additionalProperties": False,
    }
    priority = 10

    def describe(self) -> str:
        return ("Constrain ORM field names (order_by/values/values_list/extra(order_by)) to an allowlist derived "
                "from the model; bind raw()/extra(where) values as parameters")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)

        def accept(call: cst.Call) -> bool:
            return isinstance(call.func, cst.Attribute) and call.func.attr.value in ALL_METHODS

        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col, accept)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
        assert isinstance(call.func, cst.Attribute)
        method = call.func.attr.value
        if ctx.descriptor.sink.argument.receiver:
            raise NoSafeFix("the dangerous part is the queryset receiver, not an argument", self.id)

        info: Dict[str, Any] = {"parsed": parsed, "call": call, "method": method}
        if method in FIELD_METHODS:
            info["targets"] = self._field_targets(ctx, call)
            info["kind"] = "fields"
        elif method == "extra":
            info.update(self._extra_targets(ctx, call))
        else:
            info.update(self._raw_target(ctx, call))
        if info["kind"] in ("fields", "extra-order"):
            fields, why = self._derive(ctx, call)
            info["derived"], info["derive_reason"] = fields, why
        return Match(operator=self.id, file=ctx.file, node=call,
                     description="%s: %s" % (method, info["kind"]), info=info)

    # -- targets ----------------------------------------------------------------------------
    def _dangerous(self, ctx: MatchContext, candidates: List[Tuple[Any, cst.BaseExpression]]
                   ) -> List[Tuple[Any, cst.BaseExpression]]:
        """The candidates the descriptor points at (span, keyword, positional index), else the only
        non-constant one, else refuse."""
        info = ctx.descriptor.sink.argument
        span = ctx.argument_span()
        chosen: List[Tuple[Any, cst.BaseExpression]] = []
        if span is not None:
            for key, expr in candidates:
                expr_span = ctx.parsed.span(expr)
                if expr_span.overlaps(span) or expr_span == span or span.contains(expr_span):
                    chosen.append((key, expr))
        if not chosen and info.keyword is not None:
            chosen = [(k, e) for k, e in candidates if isinstance(k, tuple) and k[0] == info.keyword
                      and cstutil.literal_value(e) is None]
        if not chosen and info.index is not None and info.keyword is None \
                and candidates and not isinstance(candidates[0][0], tuple) and 0 <= info.index < len(candidates):
            chosen.append(candidates[info.index])
        if not chosen:
            variable = [(k, e) for k, e in candidates if cstutil.literal_value(e) is None]
            if len(variable) == 1:
                chosen = variable
        if not chosen:
            raise NoSafeFix("the dangerous argument cannot be identified in the call", self.id)
        return chosen

    def _field_targets(self, ctx: MatchContext, call: cst.Call) -> List[int]:
        positions: List[Tuple[Any, cst.BaseExpression]] = []
        for pos, arg in enumerate(call.args):
            if arg.star == "**":
                raise NoSafeFix("keyword-unpacking (**) alias form: the attacker controls an alias, not a field",
                                self.id)
            if arg.keyword is not None:
                if arg.keyword.value in ("nulls_first", "nulls_last", "flat", "named"):
                    continue
                raise NoSafeFix("keyword argument %r: the attacker controls an alias/expression, not a field name"
                                % arg.keyword.value, self.id)
            positions.append((pos, arg.value))
        if not positions:
            raise NoSafeFix("the call has no positional field arguments", self.id)
        chosen = self._dangerous(ctx, positions)
        out: List[int] = []
        for pos, expr in chosen:
            if cstutil.literal_value(expr) is not None:
                raise NoSafeFix("the dangerous argument is a constant string: nothing to fix", self.id)
            out.append(pos)
        return out

    def _extra_targets(self, ctx: MatchContext, call: cst.Call) -> Dict[str, Any]:
        if cstutil.has_star_args(call):
            raise NoSafeFix("extra() called with *args/**kwargs", self.id)
        if [a for a in call.args if a.keyword is None]:
            raise NoSafeFix("extra() with positional arguments", self.id)
        kws = cstutil.keyword_args(call)
        span = ctx.argument_span()
        for bad in ("select", "tables", "select_params"):
            if bad not in kws:
                continue
            pointed = ctx.descriptor.sink.argument.keyword == bad or (
                span is not None and ctx.parsed.span(kws[bad][1].value).overlaps(span))
            if pointed:
                raise NoSafeFix("extra(%s=...) is request data: its keys/values are SQL, no safe subset exists"
                                % bad, self.id)
        candidates: List[Tuple[Any, cst.BaseExpression]] = []
        for name in ("where", "order_by"):
            if name in kws:
                value = kws[name][1].value
                if not isinstance(value, (cst.List, cst.Tuple)):
                    raise NoSafeFix("extra(%s=...) is not a list literal: its fragments cannot be located" % name,
                                    self.id)
                for el in value.elements:
                    if not isinstance(el, cst.Element):
                        raise NoSafeFix("starred element in extra(%s=[...])" % name, self.id)
                    candidates.append(((name, el), el.value))
        if not candidates:
            raise NoSafeFix("extra() without where/order_by: the dangerous argument is not supported", self.id)
        chosen = self._dangerous(ctx, candidates)
        groups = {key[0] for key, _ in chosen}
        if len(groups) != 1:
            raise NoSafeFix("the dangerous arguments span both where and order_by", self.id)
        group = next(iter(groups))
        if group == "order_by":
            for _, expr in chosen:
                if cstutil.literal_value(expr) is not None:
                    raise NoSafeFix("the dangerous order_by element is a constant", self.id)
            return {"kind": "extra-order", "elements": [key[1] for key, _ in chosen], "container": kws[group][1]}
        # where
        if len(chosen) != 1:
            raise NoSafeFix("several dangerous extra(where=...) fragments", self.id)
        where_value = kws["where"][1].value
        assert isinstance(where_value, (cst.List, cst.Tuple))
        element = chosen[0][0][1]
        expr = element.value
        if cstutil.literal_value(expr) is not None:
            raise NoSafeFix("the dangerous where fragment is a constant string", self.id)
        if cstutil.detect_string_form(expr) is None:
            raise NoSafeFix("the whole WHERE fragment is request data (not a string build): no safe subset exists",
                            self.id)
        others = [el for el in where_value.elements if el is not element]
        for el in others:
            text = cstutil.literal_value(el.value) if isinstance(el, cst.Element) else None
            if text is None or "%" in text:
                raise NoSafeFix("another where fragment is not a plain constant without '%': parameters could "
                                "not be added safely", self.id)
        params_kw = kws.get("params")
        if params_kw is not None and (others or not isinstance(params_kw[1].value, (cst.List, cst.Tuple))):
            raise NoSafeFix("extra(params=...) exists but cannot be merged safely", self.id)
        return {"kind": "extra-where", "element": element, "expr": expr, "params_kw": params_kw,
                "where": kws["where"]}

    def _raw_target(self, ctx: MatchContext, call: cst.Call) -> Dict[str, Any]:
        if cstutil.has_star_args(call):
            raise NoSafeFix("raw() called with *args/**kwargs", self.id)
        positional = [(i, a) for i, a in enumerate(call.args) if a.keyword is None]
        kws = cstutil.keyword_args(call)
        if positional:
            sql_pos, sql_arg = positional[0]
        elif "raw_query" in kws:
            sql_pos, sql_arg = kws["raw_query"]
        else:
            raise NoSafeFix("raw() without a statement argument", self.id)
        extra_kw = set(kws) - {"raw_query", "params", "translations", "using"}
        if extra_kw:
            raise NoSafeFix("unsupported raw() keyword argument(s): %s" % ", ".join(sorted(extra_kw)), self.id)
        params_found: Optional[Tuple[int, cst.Arg]] = None
        if len(positional) > 1:
            params_found = positional[1]
        if "params" in kws:
            if params_found is not None:
                raise NoSafeFix("raw() parameters passed twice", self.id)
            params_found = kws["params"]
        if params_found is not None and not isinstance(params_found[1].value, (cst.List, cst.Tuple)):
            raise NoSafeFix("raw() parameters are not a literal list/tuple: they cannot be merged", self.id)
        if cstutil.literal_value(sql_arg.value) is not None:
            raise NoSafeFix("the raw SQL is a constant string: nothing to fix", self.id)
        if isinstance(sql_arg.value, cst.Name):
            raise NoSafeFix("the raw SQL is a variable: its construction is not visible at the call", self.id)
        span = ctx.argument_span()
        if span is not None:
            expr_span = ctx.parsed.span(sql_arg.value)
            if not (expr_span.overlaps(span) or expr_span == span or span.contains(expr_span)):
                raise NoSafeFix("the dangerous argument is not the raw SQL expression", self.id)
        return {"kind": "raw", "sql_pos": sql_pos, "sql_arg": sql_arg, "params": params_found}

    # -- model derivation -------------------------------------------------------------------
    def _derive(self, ctx: MatchContext, call: cst.Call) -> Tuple[Optional[List[str]], str]:
        assert isinstance(call.func, cst.Attribute)
        try:
            root = self._root(ctx, call.func.value, ctx.parsed, 0)
        except _Unknown as exc:
            return None, str(exc)
        index = _ModelIndex(ctx.project_root)
        here = ctx.path
        found: Optional[Tuple[Path, ast.ClassDef]] = None
        if len(root) == 1:
            found = index.find_class(here, root[0])
            if found is None:
                return None, "the model class %r is not defined in the project (not found in this module or its " \
                             "project imports)" % root[0]
        else:
            module_file = index.module_for_name(here, root[0])
            if module_file is None:
                return None, "cannot resolve the module %r that holds the model" % root[0]
            found = index.find_class(module_file, root[1])
            if found is None:
                return None, "the model class %r is not defined in %s" % (root[1], root[0])
        path, cls = found
        names, has_pk = index.fields(path, cls)
        if not names:
            return None, "the model class %s declares no recognisable fields" % cls.name
        # An attacker who can ORDER BY / select a sensitive column can read it bit by bit (sort-order side
        # channel): never derive privilege/secret-looking fields into the allowlist.
        sensitive = sorted(n for n in names if _SENSITIVE_FIELD_RE.search(n))
        names = {n for n in names if n not in sensitive}
        if not names:
            return None, "the model class %s declares only sensitive fields (%s)" % (cls.name, ", ".join(sensitive))
        if _django_like(index, path, cls):
            names.add("pk")
            if not has_pk:
                names.add("id")
        return sorted(names), "derived from the fields of model %s" % cls.name

    def _root(self, ctx: MatchContext, expr: cst.CSTNode, parsed: cstutil.ParsedSource, depth: int
              ) -> Tuple[str, ...]:
        """``("Entry",)`` or ``("models", "Entry")`` for a ``Model.objects...`` receiver chain."""
        if depth > 4:
            raise _Unknown("the queryset receiver is too indirect to trace")
        chain: List[str] = []
        cur: cst.CSTNode = expr
        query_model: Optional[str] = None
        while True:
            if isinstance(cur, cst.Call):
                if isinstance(cur.func, cst.Attribute) and cur.func.attr.value == "query" and cur.args \
                        and isinstance(cur.args[0].value, cst.Name) and not cur.args[0].star:
                    query_model = cur.args[0].value.value          # SQLAlchemy: session.query(Model)...
                elif isinstance(cur.func, cst.Name):
                    raise _Unknown("the queryset receiver is not a plain name chain (it comes from a call of %s())"
                                   % cur.func.value)
                cur = cur.func
            elif isinstance(cur, cst.Attribute):
                chain.append(cur.attr.value)
                cur = cur.value
            elif isinstance(cur, cst.Subscript):
                cur = cur.value
            elif isinstance(cur, cst.Await):
                cur = cur.expression
            else:
                break
        chain.reverse()
        if query_model is not None:
            return (query_model,)
        if not isinstance(cur, cst.Name):
            raise _Unknown("the queryset receiver is not a plain name chain")
        name = cur.value
        if name in ("self", "cls"):
            raise _Unknown("the queryset comes from self/cls: the model is not statically known")
        # a variable assigned from a Model.objects... chain
        scope: cst.CSTNode = sql_param._DriverResolver(parsed).enclosing(cur)
        values = sql_param._assigned_values(scope, name)
        if scope is not parsed.module and not values:
            values = sql_param._assigned_values(parsed.module, name)
        if values:
            if len(values) != 1:
                raise _Unknown("the queryset variable %r is assigned more than once" % name)
            return self._root(ctx, values[0], parsed, depth + 1)
        # parameter of the enclosing function?
        if self._is_parameter(scope, name):
            raise _Unknown("the queryset is a function parameter: the model is not statically known")
        if chain and chain[0] not in ("objects", "_default_manager", "_base_manager", "all", "filter", "exclude",
                                      "using", "select_related", "prefetch_related", "annotate", "distinct",
                                      "none", "get_queryset") and name[:1].islower():
            return (name, chain[0])
        return (name,)

    @staticmethod
    def _is_parameter(scope: cst.CSTNode, name: str) -> bool:
        if not isinstance(scope, cst.FunctionDef):
            return False
        params = scope.params
        names = [p.name.value for p in list(params.params) + list(params.posonly_params) + list(params.kwonly_params)]
        for star in (params.star_arg, params.star_kwarg):
            if isinstance(star, cst.Param):
                names.append(star.name.value)
        return name in names

    # ---------------------------------------------------------------------------------------
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        kind: str = info["kind"]
        if kind == "raw":
            return self._apply_raw(match, params)
        if kind == "extra-where":
            return self._apply_extra_where(match, params)

        allowed = list(params["allowed"]) or info.get("derived")
        if not allowed:
            raise NoSafeFix("the allowed field names are unknowable: %s (supply the 'allowed' parameter)"
                            % info.get("derive_reason", "no model"), self.id)
        allowed = sorted(set(allowed)) if not params["allowed"] else list(dict.fromkeys(params["allowed"]))
        fallback = params["fallback"] or None
        if fallback is not None and fallback not in allowed:
            raise NoSafeFix("the fallback %r is not one of the allowed names" % fallback, self.id)
        descending = bool(params["allow_descending"]) and (info["method"] == "order_by" or kind == "extra-order")

        def guard(expr: cst.BaseExpression) -> cst.BaseExpression:
            tup = cst.Tuple(elements=[cst.Element(value=cstutil.string_node(a, '"', parsed.encoding))
                                      for a in allowed])
            args: List[cst.Arg] = [cst.Arg(value=expr), cst.Arg(value=tup)]
            if descending:
                args.append(cst.Arg(value=cst.Name("True")))
            if fallback is not None:
                eq = cst.AssignEqual(whitespace_before=cst.SimpleWhitespace(""),
                                     whitespace_after=cst.SimpleWhitespace(""))
                args.append(cst.Arg(keyword=cst.Name("fallback"), equal=eq,
                                    value=cstutil.string_node(fallback, '"', parsed.encoding)))
            # explicit ", " separators between arguments
            fixed: List[cst.Arg] = []
            for i, a in enumerate(args):
                fixed.append(a if i == len(args) - 1 else a.with_changes(
                    comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))))
            return cst.Call(func=cst.Name(HELPER_NAME), args=fixed)

        pairs: List[Tuple[cst.CSTNode, cst.CSTNode]] = []
        if kind == "fields":
            args = list(call.args)
            for pos in info["targets"]:
                arg = args[pos]
                if arg.star == "*":
                    comp = cst.ListComp(
                        elt=guard(cst.Name("_field_name")),
                        for_in=cst.CompFor(target=cst.Name("_field_name"), iter=arg.value))
                    args[pos] = arg.with_changes(value=comp)
                elif arg.star:
                    raise NoSafeFix("unsupported starred argument", self.id)
                else:
                    args[pos] = arg.with_changes(value=guard(arg.value))
            pairs.append((call, call.with_changes(args=args)))
        else:  # extra-order
            for element in info["elements"]:
                pairs.append((element.value, guard(element.value)))
        module = cstutil.replace_nodes(parsed.module, pairs)
        try:
            module = cstutil.add_module_function(module, HELPER_SOURCE)
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        notes = ["field names outside %s raise ValueError%s" % (
            "the allowlist (%d name(s): %s)" % (len(allowed), info.get("derive_reason", "from the recipe")
                                                 if not params["allowed"] else "from the recipe"),
            " (or use the fallback %r)" % fallback if fallback else "")]
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    # -- raw / extra(where) -------------------------------------------------------------------
    def _plan(self, parsed: cstutil.ParsedSource, call: cst.Call, expr: cst.BaseExpression, existing: bool,
              params: Dict[str, Any]) -> sql_param.SqlPlan:
        allowlist = list(params["allowed"])
        for entry in allowlist:
            if not sql_param._IDENT_RE.match(entry):
                raise NoSafeFix("allowed entry %r is not a plain SQL identifier" % entry, self.id)
        plan = sql_param.plan_sql_build(parsed, expr, "format", existing, allowlist)
        for builtin, used in (("str", plan.uses_str), ("int", plan.uses_int)):
            if used and any(not isinstance(a, BuiltinAssignment)
                            for a in cstutil._assignments_at(parsed, call, builtin)):
                raise NoSafeFix("the builtin %r is shadowed at the call site" % builtin, self.id)
        return plan

    def _finish(self, match: Match, module: cst.Module, plan: sql_param.SqlPlan, params: Dict[str, Any]) -> Edit:
        parsed: cstutil.ParsedSource = match.info["parsed"]
        notes = ["%d interpolated value(s) are now bound parameters (%%s placeholders)" % len(plan.new_params)]
        if plan.idents:
            try:
                module = cstutil.add_module_function(module, sql_param.HELPER_SOURCE)
            except cstutil.ImportConflict as exc:
                raise NoSafeFix(str(exc), self.id)
            notes.append("identifiers are guarded by %s()" % sql_param.HELPER_NAME)
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    def _apply_raw(self, match: Match, params: Dict[str, Any]) -> Edit:
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        sql_pos: int = info["sql_pos"]
        sql_arg: cst.Arg = info["sql_arg"]
        found: Optional[Tuple[int, cst.Arg]] = info["params"]
        plan = self._plan(parsed, call, sql_arg.value, found is not None, params)
        allowlist = list(params["allowed"])
        new_sql = sql_param.render_sql(plan, "format", allowlist, parsed.encoding, sql_arg.value)
        args = list(call.args)
        args[sql_pos] = args[sql_pos].with_changes(value=new_sql)
        if plan.new_params:
            if found is not None:
                pos, arg = found
                template = arg.value
                assert isinstance(template, (cst.List, cst.Tuple))
                args[pos] = arg.with_changes(value=sql_param.merge_parameters(plan, template))
            else:
                container = sql_param.merge_parameters(plan, None, as_list=True)
                if any(a.keyword is not None for a in args):      # a positional argument cannot follow a keyword
                    eq = cst.AssignEqual(whitespace_before=cst.SimpleWhitespace(""),
                                         whitespace_after=cst.SimpleWhitespace(""))
                    new_arg = cst.Arg(keyword=cst.Name("params"), equal=eq, value=container)
                else:
                    new_arg = cst.Arg(value=container)
                args = sql_param.ParameterizedSqlOperator._append_arg(call, args, new_arg)
        module = cstutil.replace_node(parsed.module, call, call.with_changes(args=args))
        return self._finish(match, module, plan, params)

    def _apply_extra_where(self, match: Match, params: Dict[str, Any]) -> Edit:
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        element: cst.Element = info["element"]
        expr: cst.BaseExpression = info["expr"]
        params_kw: Optional[Tuple[int, cst.Arg]] = info["params_kw"]
        plan = self._plan(parsed, call, expr, params_kw is not None, params)
        allowlist = list(params["allowed"])
        new_sql = sql_param.render_sql(plan, "format", allowlist, parsed.encoding, expr)
        args = list(call.args)
        where_pos, where_arg = info["where"]
        where_value = where_arg.value
        assert isinstance(where_value, (cst.List, cst.Tuple))
        args[where_pos] = where_arg.with_changes(value=where_value.with_changes(
            elements=[el.with_changes(value=new_sql) if el is element else el for el in where_value.elements]))
        if plan.new_params:
            if params_kw is not None:
                pos, arg = params_kw
                template = arg.value
                assert isinstance(template, (cst.List, cst.Tuple))
                args[pos] = arg.with_changes(value=sql_param.merge_parameters(plan, template))
            else:
                eq = cst.AssignEqual(whitespace_before=cst.SimpleWhitespace(""),
                                     whitespace_after=cst.SimpleWhitespace(""))
                container = sql_param.merge_parameters(plan, None, as_list=True)
                new_arg = cst.Arg(keyword=cst.Name("params"), equal=eq, value=container)
                args = sql_param.ParameterizedSqlOperator._append_arg(call, args, new_arg)
        module = cstutil.replace_node(parsed.module, call, call.with_changes(args=args))
        return self._finish(match, module, plan, params)

    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            new_parsed = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        if HELPER_NAME in edit.new_source:
            return []
        before = _raw_interpolations(ctx.parsed)
        after = _raw_interpolations(new_parsed)
        return [] if after < before else [
            "neither a field guard was added nor did the interpolations in raw SQL decrease (%d -> %d)"
            % (before, after)]


def _raw_interpolations(parsed: cstutil.ParsedSource) -> int:
    """Interpolations left in ``raw()`` statements and ``extra(where=[...])`` fragments."""
    total = 0

    def count(expr: cst.BaseExpression) -> int:
        try:
            build = cstutil.analyze_string_build(expr, parsed.imported_name)
        except cstutil.StringFormError:
            return 0
        return sum(1 for p in build.expressions
                   if not (isinstance(p.node, cst.Call) and isinstance(p.node.func, cst.Name)
                           and p.node.func.value == sql_param.HELPER_NAME))

    for call, _ in parsed.calls():
        if not isinstance(call.func, cst.Attribute):
            continue
        name = call.func.attr.value
        if name == "raw" and call.args and not call.args[0].star:
            total += count(call.args[0].value)
        elif name == "extra":
            for arg in call.args:
                if arg.keyword is not None and arg.keyword.value == "where" \
                        and isinstance(arg.value, (cst.List, cst.Tuple)):
                    for el in arg.value.elements:
                        if isinstance(el, cst.Element):
                            total += count(el.value)
    return total


OPERATOR = OrmFieldAllowlistOperator()
