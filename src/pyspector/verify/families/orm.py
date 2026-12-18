"""ORM-injection family verifier (verifier id ``orm``, family ``orm-injection``).

Sink families
    ``django-queryset``: ``QuerySet.raw()``, ``.extra()``, ``.order_by()``, ``.values()``,
    ``.values_list()``; ``sqlalchemy-text``: ``text()`` (also as the argument of ``order_by()`` /
    ``filter()`` / ``where()`` / ``session.execute()``).

It reuses the differential machinery of :mod:`pyspector.verify.families.sql` (oracle kind
``sql-differential``); this module only works out WHICH SQL fragment the attacker value becomes:

    ==============================  =====================================================  ==============
    sink                            slot                                                   technique
    ==============================  =====================================================  ==============
    ``raw(sql)``                    a whole ``SELECT`` (quote / parenthesis analysis)       boolean, union
    ``extra(where=[...])``          a WHERE fragment                                        boolean
    ``extra(select={k: slot})``     a select-list expression                                computed
    ``extra(order_by=[...])``,      an ``ORDER BY`` key                                     order
    ``order_by(x)``
    ``values(x)`` / ``values_list`` a column name / expression                              computed
    ``values(**{slot: ...})``       a column ALIAS (breakout, CVE-2024-42005 shape)         computed (alias)
    ``text(...)``                   statement / WHERE fragment / ORDER BY fragment          by parent call
    ==============================  =====================================================  ==============

Refusals (``ctx.notes``, no plan): ``extra(tables=...)`` / ``extra(params=...)`` (bound or
table-name slots have no harmless payload) and every context the SQL analysis refuses (write statements,
table / LIMIT slots).  Modern Django validates field names in ``order_by`` / ``values`` and rejects
expressions, so those plans correctly end as ``not-reproduced`` on patched versions; unpatched Django and
SQLAlchemy ``text()`` ordering keys verify through the row-order differential.

Invariants: those of :mod:`pyspector.verify.families.sql` - harmless read-only payloads, fresh tokens
recorded in the plan, every proof bound to the planned sink observation, controls attached
(benign value + contradiction), error pages and payload echoes never counted.

Odoo flavour (sink family ``odoo-sudo-search``, rule ``ORM_SUDO001``): a caller's search domain evaluated as
superuser is proven with a record count over a protected field the caller cannot read, against a fresh canary
(oracle kind ``protected-field-differential``, :mod:`pyspector.verify.families._odoo_domain`).

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import re
from typing import Any, Dict, List, Optional, Tuple

from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families import _odoo_domain as _odoo
from pyspector.verify.families.base import EvalContext, EvalOutcome, PlanContext
from pyspector.verify.models import ExploitPlan
from pyspector.verify.families.sql import (
    ORACLE_KIND,
    Located,
    SqlContext,
    SqlDifferentialVerifier,
    SqlEvaluator,
    _unwrap_text,
    analyze_sql_context,
    context_from_parts,
    expression_evaluator,
    locate_call,
)

_ORDER_PARENTS = ("order_by",)
_WHERE_PARENTS = ("filter", "where", "having", "exclude", "filter_by", "join")
_EXTRA_KEYWORDS = ("where", "select", "order_by", "tables", "params", "select_params")


def _last(name: str) -> str:
    return re.sub(r"\s+", "", name or "").rsplit(".", 1)[-1]


def _is_django(descriptor: FindingDescriptor) -> bool:
    call = re.sub(r"\s+", "", descriptor.sink.call or "")
    return descriptor.sink_family == "django-queryset" or ".objects." in call or call.startswith("objects.")


def _parent_map(tree: ast.AST) -> Dict[int, ast.AST]:
    parents: Dict[int, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
    return parents


def _tainted_in(ev: SqlEvaluator, node: Optional[ast.AST]) -> bool:
    return node is not None and ev._is_tainted(node)


def _slot_node(ev: SqlEvaluator, node: Optional[ast.AST]) -> Optional[ast.AST]:
    """The expression that becomes SQL: the tainted element of a list/tuple/dict, else ``node``."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for elt in node.elts:
            if _tainted_in(ev, elt):
                return _slot_node(ev, elt)
        return node.elts[0] if node.elts else None
    if isinstance(node, ast.Dict):
        for value in node.values:
            if _tainted_in(ev, value):
                return value
        return node.values[0] if node.values else None
    return node


def _argument(call: ast.Call, descriptor: FindingDescriptor) -> Optional[ast.AST]:
    arg = descriptor.sink.argument
    if arg.keyword:
        for kw in call.keywords:
            if kw.arg == arg.keyword:
                return kw.value
    if arg.index is not None and arg.index < len(call.args):
        return call.args[arg.index]
    return call.args[0] if call.args else None


def _django_extra(located: Located, descriptor: FindingDescriptor, name: str) -> SqlContext:
    call, ev = located.call, located.evaluator
    keyword = descriptor.sink.argument.keyword
    chosen: Optional[Tuple[str, ast.AST]] = None
    for kw in call.keywords:
        if kw.arg in _EXTRA_KEYWORDS and (kw.arg == keyword or (keyword is None and _tainted_in(ev, kw.value))):
            chosen = (str(kw.arg), kw.value)
            break
    if chosen is None:
        if call.args and keyword is None:
            chosen = ("select", call.args[0])
        else:
            return SqlContext(call=name, django=True,
                              refusal="extra(): the attacker-controlled argument could not be located")
    kw_name, value = chosen
    if kw_name in ("tables", "params", "select_params"):
        return SqlContext(call=name, django=True, refusal=(
            "extra(%s=...): %s" % (kw_name, "bound parameters are not injectable" if kw_name != "tables"
                                  else "a table-name slot has no harmless read-only payload")))
    node = _slot_node(ev, value)
    if node is None:
        return SqlContext(call=name, django=True, refusal="extra(): empty argument")
    node = _unwrap_text(node)
    kind = {"where": "where", "select": "expression", "order_by": "order"}[kw_name]
    sc = context_from_parts(ev.parts(node), kind=kind, call=name, source="ast")
    if kind == "expression":
        sc.position = "select-list"
    elif kind == "order":
        sc.position = "order"
    sc.django = True
    return sc


def _django_names(located: Located, descriptor: FindingDescriptor, name: str, last: str) -> SqlContext:
    ev, call = located.evaluator, located.call
    alias = False
    node: Optional[ast.AST] = _argument(call, descriptor)
    for kw in call.keywords:
        if kw.arg is None:                        # values(**{slot: F(...)}) / values(**mapping)
            target = kw.value
            if isinstance(target, ast.Dict):
                if any(k is not None and _tainted_in(ev, k) for k in target.keys):
                    alias = True
                    node = next(k for k in target.keys if k is not None and _tainted_in(ev, k))
            elif _tainted_in(ev, target):
                alias = True
                node = target
    if node is None:
        return SqlContext(call=name, django=True, refusal="%s(): the attacker-controlled argument was not found" % last)
    node = _unwrap_text(node)
    kind = "order" if last == "order_by" else "column"
    sc = context_from_parts(ev.parts(node), kind=kind, call=name, source="ast")
    sc.django = True
    sc.alias_key = alias
    if kind == "order":
        sc.position = "order"
    return sc


def _sqlalchemy_text(located: Located, descriptor: FindingDescriptor, name: str) -> SqlContext:
    parents = _parent_map(located.tree)
    node: ast.AST = located.call
    kind = "statement"
    cursor = parents.get(id(node))
    while cursor is not None and kind == "statement":
        if isinstance(cursor, ast.Call) and isinstance(cursor.func, ast.Attribute):
            attr = cursor.func.attr
            if attr in _ORDER_PARENTS:
                kind = "order"
            elif attr in _WHERE_PARENTS:
                kind = "where"
            elif attr in ("execute", "scalar", "scalars", "exec_driver_sql", "query"):
                break
        if isinstance(cursor, (ast.FunctionDef, ast.AsyncFunctionDef)):
            break
        cursor = parents.get(id(cursor))
    danger = _unwrap_text(located.call)
    if danger is located.call:                     # sink is the text() call itself: its argument is the SQL
        danger = located.call.args[0] if located.call.args else None
    if danger is None:
        return SqlContext(call=name, refusal="text(): no SQL argument")
    sc = context_from_parts(located.evaluator.parts(danger), kind=kind, call=name, source="ast")
    if kind == "order":
        sc.position = "order"
    return sc


class OrmVerifier(SqlDifferentialVerifier):
    id = "orm"
    families = ("orm-injection",)
    oracle_kinds = (ORACLE_KIND, _odoo.ORACLE_KIND)

    def analyze(self, ctx: PlanContext) -> SqlContext:
        return analyze_orm_context(ctx.descriptor, self.source_text(ctx))

    # -- the Odoo flavour: a search domain evaluated as superuser -----------------------------------
    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        if _odoo.serves(ctx.descriptor):
            return _odoo.build_plans(ctx, self)
        return super().build_plans(ctx)

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        if ctx.plan.oracle.kind == _odoo.ORACLE_KIND:
            return _odoo.evaluate(ctx)
        return super().evaluate(ctx)

    def static_refusal(self, descriptor: FindingDescriptor, project_root: Any) -> Optional[str]:
        if _odoo.serves(descriptor):
            return _odoo.static_refusal(descriptor)
        return super().static_refusal(descriptor, project_root)

    def explain(self, plan: ExploitPlan) -> Optional[str]:
        if plan.oracle.kind == _odoo.ORACLE_KIND:
            return _odoo.explain(plan)
        return super().explain(plan)

    def replay_keeps(self, plan: ExploitPlan) -> List[str]:
        if plan.oracle.kind == _odoo.ORACLE_KIND:
            return _odoo.replay_keeps(plan)
        return super().replay_keeps(plan)


def analyze_orm_context(descriptor: FindingDescriptor, source_text: Optional[str] = None) -> SqlContext:
    """Which SQL fragment the attacker value becomes for an ORM sink (see the module table)."""
    name = descriptor.sink.call
    last = _last(name)
    located = locate_call(descriptor, source_text)
    django = _is_django(descriptor)
    if located is not None:
        sc: Optional[SqlContext] = None
        if last == "raw":
            node = _unwrap_text(_argument(located.call, descriptor))
            if node is not None:
                sc = context_from_parts(located.evaluator.parts(node), call=name, source="ast")
        elif last == "extra":
            sc = _django_extra(located, descriptor, name)
        elif last in ("order_by", "values", "values_list"):
            sc = _django_names(located, descriptor, name, last)
        elif last == "text":
            sc = _sqlalchemy_text(located, descriptor, name)
        elif last in ("execute", "scalar", "scalars", "exec_driver_sql"):
            sc = analyze_sql_context(descriptor, source_text)
        if sc is not None:
            sc.django = django
            return sc
    return _fallback(descriptor, last, django)


def _fallback(descriptor: FindingDescriptor, last: str, django: bool) -> SqlContext:
    """Without readable source: the descriptor's argument expression, else a conservative guess."""
    name = descriptor.sink.call
    node, ev = expression_evaluator(descriptor)
    node = _unwrap_text(node)
    kind = {"order_by": "order", "values": "column", "values_list": "column", "extra": "where"}.get(last, "statement")
    if node is not None:
        sc = context_from_parts(ev.parts(node), kind=kind, call=name, source="expression")
        if "no attacker-controlled slot" not in (sc.refusal or ""):
            if kind == "order":
                sc.position = "order"
            sc.django = django
            return sc
    if kind == "order":
        return SqlContext(kind="order", statement="fragment", quote="none", position="order",
                          source="fallback", call=name, django=django)
    if kind == "column":
        return SqlContext(kind="column", statement="fragment", quote="none", position="select-list",
                          source="fallback", call=name, django=django)
    if kind == "where":
        return SqlContext(kind="where", statement="fragment", quote="none", position="whole",
                          source="fallback", call=name, django=django)
    if descriptor.flow_shape == "direct":
        return SqlContext(quote="none", position="whole", statement="unknown", source="fallback",
                          call=name, django=django)
    return SqlContext(quote="unknown", position="unknown", statement="unknown", source="fallback",
                      call=name, django=django)


VERIFIER = OrmVerifier()

__all__ = ["OrmVerifier", "VERIFIER", "analyze_orm_context", "ORACLE_KIND"]
