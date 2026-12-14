"""SQL-injection family verifier (verifier id ``sql``, family ``sql-injection``) and the shared
differential machinery the ORM verifier (:mod:`pyspector.verify.families.orm`) builds on.

Sinks covered (sink family ``db-execute``): ``cursor.execute`` / ``connection.execute`` /
``db.execute`` (sqlite3 and any DB-API driver that can run on sqlite), SQLAlchemy ``engine.execute`` /
``session.execute`` with a string or a ``text()`` argument.  ``executemany`` and ``executescript`` (write
statements, no returned rows) and every statement that is not a read (``INSERT``/``UPDATE``/``DELETE``/DDL)
are left unplanned and recorded in ``ctx.notes``: a differential would have to *write* to prove them.

How a plan is chosen
    1. :func:`analyze_sql_context` statically works out where the attacker value lands in the SQL text
       (symbolic evaluation of concatenation, f-strings, ``%``-formatting and ``str.format``): quote state
       (none / single / double), parenthesis depth, what literal text follows the slot, the statement
       kind (``SELECT`` vs write), the slot position (value, ``ORDER BY`` key, select-list expression,
       table name, whole statement) and - when the SELECT list is literal - the column count.
    2. :func:`shapes_for` turns that context into an ordered, SMALL set of payload shapes:
       ``boolean`` (``base' OR 'T'='T' -- `` against its contradiction ``'T'='Tz'``), ``union``
       (``UNION SELECT 'h1'||'h2'``), ``computed`` (the same marker as a whole statement / select-list
       expression / column alias) and ``order`` (``ORDER BY CASE WHEN 'T'='T' THEN -k ELSE k END`` reverses
       the rows).  A recipe may prefer one technique (``payload_family``).

Oracle (``sql-differential``)
    * ``boolean``: the tautology response carries MORE rows than the baseline request (benign value in
      the same slot) after every echo of the request values has been removed from both bodies; the
      contradiction request (same injection, false condition) must NOT widen the result - it is attached
      as a negative control, so a handler that ignores the filter or an error page that echoes the payload
      can never verify.
    * ``union`` / ``computed``: the marker ``h1+h2`` exists only if the database evaluated
      ``'h1'||'h2'``; the payload carries the halves separated by ``'||'``, so a reflected payload never
      contains it.
    * ``order``: the tautology response is the baseline ordering reversed, the contradiction is not.
    * In every case the probe observation bound to THIS request must be at the planned sink and carry the
      plan's canary in the dangerous argument; a parameterised statement keeps the canary out of the SQL
      argument and therefore never verifies.

Invariants
    * Payloads are HARMLESS reads: boolean comparisons of run tokens, ``UNION SELECT`` of a computed
      literal, a ``CASE`` ordering key - never a write, ``;`` (stacking), ``ATTACH``/``PRAGMA`` or file
      access.  ``build_plans`` never plans against a write statement.
    * Every token is drawn from ``ctx.canary_factory`` and recorded in ``plan.oracle.params['tokens']``;
      the baseline / contradiction request specs live in the params too, so a stored plan re-keys and
      replays unchanged.
    * ``evaluate`` only observes: its one side effect is a single idempotent baseline request (a read of
      the same route with a benign value), cached per plan token, so repeated polling never re-sends it.
    * HTTP status alone is never evidence; error-looking bodies (tracebacks, ``syntax error``,
      ``OperationalError`` ...) never count as a widened result.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import html
import json
import re
import threading
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pyspector._ast_encode import parse_source
from pyspector.findings.model import FindingDescriptor
from pyspector.verify.carriers import single_segment_path_input
from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    legitimate_control,
    negative_control,
    new_plan,
    read_project_file,
)
from pyspector.verify.families.command import (
    _Evaluator,
    _Part,
    _danger_node,
    _enclosing_function,
    _find_call,
    tainted_names,
)
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleEvidence, OracleSpec, RequestSpec
from pyspector.verify.sandbox.base import HttpResult

ORACLE_KIND = "sql-differential"

BASE_TEXT = "pysnomatch"          # benign slot value that matches no row
BASE_NUM = "-1"                   # benign numeric slot value that matches no row
LEGIT_TEXT = "alice"
LEGIT_NUM = "1"
WHOLE_BASELINE = "SELECT 1 WHERE 0"
FRAGMENT_BASELINE = "0=1"

_WRITE_WORDS = frozenset((
    "insert", "update", "delete", "replace", "drop", "create", "alter", "attach", "detach", "vacuum",
    "pragma", "reindex", "truncate", "merge", "call", "exec", "execute", "begin", "commit", "rollback",
    "savepoint", "release", "grant", "revoke",
))
_READ_WORDS = frozenset(("select", "with", "values", "explain"))
_TEXT_WRAPPERS = ("text", "literal_column", "sql", "RawSQL", "Raw")
_REFUSED_CALLS = ("executemany", "executescript", "executemany_async")
_ERROR_RE = re.compile(
    r"Traceback \(most recent call last\)|\bsyntax error\b|OperationalError|ProgrammingError|"
    r"sqlite3\.|unrecognized token|no such (?:column|table)|SQLSTATE|near \"[^\"]*\":|Internal Server Error|"
    r"unterminated quoted|incomplete input|unknown column",
    re.I,
)
_TOKEN_RE = re.compile(r"pys[0-9a-f]{8,}")


# --------------------------------------------------------------------------------------------
# context
# --------------------------------------------------------------------------------------------

@dataclass
class SqlContext:
    """Where the attacker value lands in the SQL text."""

    kind: str = "statement"            # 'statement' | 'where' | 'order' | 'expression' | 'column'
    statement: str = "unknown"         # 'select' | 'write' | 'fragment' | 'unknown'
    quote: str = "unknown"             # 'none' | 'single' | 'double' | 'backtick' | 'unknown'
    depth: int = 0                     # open parentheses at the slot
    position: str = "value"            # 'value' | 'order' | 'select-list' | 'table' | 'limit' | 'whole' | 'unknown'
    suffix: str = ""                   # literal SQL text right after the slot
    closes_quote: bool = False         # the suffix closes the quote the slot sits in
    wildcard_close: bool = False       # ... after only LIKE wildcards ('%' / '_')
    has_tail: bool = False             # literal text follows beyond the closing quote / parentheses
    columns: Optional[int] = None      # literal SELECT list width (None = unknown / '*')
    source: str = "fallback"           # 'ast' | 'expression' | 'fallback'
    call: str = ""                     # sink call as written
    alias_key: bool = False            # the slot is a keyword/dict KEY (column alias)
    django: bool = False               # ORM dialect: key column is 'id', not 'rowid'
    refusal: Optional[str] = None      # why no plan can be built (shown in ctx.notes)


def scan_sql_state(prefix: str) -> Tuple[str, int]:
    """``(quote, paren_depth)`` at the end of ``prefix`` (``quote`` in ``none|single|double|backtick``)."""
    quote = "none"
    depth = 0
    for ch in prefix:
        if quote == "none":
            if ch == "'":
                quote = "single"
            elif ch == '"':
                quote = "double"
            elif ch == "`":
                quote = "backtick"
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
        elif quote == "single" and ch == "'":
            quote = "none"
        elif quote == "double" and ch == '"':
            quote = "none"
        elif quote == "backtick" and ch == "`":
            quote = "none"
    return quote, depth


def first_word(prefix: str) -> str:
    m = re.match(r"\s*\(*\s*([A-Za-z]+)", prefix or "")
    return m.group(1).lower() if m else ""


_TABLE_TAIL = re.compile(r"\b(?:from|join|into|update|table|truncate)\s*$", re.I)
_ORDER_TAIL = re.compile(r"\border\s+by\s*(?:[\w.\"`]+(?:\s+(?:asc|desc))?\s*,\s*)*$", re.I)
_LIMIT_TAIL = re.compile(r"\b(?:limit|offset)\s*$", re.I)


def select_columns(prefix: str) -> Optional[int]:
    """Number of columns of the literal ``SELECT`` list in ``prefix`` (None when ``*``/unknown/open)."""
    low = prefix.lower()
    start = low.find("select")
    if start < 0:
        return None
    depth = 0
    i = start + len("select")
    n = len(prefix)
    quote = ""
    cols = 1
    seen = False
    while i < n:
        ch = prefix[i]
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"`":
            quote = ch
            seen = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and low.startswith(" from ", i):
            return cols if seen else None
        elif depth == 0 and ch == "*":
            return None
        elif depth == 0 and ch == ",":
            cols += 1
        elif not ch.isspace():
            seen = True
        i += 1
    return None   # no FROM before the slot: the slot is inside the select list


def _unwrap_text(node: Optional[ast.AST]) -> Optional[ast.AST]:
    """``text(x)`` / ``sqlalchemy.text(x)`` -> ``x`` (repeatedly)."""
    while isinstance(node, ast.Call) and node.args:
        f = node.func
        name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
        if name in _TEXT_WRAPPERS:
            node = node.args[0]
        else:
            break
    return node


class SqlEvaluator(_Evaluator):
    """The command verifier's string evaluator, with tainted names always kept tainted (a variable
    assigned from ``request.args`` must not lose its taint through the environment lookup)."""

    def parts(self, node: ast.AST) -> List[_Part]:
        if isinstance(node, ast.Name) and node.id in self.tainted:
            return [_Part(False, node.id, True)]
        return super().parts(node)


@dataclass
class Located:
    """The sink call located in the project source, with the evaluator primed by earlier assignments."""

    tree: ast.AST
    call: ast.Call
    evaluator: SqlEvaluator
    function: Optional[ast.AST] = None


def locate_call(descriptor: FindingDescriptor, source_text: Optional[str]) -> Optional[Located]:
    if not source_text:
        return None
    try:
        tree = parse_source(source_text)
    except (SyntaxError, ValueError):
        return None
    call = _find_call(tree, descriptor)
    if call is None:
        return None
    src_expr = descriptor.source.expression if descriptor.source is not None else ""
    ev = SqlEvaluator(tainted_names(descriptor), src_expr)
    func = _enclosing_function(tree, call.lineno)
    if func is not None:
        stmts = [n for n in ast.walk(func)
                 if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and n.lineno < call.lineno]
        for stmt in sorted(stmts, key=lambda s: (s.lineno, s.col_offset)):
            if isinstance(stmt, ast.AugAssign):
                if isinstance(stmt.target, ast.Name) and isinstance(stmt.op, ast.Add):
                    ev.env[stmt.target.id] = list(ev.env.get(stmt.target.id, [])) + ev.parts(stmt.value)
            else:
                ev.assign(stmt)
    return Located(tree=tree, call=call, evaluator=ev, function=func)


def expression_evaluator(descriptor: FindingDescriptor) -> Tuple[Optional[ast.AST], SqlEvaluator]:
    """Fallback when the source is unavailable: the descriptor's argument expression."""
    src_expr = descriptor.source.expression if descriptor.source is not None else ""
    ev = SqlEvaluator(tainted_names(descriptor), src_expr)
    expr = (descriptor.sink.argument.expression or "").strip()
    node: Optional[ast.AST] = None
    if expr:
        try:
            node = ast.parse(expr, mode="eval").body
        except (SyntaxError, ValueError):
            node = None
    return node, ev


def context_from_parts(parts: List[_Part], *, kind: str = "statement", call: str = "",
                       source: str = "ast") -> SqlContext:
    """Derive a :class:`SqlContext` from the evaluated parts of the dangerous SQL expression."""
    dyn = [i for i, p in enumerate(parts) if not p.is_lit]
    if not dyn:
        return SqlContext(kind=kind, call=call, source=source,
                          refusal="the SQL text has no attacker-controlled slot (constant or parameterised statement)")
    tainted = [i for i in dyn if parts[i].tainted]
    idx = tainted[0] if tainted else dyn[-1]
    prefix = "".join(p.text if p.is_lit else "x" for p in parts[:idx])
    suffix = "".join(p.text if p.is_lit else "x" for p in parts[idx + 1:])
    sc = SqlContext(kind=kind, suffix=suffix, source=source, call=call)
    if len(parts) == 1:
        sc.position = "whole"
        sc.quote = "none"
        sc.statement = "unknown" if kind == "statement" else "fragment"
        return sc
    sc.quote, sc.depth = scan_sql_state(prefix)
    word = first_word(prefix)
    if kind == "statement":
        if word in _WRITE_WORDS:
            sc.statement = "write"
            sc.refusal = ("the statement is a write (%s ...): a read-only differential cannot prove it and "
                          "no write is ever attempted" % word.upper())
        elif word in _READ_WORDS:
            sc.statement = "select"
        else:
            sc.statement = "unknown"
    else:
        sc.statement = "fragment"
    stripped = prefix.rstrip()
    if not stripped.strip():
        sc.position = "whole"
    elif sc.quote == "none" and _TABLE_TAIL.search(stripped) and kind == "statement":
        sc.position = "table"
    elif sc.quote == "none" and _LIMIT_TAIL.search(stripped):
        sc.position = "limit"
    elif sc.quote == "none" and _ORDER_TAIL.search(stripped):
        sc.position = "order"
    elif (sc.quote == "none" and sc.depth == 0 and word in ("select", "with")
          and prefix.lower().rfind("select") > prefix.lower().rfind(" from ")):
        sc.position = "select-list"
    else:
        sc.position = "value"
    sc.columns = select_columns(prefix) if sc.statement == "select" else None
    if sc.quote in ("single", "double"):
        closer = "'" if sc.quote == "single" else '"'
        j = suffix.find(closer)
        if j >= 0 and all(c in "%_" for c in suffix[:j]):
            sc.closes_quote = True
            sc.wildcard_close = j > 0
            rest = suffix[j + 1:]
        else:
            rest = suffix
    else:
        rest = suffix
    sc.has_tail = bool(rest.strip(" \t\r\n)%;"))
    if sc.refusal is not None:
        pass
    elif sc.position == "table":
        sc.refusal = "the slot is a table name: no harmless read-only payload exists for it"
    elif sc.position == "limit":
        sc.refusal = "the slot is a LIMIT/OFFSET value: no harmless read-only payload exists for it"
    elif sc.quote == "backtick":
        sc.refusal = "the slot sits in a backtick-quoted identifier (MySQL dialect; only sqlite can run offline)"
    return sc


#: SQLAlchemy expression-API constructors: the statement they build binds every value as a parameter.
_SA_CONSTRUCTS = frozenset({"select", "insert", "update", "delete", "union", "union_all", "except_", "intersect",
                            "exists", "values", "lambda_stmt"})
#: SQLAlchemy calls that put raw SQL text (or a raw name) into a statement.
_SA_RAW = frozenset({"text", "literal_column", "column", "table", "quoted_name", "TextClause"})


def _sa_root(node: ast.AST) -> Optional[str]:
    """The constructor at the root of a call chain (``select(X).where(...).order_by(...)`` -> ``select``)."""
    while isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Call):
            node = func.value
            continue
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
        return name
    return None


def _assigned_construct(name: str, function: Optional[ast.AST], before: int) -> Optional[ast.AST]:
    """The single expression assigned to local ``name`` before line ``before`` (``stmt = select(...)``)."""
    if function is None:
        return None
    values = [n.value for n in ast.walk(function) if isinstance(n, ast.Assign) and n.lineno < before
              and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name]
    return values[0] if len(values) == 1 else None


def expression_api_refusal(node: Optional[ast.AST], function: Optional[ast.AST] = None, line: int = 0
                           ) -> Optional[str]:
    """Why a statement built with SQLAlchemy's expression API cannot be injected through its values (they are bound
    parameters), or ``None`` when the argument is SQL text or the statement embeds raw SQL built at runtime
    (``text(f"...")``, ``literal_column(name)``)."""
    if isinstance(node, ast.Name):
        node = _assigned_construct(node.id, function, line) or node
    root = _sa_root(node) if node is not None else None
    if root not in _SA_CONSTRUCTS:
        return None
    for inner in ast.walk(node):
        if isinstance(inner, ast.Call):
            func = inner.func
            called = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            if called in _SA_RAW and any(not isinstance(a, ast.Constant) for a in inner.args):
                return None
    return ("the statement is built with SQLAlchemy's expression API (%s(...)): the request values are bound "
            "parameters, not SQL text" % root)


def analyze_sql_context(descriptor: FindingDescriptor, source_text: Optional[str] = None) -> SqlContext:
    """Static analysis of the SQL text around the tainted slot of a ``db-execute`` finding."""
    call_name = descriptor.sink.call
    last = re.sub(r"\s+", "", call_name).rsplit(".", 1)[-1]
    if last in _REFUSED_CALLS:
        return SqlContext(call=call_name, refusal=(
            "%s() runs write statements without returning rows: a read-only differential cannot prove it" % last))
    located = locate_call(descriptor, source_text)
    if located is not None:
        argument = _danger_node(located.call, descriptor)
        bound = expression_api_refusal(argument, located.function, located.call.lineno)
        if bound:
            return SqlContext(call=call_name, refusal=bound)
        node = _unwrap_text(argument)
        if node is not None:
            sc = context_from_parts(located.evaluator.parts(node), call=call_name, source="ast")
            return sc
    node, ev = expression_evaluator(descriptor)
    node = _unwrap_text(node)
    if node is not None:
        sc = context_from_parts(ev.parts(node), call=call_name, source="expression")
        if sc.refusal is None or "no attacker-controlled slot" not in sc.refusal:
            return sc
    if descriptor.flow_shape == "direct":
        return SqlContext(quote="none", position="whole", statement="unknown", source="fallback", call=call_name)
    return SqlContext(quote="unknown", position="unknown", statement="unknown", source="fallback", call=call_name)


# --------------------------------------------------------------------------------------------
# payload shapes
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ShapeSpec:
    """One payload shape (rendering lives in :func:`render_shape`)."""

    shape_id: str          # e.g. 'boolean-dash-single'
    technique: str         # 'boolean' | 'union' | 'computed' | 'order'
    style: str             # 'balanced' | 'dash' | 'block' | 'whole' | 'expr' | 'alias' | 'case'
    quote: str             # 'none' | 'single' | 'double'
    columns: int = 1       # union column count
    key: str = "rowid"     # order key column


@dataclass
class Tokens:
    tok: str               # primary token (observation binding): in the condition / first marker half
    h2: str                # second marker half (union / computed)
    ctl: str               # control token


@dataclass
class Rendered:
    attack: str
    contradiction: Optional[str] = None
    baseline: Optional[str] = None
    benign: str = ""
    legit: str = ""
    marker: Optional[str] = None


def marker_expr(h1: str, h2: str) -> str:
    return "'%s'||'%s'" % (h1, h2)


def _cond(tok: str, truth: bool, *, open_end: bool = False, op: str = "=") -> str:
    right = tok if truth else tok + "z"
    if open_end:
        return "'%s' %s '%s" % (tok, op, right)
    return "'%s' %s '%s'" % (tok, op, right)


def _quote_variants(sc: SqlContext) -> List[str]:
    if sc.quote in ("none", "single", "double"):
        return [sc.quote]
    return ["none", "single", "double"]


def _style_order(sc: SqlContext, quote: str) -> List[str]:
    styles: List[str] = []
    balanced_ok = (quote == "none") or (quote == "single" and sc.closes_quote)
    if sc.has_tail:
        styles = ["dash", "block"] + (["balanced"] if balanced_ok else [])
    else:
        styles = (["balanced"] if balanced_ok else []) + ["dash", "block"]
    return styles


def _round_robin(groups: Sequence[List[ShapeSpec]]) -> List[ShapeSpec]:
    out: List[ShapeSpec] = []
    for i in range(max((len(g) for g in groups), default=0)):
        for g in groups:
            if i < len(g):
                out.append(g[i])
    return out


def shapes_for(sc: SqlContext, prefer: Optional[str] = None, key_columns: Sequence[str] = ("rowid",)) -> List[ShapeSpec]:
    """Ordered payload shapes for ``sc`` (most promising first, techniques interleaved).

    Order: computed / order shapes (they need no table knowledge), the two best boolean shapes, the best
    union shape, then the remaining boolean and union shapes.  A context whose quote state is unknown
    interleaves the quote states round-robin so the first attempts cover each of them.
    """
    if sc.refusal:
        return []
    boolean: List[ShapeSpec] = []
    union: List[ShapeSpec] = []
    computed: List[ShapeSpec] = []
    order: List[ShapeSpec] = []
    if sc.position == "order" or sc.kind == "order":
        for key in key_columns:
            order.append(ShapeSpec("order-case-%s" % key, "order", "case", "none", key=key))
    elif sc.position == "select-list" or sc.kind in ("expression", "column"):
        style = "alias" if sc.alias_key else "expr"
        computed.append(ShapeSpec("computed-%s" % style, "computed", style, "none"))
    elif sc.position == "whole":
        if sc.kind == "statement":
            if sc.statement in ("unknown", "select"):
                computed.append(ShapeSpec("computed-whole", "computed", "whole", "none"))
                boolean.append(ShapeSpec("boolean-whole", "boolean", "whole", "none"))
        else:
            boolean.append(ShapeSpec("boolean-whole", "boolean", "whole", "none"))
    else:
        quotes = _quote_variants(sc)
        boolean = _round_robin([
            [ShapeSpec("boolean-%s-%s" % (style, q), "boolean", style, q) for style in _style_order(sc, q)]
            for q in quotes])
        if sc.statement in ("select", "unknown") and sc.kind == "statement":
            counts = [sc.columns] if sc.columns else [2, 3]
            union = _round_robin([
                [ShapeSpec("union-%s-%s-%d" % (style, q, n), "union", style, q, columns=n)
                 for n in counts for style in ("dash", "block")]
                for q in quotes])
    pools = {"boolean": boolean, "union": union, "computed": computed, "order": order}
    ordered: List[ShapeSpec] = []
    if prefer in pools:
        ordered.extend(pools[str(prefer)])
    ordered.extend(computed)
    ordered.extend(order)
    ordered.extend(boolean[:2])
    ordered.extend(union[:1])
    ordered.extend(boolean[2:])
    ordered.extend(union[1:])
    out: List[ShapeSpec] = []
    for spec in ordered:
        if spec not in out:
            out.append(spec)
    return out


def _head(sc: SqlContext, quote: str) -> str:
    base = BASE_NUM if quote == "none" else BASE_TEXT
    closer = {"single": "'", "double": '"'}.get(quote, "")
    return base + closer + ")" * sc.depth


def render_shape(sc: SqlContext, spec: ShapeSpec, t: Tokens) -> Rendered:
    """The slot values (attack, contradiction, baseline, benign, legitimate) of ``spec`` for ``t``."""
    numeric = spec.quote == "none"
    benign = BASE_NUM if numeric else t.ctl
    legit = LEGIT_NUM if numeric else LEGIT_TEXT
    if spec.technique == "boolean":
        if spec.style == "whole":
            if sc.kind == "statement":
                attack = "SELECT 1 WHERE %s" % _cond(t.tok, True)
                contra = "SELECT 1 WHERE %s" % _cond(t.tok, False)
                return Rendered(attack, contra, WHOLE_BASELINE, benign=t.ctl, legit="SELECT 1")
            return Rendered(_cond(t.tok, True), _cond(t.tok, False), FRAGMENT_BASELINE,
                            benign=FRAGMENT_BASELINE, legit="1=1")
        head = _head(sc, spec.quote)
        paren_open = "(" * sc.depth
        op = "LIKE" if sc.wildcard_close else "="
        if spec.style == "balanced":
            if spec.quote == "single":
                tail = lambda truth: head + " OR " + paren_open + _cond(t.tok, truth, open_end=True, op=op)  # noqa: E731
            else:
                tail = lambda truth: head + " OR " + paren_open + _cond(t.tok, truth)  # noqa: E731
            attack, contra = tail(True), tail(False)
        else:
            end = " -- " if spec.style == "dash" else " /*"
            attack = head + " OR " + _cond(t.tok, True) + end
            contra = head + " OR " + _cond(t.tok, False) + end
        base = BASE_NUM if numeric else BASE_TEXT
        return Rendered(attack, contra, base, benign=benign, legit=legit)
    if spec.technique == "union":
        head = _head(sc, spec.quote)
        end = " -- " if spec.style == "dash" else " /*"
        cols = ",".join([marker_expr(t.tok, t.h2)] * max(spec.columns, 1))
        attack = "%s UNION SELECT %s%s" % (head, cols, end)
        return Rendered(attack, None, None, benign=benign, legit=legit, marker=t.tok + t.h2)
    if spec.technique == "computed":
        expr = marker_expr(t.tok, t.h2)
        if spec.style == "whole":
            attack = "SELECT %s" % expr
            benign, legit = t.ctl, "SELECT 1"
        elif spec.style == "alias":
            attack = 'pysa" , %s AS "pysb' % expr
            benign, legit = "pysalias", "pysalias"
        else:
            attack = expr
            benign, legit = t.ctl, "id"
        return Rendered(attack, None, None, benign=benign, legit=legit, marker=t.tok + t.h2)
    if spec.technique == "order":
        key = spec.key
        attack = "CASE WHEN %s THEN -%s ELSE %s END" % (_cond(t.tok, True), key, key)
        contra = "CASE WHEN %s THEN -%s ELSE %s END" % (_cond(t.tok, False), key, key)
        return Rendered(attack, contra, key, benign=key, legit=key)
    raise ValueError("unknown technique %r" % (spec.technique,))


# --------------------------------------------------------------------------------------------
# response analysis
# --------------------------------------------------------------------------------------------

@dataclass
class Snap:
    """What the oracle keeps of one HTTP response."""

    status: int
    text: str
    error: Optional[str] = None

    @property
    def usable(self) -> bool:
        return self.error is None and 100 <= self.status < 500

    @property
    def ok(self) -> bool:
        return self.error is None and 200 <= self.status < 400


def snap_of(res: Optional[HttpResult]) -> Optional[Snap]:
    if res is None:
        return None
    return Snap(status=res.status, text=res.text() if res.body is not None else "", error=res.error)


def echo_variants(value: str) -> List[str]:
    """Every way a response may reflect ``value`` verbatim (raw, HTML, JSON, URL, repr)."""
    if not value:
        return []
    out = {value, html.escape(value), html.escape(value, quote=False), json.dumps(value)[1:-1],
           urllib.parse.quote(value), urllib.parse.quote_plus(value), repr(value)[1:-1],
           value.replace("'", "&#39;"), value.replace('"', "&#34;"),
           value.replace("'", "&#39;").replace('"', "&#34;").replace("<", "&lt;").replace(">", "&gt;")}
    return [v for v in sorted(out, key=len, reverse=True) if v]


def normalise_body(text: str, echoes: Sequence[str]) -> str:
    """``text`` with every echo of the request values and every run token removed."""
    for value in echoes:
        for variant in echo_variants(value):
            text = text.replace(variant, "")
    return _TOKEN_RE.sub("", text)


def looks_like_error(text: str) -> bool:
    return bool(_ERROR_RE.search(text or ""))


_COUNT_KEYS = re.compile(r"^(?:count|total|n|rows|num|length|size)$", re.I)


def _json_units(obj: Any) -> int:
    if isinstance(obj, list):
        return len(obj)
    if isinstance(obj, dict):
        total = 0
        for key, value in obj.items():
            if isinstance(value, list):
                total += len(value)
            elif isinstance(value, bool):
                continue
            elif isinstance(value, int) and _COUNT_KEYS.match(str(key)):
                total += value
            elif isinstance(value, dict):
                total += _json_units(value)
        return total
    return 0


def row_units(text: str) -> int:
    """How many rows / items the body shows (JSON list sizes, HTML list/table rows, text lines, a
    leading '<n> results' count)."""
    stripped = (text or "").strip()
    if not stripped:
        return 0
    if stripped[0] in "[{":
        try:
            return _json_units(json.loads(stripped))
        except ValueError:
            pass
    if "<" in stripped and ">" in stripped:
        return len(re.findall(r"<(?:li|tr|option|p)\b", stripped, re.I))
    units = len([ln for ln in stripped.splitlines() if ln.strip()])
    m = re.search(r"(\d+)\s+(?:results?|rows?|items?|records?|users?|matches|entries)", stripped, re.I)
    if m:
        units += int(m.group(1))
    return units


def ordered_items(text: str) -> List[str]:
    """The ordered row list a body shows (JSON largest list, HTML rows, text lines, comma list)."""
    stripped = (text or "").strip()
    if not stripped:
        return []
    if stripped[0] in "[{":
        try:
            obj = json.loads(stripped)
        except ValueError:
            obj = None
        if obj is not None:
            lists: List[list] = []

            def walk(o: Any) -> None:
                if isinstance(o, list):
                    lists.append(o)
                    for item in o:
                        walk(item)
                elif isinstance(o, dict):
                    for item in o.values():
                        walk(item)

            walk(obj)
            if lists:
                best = max(lists, key=len)
                return [json.dumps(i, sort_keys=True) for i in best]
    if "<" in stripped and ">" in stripped:
        rows = re.findall(r"<(?:li|tr|option)\b[^>]*>(.*?)</(?:li|tr|option)>", stripped, re.I | re.S)
        return [re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", r)).strip() for r in rows]
    lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    if len(lines) == 1 and re.search(r"[,;|]", lines[0]):
        return [p.strip() for p in re.split(r"[,;|]", lines[0]) if p.strip()]
    return lines


def widened(x: Optional[Snap], base: Optional[Snap], echoes: Sequence[str]) -> Tuple[bool, str]:
    """Does ``x`` carry strictly more rows than ``base`` (after removing echoes)?"""
    if x is None:
        return False, "no response"
    if not x.ok:
        return False, "response status %s is not a success" % (x.status or x.error)
    if base is None or not base.usable:
        return False, "baseline request failed"
    nx, nb = normalise_body(x.text, echoes), normalise_body(base.text, echoes)
    if looks_like_error(nx):
        return False, "response body looks like a database error"
    if looks_like_error(nb):
        return False, "baseline body looks like a database error"
    ux, ub = row_units(nx), row_units(nb)
    if ux > ub and nx != nb:
        return True, "rows %d > baseline %d" % (ux, ub)
    return False, "rows %d vs baseline %d" % (ux, ub)


def reversed_order(x: Optional[Snap], base: Optional[Snap], echoes: Sequence[str]) -> Tuple[bool, str]:
    """Is the row order of ``x`` the baseline order reversed (>= 2 distinct rows)?"""
    if x is None:
        return False, "no response"
    if not x.ok:
        return False, "response status %s is not a success" % (x.status or x.error)
    if base is None or not base.usable:
        return False, "baseline request failed"
    nx, nb = normalise_body(x.text, echoes), normalise_body(base.text, echoes)
    if looks_like_error(nx) or looks_like_error(nb):
        return False, "response body looks like a database error"
    ix, ib = ordered_items(nx), ordered_items(nb)
    if len(ib) >= 2 and len(set(ib)) >= 2 and ix == ib[::-1] and ix != ib:
        return True, "row order reversed (%d rows)" % len(ib)
    return False, "row order %s the baseline" % ("equals" if ix == ib else "differs from")


def marker_present(x: Optional[Snap], marker: Optional[str]) -> Tuple[bool, str]:
    if x is None or not marker:
        return False, "no response / marker"
    if not x.ok:
        return False, "response status %s is not a success" % (x.status or x.error)
    if marker in x.text:
        return True, "computed marker present in the response"
    return False, "computed marker absent"


# --------------------------------------------------------------------------------------------
# baseline probe cache
# --------------------------------------------------------------------------------------------

_CACHE_LOCK = threading.Lock()
_BASELINES: Dict[str, Optional[Snap]] = {}
_CACHE_MAX = 256


def _baseline(ctx: EvalContext) -> Optional[Snap]:
    """The benign baseline response of the plan (one request per plan token, cached)."""
    params = ctx.params
    spec_dict = params.get("baseline_request")
    tokens = params.get("tokens") or []
    if not spec_dict or not tokens:
        return None
    key = str(tokens[0])
    with _CACHE_LOCK:
        if key in _BASELINES:
            return _BASELINES[key]
    try:
        snap = snap_of(ctx.run.request(RequestSpec.from_dict(spec_dict)))
    except Exception:  # noqa: BLE001 - an unreachable app is "no baseline", never a verdict
        snap = None
    with _CACHE_LOCK:
        if len(_BASELINES) >= _CACHE_MAX:
            _BASELINES.pop(next(iter(_BASELINES)))
        _BASELINES[key] = snap
    return snap


def reset_probe_cache() -> None:
    """Forget cached baselines (tests)."""
    with _CACHE_LOCK:
        _BASELINES.clear()
        _CONFIRMED.clear()


_CONFIRMED: Dict[str, Optional[str]] = {}
CONFIRMATIONS = 3          # extra identical exploit sends that must reproduce the differential
BASELINE_RECHECKS = 2      # extra baseline sends that must equal the first one


def _unstable_differential(ctx: EvalContext, fn: Any, echoes: Sequence[str], base: Optional[Snap]) -> Optional[str]:
    """``None`` when a differential seen once is reproducible, else why it is not trustworthy.

    A single exploit/baseline sample proves nothing about an app with any nondeterministic output.  The
    exploit request is re-sent ``CONFIRMATIONS`` times and must show the differential every time, and a
    further baselines (taken after the exploit samples) must equal the first.  The verdict is cached per
    plan so the engine's polling never re-sends the requests.  The requests are the plan's own read-only
    exploit and baseline values."""
    tokens = ctx.params.get("tokens") or []
    key = str(tokens[0]) if tokens else ""
    if key:
        with _CACHE_LOCK:
            if key in _CONFIRMED:
                return _CONFIRMED[key]
    problem: Optional[str] = None
    try:
        for i in range(CONFIRMATIONS):
            again = snap_of(ctx.run.request(ctx.plan.request))
            ok, detail = fn(again, base, echoes)
            if not ok:
                problem = "the differential did not reproduce on repeat %d (%s)" % (i + 1, detail)
                break
        if problem is None:
            spec_dict = ctx.params.get("baseline_request")
            for _ in range(BASELINE_RECHECKS):
                again = snap_of(ctx.run.request(RequestSpec.from_dict(spec_dict))) if spec_dict else None
                if again is None or not again.usable or base is None:
                    problem = "a baseline re-check request failed"
                    break
                if normalise_body(again.text, echoes) != normalise_body(base.text, echoes):
                    problem = "the baseline differs between identical requests"
                    break
    except Exception as exc:  # noqa: BLE001 - an unreachable app is never a verdict
        problem = "re-check failed: %s" % type(exc).__name__
    if key:
        with _CACHE_LOCK:
            _CONFIRMED[key] = problem
    return problem


# --------------------------------------------------------------------------------------------
# the verifier base (shared with orm)
# --------------------------------------------------------------------------------------------

class SqlDifferentialVerifier(FamilyVerifier):
    """Planning + differential evaluation shared by the ``sql`` and ``orm`` verifiers."""

    oracle_kinds = (ORACLE_KIND,)

    # -- analysis hooks -----------------------------------------------------------------------
    def analyze(self, ctx: PlanContext) -> SqlContext:
        raise NotImplementedError  # pragma: no cover - subclasses implement

    def key_columns_for(self, sc: SqlContext) -> Tuple[str, ...]:
        """Row-key columns usable in an ``ORDER BY CASE`` ordering differential."""
        return ("id",) if sc.django else ("rowid", "id")

    def source_text(self, ctx: PlanContext) -> Optional[str]:
        loc = ctx.descriptor.sink.location
        return ctx.read_project_file(loc.file or ctx.descriptor.file_path)

    # -- planning -----------------------------------------------------------------------------
    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        sc = self.analyze(ctx)
        if sc.refusal:
            ctx.notes.append(sc.refusal)
            return []
        specs = shapes_for(sc, ctx.recipe.payload_family, self.key_columns_for(sc))
        if not specs:
            ctx.notes.append("no SQL payload shape applies to this context")
            return []
        variants = ctx.variants()
        plans: List[ExploitPlan] = []
        for spec in specs:
            for variant in variants:
                if len(plans) >= ctx.limit:
                    return plans
                plan = self._plan(ctx, sc, spec, variant)
                if plan is not None:
                    plans.append(plan)
        return plans

    def _plan(self, ctx: PlanContext, sc: SqlContext, spec: ShapeSpec, variant: str) -> Optional[ExploitPlan]:
        factory = ctx.canary_factory
        tok = factory.token("sql").token
        h2 = factory.token("sql2").token if spec.technique in ("union", "computed") else ""
        ctl = factory.token("ctl").token
        t = Tokens(tok=tok, h2=h2, ctl=ctl)
        r = render_shape(sc, spec, t)
        if variant == "path" and any("/" in v for v in (r.attack, r.contradiction, r.benign) if v) \
                and single_segment_path_input(ctx.active_route, ctx.descriptor):
            # a '/' never reaches a path parameter that matches one segment: the request answers 404 (89 findings of
            # run43-30d in two days sent ``-1) OR 'T' = 'T' /*`` there); the shapes closing with ``--`` take the slot
            return None
        try:
            attack = ctx.request(r.attack, variant)
            controls: List[ControlSpec] = [negative_control(ctx, r.benign, variant, name="negative")]
            control_params: Dict[str, Any] = {"negative": {"role": "benign", "tokens": [ctl]}}
            if r.contradiction is not None:
                controls.append(negative_control(ctx, r.contradiction, variant, name="contradiction"))
                control_params["contradiction"] = {"role": "contradiction", "tokens": [tok]}
            controls.append(legitimate_control(ctx, r.legit, variant, expect_status=self.legitimate_expect()))
            baseline = ctx.request(r.baseline, variant) if r.baseline is not None else None
        except Exception as exc:  # adapter cannot express this variant for the route
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        echoes = [v for v in (r.attack, r.contradiction, r.baseline, r.benign) if v]
        tokens = [tok] + ([h2] if h2 else []) + [ctl]
        params: Dict[str, Any] = {
            "tokens": tokens,
            "canary_dir": ctx.canary_dir,
            "technique": spec.technique,
            "echoes": echoes,
            "controls": control_params,
        }
        if baseline is not None:
            params["baseline_request"] = baseline.to_dict()
        if r.marker:
            params["marker"] = r.marker
        oracle = OracleSpec(kind=ORACLE_KIND, params=params)
        return new_plan(ctx, verifier=self, request=attack, oracle=oracle, controls=controls,
                        shape={"payload": spec.shape_id, "technique": spec.technique, "quote": spec.quote,
                               "position": sc.position, "kind": sc.kind})

    # -- evaluation ---------------------------------------------------------------------------
    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        params = ctx.params
        technique = str(params.get("technique") or "")
        echoes = [str(e) for e in (params.get("echoes") or [])]
        is_exploit = ctx.control is None
        x = snap_of(ctx.response)
        if technique in ("union", "computed"):
            hit, detail = marker_present(x, params.get("marker"))
            data: Dict[str, Any] = {"technique": technique}
        elif technique in ("boolean", "order"):
            base = _baseline(ctx)
            fn = widened if technique == "boolean" else reversed_order
            hit, detail = fn(x, base, echoes)
            data = {"technique": technique, "baseline_status": base.status if base else None}
        else:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False,
                                                      detail="unknown technique %r" % technique))
        notes: List[str] = []
        if is_exploit and hit:
            obs = ctx.observation
            if obs is None or not (obs.matched_planned_sink and obs.carries_canary):
                hit = False
                detail = "differential seen but the planned sink did not carry this run's canary"
            else:
                notes.append("statement at %s:%s carried the canary" % (obs.file, obs.line))
                if technique in ("boolean", "order"):
                    problem = _unstable_differential(ctx, fn, echoes, base)
                    if problem:
                        # Not proof: a response that varies on its own (random sidebar, timestamps, shuffled
                        # order) fakes a differential.  Report it as inconclusive, never as a result.
                        detail = "nondeterministic response: %s" % problem
                        evidence = OracleEvidence(kind=ORACLE_KIND, observed=False, detail=detail, data=data)
                        return EvalOutcome(True, evidence, notes, inconclusive_reason=detail)
        evidence = OracleEvidence(kind=ORACLE_KIND, observed=bool(hit), detail=detail, data=data)
        return EvalOutcome(bool(hit), evidence, notes)


# --------------------------------------------------------------------------------------------
# the sql verifier
# --------------------------------------------------------------------------------------------

class SqlVerifier(SqlDifferentialVerifier):
    id = "sql"
    families = ("sql-injection",)

    def analyze(self, ctx: PlanContext) -> SqlContext:
        return analyze_sql_context(ctx.descriptor, self.source_text(ctx))

    def static_refusal(self, descriptor: FindingDescriptor, project_root: Any) -> Optional[str]:
        """The refusal planning would reach from the statement's source (a statement built with SQLAlchemy's
        expression API binds the request values): decided before the app is built."""
        source = read_project_file(project_root, descriptor.sink.location.file or descriptor.file_path)
        return analyze_sql_context(descriptor, source).refusal if source is not None else None


VERIFIER = SqlVerifier()
