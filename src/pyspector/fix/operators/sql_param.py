"""Operator ``parameterized-sql-query`` (family ``sql-injection``).

Rewrites a SQL statement that is *built as a string* from interpolated values into a statement with
driver placeholders plus a parameter tuple::

    cur.execute("SELECT id FROM users WHERE name = '" + name + "'")
        ->  cur.execute("SELECT id FROM users WHERE name = ?", (name,))              # sqlite3
    cur.execute(f"SELECT id FROM users WHERE email = '{email}' AND age > {age}")
        ->  cur.execute("SELECT id FROM users WHERE email = %s AND age > %s", (email, age))   # psycopg2
    cur.execute("SELECT * FROM t WHERE title LIKE '%%%s%%'" % q)
        ->  cur.execute("SELECT * FROM t WHERE title LIKE %s", ("%" + str(q) + "%",))  # pymysql: literal % kept

How
    The SQL expression is decomposed (:func:`pyspector.fix.cstutil.analyze_string_build`: f-string, ``+``,
    ``%``, ``.format``, implicit concatenation) and its constant skeleton is lexed like SQL (quote state,
    comments, parenthesis depth, the token before every interpolation).  Every interpolation is classified:

    * **value** (right of ``=``/``<``/``LIKE``/``LIMIT``..., an element of ``IN (...)``/``VALUES (...)``,
      or the whole content of a single-quoted literal): replaced by the driver's placeholder and moved to
      the parameter tuple.  The quotes around a value slot are removed (``'...{x}...'`` -> one placeholder
      whose parameter is the concatenation ``"..." + str(x) + "..."``); ``LIMIT``/``OFFSET`` and ``%d``
      values are wrapped in ``int()``.
    * **identifier / keyword / fragment** (table or column names, ``ORDER BY`` keys, a whole condition):
      *cannot* be bound.  The fix refuses unless the recipe supplies ``identifier_allowlist``; then the
      value is passed through an injected, idempotent guard ``_allowed_identifier(value, (...))`` that
      raises ``ValueError`` for anything outside the allowlist.

    The correct **paramstyle** is inferred per driver by tracing the receiver (``sqlite3.connect()``,
    ``conn.cursor()``, ``get_db().cursor()``, ``with ... as cur``, ``self.conn``) or, failing that, from
    the one DB driver the module imports: sqlite3/aiosqlite/pyodbc/mariadb ``?``; psycopg2/psycopg/
    pymysql/MySQLdb/mysql.connector/pg8000/Django cursors ``%s``.  ``paramstyle`` may be forced by a recipe.
    With ``%s`` placeholders every literal ``%`` of the statement is doubled (the driver would otherwise
    interpret it once parameters are present).

Supported call shapes
    ``execute(sql)``, ``execute(sql, (a, b))`` / ``[a, b]`` (new parameters are interleaved at the position of
    their placeholders; existing literal parameters are kept), ``executemany(sql, rows)`` (new constant
    parameters are prepended/appended to every row when all of them sit before/after the existing
    placeholders and are pure expressions), and ``execute(query)`` where ``query = <build>`` is the
    immediately preceding statement and ``query`` is used nowhere else.

Refuses (:class:`NoSafeFix`) when the paramstyle cannot be determined (SQLAlchemy, Oracle, asyncpg,
several drivers), the SQL is not statically reconstructible, a value is glued to an identifier/keyword or
followed by identifier characters, the interpolation sits in a comment / double-quoted or backtick
identifier / ``IN {x}`` / ``WHERE {x}`` / select list / function argument without an allowlist, the
statement uses named placeholders (``:name``, ``%(name)s``, ``$1``), a string literal contains a backslash
(MySQL escapes), the existing parameters are not a literal tuple/list, comments inside the SQL expression
would be lost, or ``executemany`` rows cannot be extended safely.

Behavioural notes (also reported in ``Edit.notes``)
    * A value is now bound as data: a payload such as ``x' OR '1'='1`` is compared literally; a numeric
      slot given non-numeric text compares as text (no rows) instead of changing the statement.
    * Multi-leaf builds (``"a" + b + "c"`` across lines) are re-emitted as a single literal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

import libcst as cst
from libcst.metadata import BuiltinAssignment

from pyspector.fix import cstutil
from pyspector.fix.cstutil import Part
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.registry import validate_params

OPERATOR_ID = "parameterized-sql-query"

SQL_METHODS = ("execute", "executemany")

HELPER_NAME = "_allowed_identifier"
HELPER_SOURCE = '''def _allowed_identifier(value, allowed):
    """Return ``value`` when it is one of the ``allowed`` SQL identifiers; refuse anything else."""
    if isinstance(value, str) and value in allowed:
        return value
    raise ValueError("refusing SQL identifier %r: not in the allowlist" % (value,))
'''

#: DB-API modules -> paramstyle the placeholders of ``execute`` use.
DRIVER_STYLES: Dict[str, str] = {
    "sqlite3": "qmark", "sqlite3.dbapi2": "qmark", "pysqlite2": "qmark", "aiosqlite": "qmark",
    "pyodbc": "qmark", "mariadb": "qmark", "apsw": "qmark",
    "psycopg2": "format", "psycopg": "format", "pymysql": "format", "MySQLdb": "format",
    "mysql.connector": "format", "pymssql": "format", "pg8000": "format", "aiomysql": "format",
    "asyncmy": "format", "aiopg": "format", "django.db": "format",
}
#: Modules whose presence makes the module-level fallback inference unsafe (different calling
#: conventions / paramstyles / ORM layers that also expose ``execute``).
UNSUPPORTED_MODULES = (
    "sqlalchemy", "flask_sqlalchemy", "sqlmodel", "peewee", "asyncpg", "cx_Oracle", "oracledb", "databases",
    "tortoise", "records", "pony", "records", "ibm_db", "snowflake",
)

_PLACEHOLDER = {"qmark": "?", "format": "%s"}
_COMPARE_OPS = ("=", "==", "<", ">", "<=", ">=", "<>", "!=", "!<", "!>")
_VALUE_KEYWORDS = ("LIKE", "ILIKE", "GLOB", "REGEXP", "RLIKE", "LIMIT", "OFFSET", "BETWEEN", "THEN", "ELSE")
_IDENT_BEFORE_STRING = ("FROM", "JOIN", "INTO", "UPDATE", "TABLE", "AS", "ON", "USING", "BY", "DATABASE", "INDEX")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?(\s+(ASC|DESC|asc|desc))?$")
_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")
_NUM_RE = re.compile(r"[0-9]+(\.[0-9]+)?")
_OP_CHARS = "=<>!+-*/|&^~%"
_SQL_START_RE = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE|REPLACE|WITH|CREATE|DROP|ALTER)\b", re.I)


class _Refusal(Exception):
    pass


# --------------------------------------------------------------------------------------------
# planning the parameterised statement
# --------------------------------------------------------------------------------------------

@dataclass
class NewParam:
    node: cst.BaseExpression
    before: int          # number of pre-existing placeholders that precede this one in the statement


@dataclass
class SqlPlan:
    items: List[Tuple[str, Any]]          # ("text", str) | ("ph", NewParam) | ("ident", expression)
    new_params: List[NewParam]
    n_existing: int
    quote: str                            # quote character of the original expression ("'" or '"')
    start: str                            # leading quote token of the original literal (", ', \"\"\", ''')
    uses_str: bool = False
    uses_int: bool = False

    @property
    def idents(self) -> List[cst.BaseExpression]:
        return [v for k, v in self.items if k == "ident"]


_ESCAPE_CALLS = frozenset({
    "repr", "ascii", "escape", "escape_string", "quote", "quote_sql", "sql_quote", "mysql_real_escape_string",
    "real_escape_string", "addslashes", "sanitize", "sanitise", "clean",
})


def _is_join_call(node: cst.BaseExpression) -> bool:
    return (isinstance(node, cst.Call) and isinstance(node.func, cst.Attribute) and node.func.attr.value == "join")


def _manual_escape(node: cst.BaseExpression) -> str:
    """Name of the hand-written escaping/quoting applied to ``node`` (``repr(x)``, ``x.replace("'", "''")``,
    ``escape_string(x)``), or ``''``."""
    current: Any = node
    while isinstance(current, cst.Call):
        func = current.func
        name = func.value if isinstance(func, cst.Name) else (func.attr.value if isinstance(func, cst.Attribute) else "")
        if name in _ESCAPE_CALLS:
            return name
        if name == "replace" and current.args:
            first = cstutil.literal_value(current.args[0].value)
            if isinstance(first, str) and any(ch in first for ch in "'\"\\"):
                return "replace"
        current = func.value if isinstance(func, cst.Attribute) else None
    return ""


class _Lexer:
    """Walks the parts of a string build like an SQL lexer and produces a :class:`SqlPlan`."""

    def __init__(self, parsed: cstutil.ParsedSource, style: str, existing: bool, allowlist: Sequence[str],
                 quote: str) -> None:
        self.parsed = parsed
        self.style = style
        self.existing = existing
        self.allowlist = tuple(allowlist)
        self.quote = quote
        self.next_text = ""           # literal text right after the slot being fed (lookahead)
        self.state = "code"            # code | sq | dq | bt | lc | bc
        self.tokens: List[Tuple[str, str, bool]] = []     # (kind, text, flag)
        self.parens: List[Optional[Tuple[str, str, bool]]] = []
        self.between_pending = 0
        self.buf = ""
        self.items: List[Tuple[str, Any]] = []
        self.new_params: List[NewParam] = []
        self.n_existing = 0
        self.last_char = ""
        self.boundary_check = False
        self.region_items: List[Tuple[str, Any]] = []
        self.region_raw = ""
        self.region_prev: Optional[Tuple[str, str, bool]] = None
        self.region_has_expr = False
        self.uses_str = False
        self.uses_int = False

    # -- output helpers ----------------------------------------------------------------------
    def _emit(self, text: str) -> None:
        if self.style == "format" and not self.existing:
            text = text.replace("%", "%%")
        self.buf += text

    def _flush(self) -> None:
        if self.buf:
            self.items.append(("text", self.buf))
            self.buf = ""

    def _emit_placeholder(self, node: cst.BaseExpression) -> None:
        self._flush()
        param = NewParam(node=node, before=self.n_existing)
        self.new_params.append(param)
        self.items.append(("ph", param))

    # -- lexing ------------------------------------------------------------------------------
    def feed(self, text: str, followed_by_expr: bool) -> None:
        if self.boundary_check and text:
            nxt = text[0]
            if nxt.isalnum() or nxt in "_.'\"`$":
                raise _Refusal("an interpolated value is directly followed by identifier text (%r): it is not a "
                               "whole SQL value" % nxt)
        self.boundary_check = False
        i = 0
        n = len(text)
        while i < n:
            c = text[i]
            st = self.state
            if st == "code":
                i = self._code(text, i, followed_by_expr)
            elif st == "sq":
                if c == "\\":
                    raise _Refusal("a string literal contains a backslash escape (MySQL-style escapes cannot be "
                                   "rewritten safely)")
                if c == "'":
                    if i + 1 < n and text[i + 1] == "'":
                        self.region_raw += "''"
                        self._region_text("'")
                        i += 2
                        continue
                    if i + 1 >= n and followed_by_expr:
                        raise _Refusal("a quote directly before an interpolation is ambiguous (closing quote or "
                                       "escaped quote)")
                    self._close_region()
                    i += 1
                    continue
                self.region_raw += c
                self._region_text(c)
                i += 1
            elif st in ("dq", "bt"):
                close = '"' if st == "dq" else "`"
                self._emit(c)
                if c == close:
                    if i + 1 < n and text[i + 1] == close:
                        self._emit(close)
                        i += 2
                        continue
                    self.state = "code"
                    self.tokens.append(("qid", "", False))
                i += 1
            elif st == "lc":
                self._emit(c)
                if c == "\n":
                    self.state = "code"
                i += 1
            else:  # bc
                if text.startswith("*/", i):
                    self._emit("*/")
                    self.state = "code"
                    i += 2
                else:
                    self._emit(c)
                    i += 1
        if self.state == "code" and text:
            self.last_char = text[-1]

    def _region_text(self, ch: str) -> None:
        if self.region_items and self.region_items[-1][0] == "lit":
            self.region_items[-1] = ("lit", self.region_items[-1][1] + ch)
        else:
            self.region_items.append(("lit", ch))

    def _code(self, text: str, i: int, followed_by_expr: bool) -> int:
        c = text[i]
        if c.isspace():
            self._emit(c)
            return i + 1
        if c == "'":
            self.state = "sq"
            self.region_items = []
            self.region_raw = "'"
            self.region_has_expr = False
            self.region_prev = self.tokens[-1] if self.tokens else None
            return i + 1
        if c == '"':
            self.state = "dq"
            self._emit(c)
            return i + 1
        if c == "`":
            self.state = "bt"
            self._emit(c)
            return i + 1
        if text.startswith("--", i):
            self.state = "lc"
            self._emit("--")
            return i + 2
        if text.startswith("/*", i):
            self.state = "bc"
            self._emit("/*")
            return i + 2
        if c == "?" and self.style == "qmark":
            if not self.existing:
                raise _Refusal("the statement contains a literal '?' outside quotes but no parameters")
            self.n_existing += 1
            self.buf += c
            self.tokens.append(("ph", "?", False))
            return i + 1
        if c == "%" and self.style == "format" and self.existing:
            if text.startswith("%%", i):
                self.buf += "%%"
                self.tokens.append(("op", "%", False))
                return i + 2
            if text.startswith("%s", i):
                self.n_existing += 1
                self.buf += "%s"
                self.tokens.append(("ph", "%s", False))
                return i + 2
            raise _Refusal("the statement uses a %-placeholder other than %s (named parameters are not supported)")
        if c == ":" and i + 1 < len(text) and (text[i + 1].isalpha() or text[i + 1] == "_") \
                and not (i > 0 and text[i - 1] == ":"):
            raise _Refusal("the statement uses named placeholders (:name)")
        if c == "$" and i + 1 < len(text) and text[i + 1].isdigit():
            raise _Refusal("the statement uses numbered placeholders ($1)")
        m = _WORD_RE.match(text, i)
        if m:
            word = m.group(0)
            flag = False
            up = word.upper()
            if up == "BETWEEN":
                self.between_pending += 1
            elif up == "AND" and self.between_pending > 0:
                self.between_pending -= 1
                flag = True
            self._emit(word)
            self.tokens.append(("word", word, flag))
            return m.end()
        m = _NUM_RE.match(text, i)
        if m:
            self._emit(m.group(0))
            self.tokens.append(("num", m.group(0), False))
            return m.end()
        if c in _OP_CHARS or c == ":":
            j = i
            while j < len(text) and (text[j] in _OP_CHARS or text[j] == ":") and not text.startswith("--", j) \
                    and not text.startswith("/*", j):
                j += 1
            run = text[i:j] or c
            if j == i:
                j = i + 1
            self._emit(run)
            self.tokens.append(("op", run, False))
            return j
        if c == "(":
            self.parens.append(self.tokens[-1] if self.tokens else None)
        elif c == ")" and self.parens:
            self.parens.pop()
        self._emit(c)
        self.tokens.append(("punct", c, False))
        return i + 1

    # -- regions (single-quoted literals) -------------------------------------------------------
    def _close_region(self) -> None:
        self.state = "code"
        if not self.region_has_expr:
            self._emit(self.region_raw + "'")
            self.tokens.append(("str", "", False))
            self.last_char = "'"
            return
        prev = self.region_prev
        if prev is not None and prev[0] == "word" and prev[1].upper() in _IDENT_BEFORE_STRING:
            raise _Refusal("an interpolation inside quotes after %s is an identifier, not a value" % prev[1].upper())
        if prev is not None and prev[0] == "slot":
            raise _Refusal("two interpolations are adjacent")
        self._emit_placeholder(self._region_param())
        self.tokens.append(("ph", "", False))
        self.last_char = "'"

    def _region_param(self) -> cst.BaseExpression:
        operands: List[cst.BaseExpression] = []
        acc = ""
        for kind, value in self.region_items:
            if kind == "lit":
                acc += value
                continue
            if acc:
                operands.append(cstutil.string_node(acc, self.quote, self.parsed.encoding))
                acc = ""
            operands.append(self._coerce(value, quoted=True, int_slot=False))
        if acc or not operands:
            operands.append(cstutil.string_node(acc, self.quote, self.parsed.encoding))
        return operands[0] if len(operands) == 1 else cstutil.add_chain(operands)

    def _coerce(self, part: Part, quoted: bool, int_slot: bool) -> cst.BaseExpression:
        node = part.node
        assert node is not None
        if part.conversion == "int":
            self.uses_int = True
            inner = cstutil.call_node(cst.Name("int"), [node])
            if quoted:
                self.uses_str = True
                return cstutil.call_node(cst.Name("str"), [inner])
            return inner
        if int_slot:
            self.uses_int = True
            return cstutil.call_node(cst.Name("int"), [node])
        if quoted and part.conversion == "str" and not cstutil.is_known_str(node, self.parsed):
            self.uses_str = True
            return cstutil.call_node(cst.Name("str"), [node])
        return node

    # -- interpolation slots ----------------------------------------------------------------
    def slot(self, part: Part) -> None:
        if part.pre_quoted:
            raise _Refusal("a shell-quoted operand inside SQL")
        node = part.node
        assert node is not None
        escaped = _manual_escape(node)
        if escaped:
            raise _Refusal("the interpolated value is already escaped/quoted by hand (%s): binding it as a "
                           "parameter would store or match the escape characters themselves" % escaped)
        st = self.state
        if st == "sq":
            self.region_items.append(("expr", part))
            self.region_has_expr = True
            return
        if st in ("lc", "bc"):
            raise _Refusal("an interpolation inside an SQL comment")
        if st in ("dq", "bt"):
            self._ident(node, "inside a quoted identifier", True)
            return
        if self.tokens and self.tokens[-1][0] == "slot":
            raise _Refusal("two interpolations are adjacent")
        prev = self.tokens[-1] if self.tokens else None
        glued = bool(self.last_char) and (self.last_char.isalnum() or self.last_char in "_$.'\"`")
        found = self._value_context(prev, glued)
        if found is not None:
            self._ident(node, found[0], found[1])
            return
        int_slot = prev is not None and prev[0] == "word" and prev[1].upper() in ("LIMIT", "OFFSET")
        if self._in_list_context(prev) and part.conversion != "int" and (
                _is_join_call(node) or (prev[1] == "(" and self.next_text.lstrip().startswith(")"))):
            raise _Refusal("the interpolated value fills a whole IN (...) list: bound as ONE parameter it would "
                           "match a single value instead of the list items (one placeholder per item is needed)")
        self._emit_placeholder(self._coerce(part, quoted=False, int_slot=int_slot))
        self.tokens.append(("slot", "", False))
        self.boundary_check = True
        self.last_char = ""

    def _in_list_context(self, prev: Optional[Tuple[str, str, bool]]) -> bool:
        if prev is None or prev[0] != "punct" or prev[1] not in ("(", ","):
            return False
        pred = self.parens[-1] if self.parens else None
        return bool(pred is not None and pred[0] == "word" and pred[1].upper() == "IN")

    def _ident(self, node: cst.BaseExpression, why: str, guardable: bool) -> None:
        if not guardable:
            raise _Refusal("the interpolated value is %s: it cannot be bound as a parameter and no allowlist can "
                           "make it safe" % why)
        if not self.allowlist:
            raise _Refusal("the interpolated value is %s and cannot be bound as a parameter (supply "
                           "identifier_allowlist to guard it instead)" % why)
        self._flush()
        self.items.append(("ident", node))
        self.tokens.append(("slot", "", False))
        self.last_char = ""

    def _value_context(self, prev: Optional[Tuple[str, str, bool]], glued: bool) -> Optional[Tuple[str, bool]]:
        """``None`` when a bound parameter fits at this position, else ``(what the slot is, can an identifier
        allowlist guard it)``."""
        if glued:
            return "part of an identifier or keyword", True
        if prev is None:
            return "the start of the statement", False
        kind, text, flag = prev
        if kind == "op" and text in _COMPARE_OPS:
            return None
        if kind == "op":
            return "an operand of an arithmetic/concatenation operator (%s)" % text, False
        if kind == "word":
            up = text.upper()
            if up in _VALUE_KEYWORDS:
                return None
            if up == "AND" and flag:
                return None
            if up in ("OR", "AND", "WHERE", "HAVING", "ON"):
                return "a whole condition fragment", False
            if up in ("FROM", "JOIN", "INTO", "UPDATE", "TABLE"):
                return "a table name", True
            if up == "BY":
                return "an ORDER BY / GROUP BY key", True
            if up == "IN":
                return "an IN-list fragment", False
            if up == "SELECT":
                return "a select-list expression", True
            return "an identifier or keyword position", True
        if kind == "punct" and text in ("(", ","):
            pred = self.parens[-1] if self.parens else None
            if pred is not None and pred[0] == "word" and pred[1].upper() in ("IN", "VALUES"):
                return None
            if text == "(":
                return "a parenthesised expression or function argument", False
            return "a list item outside IN (...) / VALUES (...)", False
        if kind in ("ph", "slot", "str", "num"):
            return "a value position that follows another value", False
        return "an unsupported SQL position", False

    # -- end -----------------------------------------------------------------------------------
    def finish(self, build: cstutil.StringBuild) -> SqlPlan:
        if self.state == "sq":
            raise _Refusal("an unterminated string literal in the statement")
        self._flush()
        return SqlPlan(items=self.items, new_params=self.new_params, n_existing=self.n_existing,
                       quote=self.quote, start=_leading_quote_token(build.node) if build.node is not None else '"',
                       uses_str=self.uses_str, uses_int=self.uses_int)


def _leading_quote_token(expr: Optional[cst.CSTNode]) -> str:
    """The opening quote token (``"``, ``'``, ``\"\"\"`` or ``'''``) of the first string leaf of ``expr``."""
    node = expr
    while node is not None:
        if isinstance(node, cst.SimpleString):
            body = node.value.lstrip("rRbBuUfF")
            return body[:3] if body[:3] in ('"""', "'''") else body[:1]
        if isinstance(node, cst.FormattedString):
            body = node.start.lstrip("rRbBuUfF")
            return body[:3] if body[:3] in ('"""', "'''") else body[:1]
        if isinstance(node, cst.ConcatenatedString):
            node = node.left
        elif isinstance(node, cst.BinaryOperation):
            node = node.left
        elif isinstance(node, cst.Call) and isinstance(node.func, cst.Attribute):
            node = node.func.value
        else:
            break
    return '"'


def plan_sql_build(parsed: cstutil.ParsedSource, expr: cst.BaseExpression, style: str, existing: bool,
                   allowlist: Sequence[str] = ()) -> SqlPlan:
    """Decompose ``expr`` and plan its parameterised form.  Raises :class:`NoSafeFix` on refusal."""
    try:
        build = cstutil.analyze_string_build(expr, parsed.imported_name)
    except cstutil.StringFormError as exc:
        raise NoSafeFix("the SQL string cannot be decomposed safely: %s" % exc, OPERATOR_ID)
    if not build.expressions:
        raise NoSafeFix("the SQL statement is a constant string with no interpolation: nothing to fix", OPERATOR_ID)
    if cstutil.comments_in(expr):
        raise NoSafeFix("comments inside the SQL expression would be lost", OPERATOR_ID)
    if existing and build.kind == "percent" and style == "format":
        raise NoSafeFix("a %-formatted statement that already has parameters cannot be merged safely", OPERATOR_ID)
    quote = build.quote if build.quote in ("'", '"') else '"'
    lexer = _Lexer(parsed, style, existing, allowlist, quote)
    try:
        parts = build.parts
        for idx, part in enumerate(parts):
            if part.kind == "lit":
                lexer.feed(part.text, followed_by_expr=idx + 1 < len(parts) and parts[idx + 1].kind == "expr")
            else:
                nxt = parts[idx + 1] if idx + 1 < len(parts) else None
                lexer.next_text = nxt.text if nxt is not None and nxt.kind == "lit" else ""
                lexer.slot(part)
        return lexer.finish(build)
    except _Refusal as exc:
        raise NoSafeFix(str(exc), OPERATOR_ID)


# --------------------------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------------------------

def render_literal(text: str, start: str, encoding: str) -> cst.SimpleString:
    """A plain string literal for ``text`` in the quote style ``start`` (triple quotes keep raw newlines)."""
    if start not in ('"""', "'''"):
        return cstutil.string_node(text, start if start in ("'", '"') else '"', encoding)
    q = start[0]
    out: List[str] = []
    for i, ch in enumerate(text):
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\r":
            out.append("\\r")
        elif ch == q and (text[i:i + 3] == q * 3 or i == len(text) - 1):
            out.append("\\" + q)
        elif ch in ("\n", "\t"):
            out.append(ch)
        elif ord(ch) < 32 or ord(ch) == 127:
            out.append("\\x%02x" % ord(ch))
        elif not cstutil._encodable(ch, encoding):
            out.append("\\u%04x" % ord(ch) if ord(ch) <= 0xFFFF else "\\U%08x" % ord(ch))
        else:
            out.append(ch)
    return cst.SimpleString(start + "".join(out) + start)


def render_sql(plan: SqlPlan, style: str, allowlist: Sequence[str], encoding: str,
               original: cst.BaseExpression) -> cst.BaseExpression:
    """The new SQL expression: one literal, or ``"..." + _allowed_identifier(x, (...)) + "..."``."""
    ph = _PLACEHOLDER[style]
    operands: List[cst.BaseExpression] = []
    acc = ""
    for kind, value in plan.items:
        if kind == "text":
            acc += value
        elif kind == "ph":
            acc += ph
        else:
            if acc:
                operands.append(render_literal(acc, plan.start, encoding))
                acc = ""
            allowed = cst.Tuple(elements=[cst.Element(value=cstutil.string_node(a, plan.quote, encoding))
                                          for a in allowlist])
            operands.append(cstutil.call_node(cst.Name(HELPER_NAME), [value, allowed]))
    if acc or not operands:
        operands.append(render_literal(acc, plan.start, encoding))
    node = operands[0] if len(operands) == 1 else cstutil.add_chain(operands)
    if original.lpar:
        node = node.with_changes(lpar=original.lpar, rpar=original.rpar)
    return node


def _spaced_comma(comma: Any) -> bool:
    """A comma that already separates with whitespace (``(a, b)`` or a line break), not a tuple's ``(a,)``."""
    if not isinstance(comma, cst.Comma):
        return False
    after = comma.whitespace_after
    return isinstance(after, cst.ParenthesizedWhitespace) or bool(getattr(after, "value", ""))


def merge_parameters(plan: SqlPlan, template: Optional[Union[cst.Tuple, cst.List]],
                     as_list: bool = False) -> cst.BaseExpression:
    """The parameter container: existing elements interleaved with the new parameters by placeholder position.

    A new container is a tuple, or a list when ``as_list`` (Django ``raw``/``extra`` style)."""
    existing: List[cst.Element] = []
    if template is not None:
        for el in template.elements:
            if not isinstance(el, cst.Element):
                raise NoSafeFix("the existing parameters contain a starred element", OPERATOR_ID)
            existing.append(el)
    if len(existing) != plan.n_existing:
        raise NoSafeFix("the statement has %d placeholder(s) but %d parameter(s) are given"
                        % (plan.n_existing, len(existing)), OPERATOR_ID)
    sequence: List[Tuple[str, Any]] = []
    for k in range(plan.n_existing + 1):
        for np in plan.new_params:
            if np.before == k:
                sequence.append(("new", np.node))
        if k < plan.n_existing:
            sequence.append(("old", existing[k]))
    sep = cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))
    for el in existing[:-1]:
        if _spaced_comma(el.comma):
            sep = el.comma
            break
    last_comma: Any = cst.MaybeSentinel.DEFAULT
    if existing and isinstance(existing[-1].comma, cst.Comma) \
            and isinstance(existing[-1].comma.whitespace_after, cst.ParenthesizedWhitespace):
        last_comma = existing[-1].comma       # multi-line layout with a trailing comma
    elements: List[cst.Element] = []
    for idx, (kind, value) in enumerate(sequence):
        is_last = idx == len(sequence) - 1
        if kind == "old":
            el = value
            comma = last_comma if is_last else (el.comma if _spaced_comma(el.comma) else sep)
            elements.append(el.with_changes(comma=comma))
        else:
            elements.append(cst.Element(value=value, comma=last_comma if is_last else sep))
    if template is not None:
        return template.with_changes(elements=elements)
    return cst.List(elements=elements) if as_list else cst.Tuple(elements=elements)


# --------------------------------------------------------------------------------------------
# driver / paramstyle inference
# --------------------------------------------------------------------------------------------

def _imported_modules(module: cst.Module) -> Set[str]:
    """Dotted module names imported anywhere in ``module`` (``from a.b import c`` -> ``a.b``)."""
    found: Set[str] = set()

    class _V(cst.CSTVisitor):
        def visit_Import(self, node: cst.Import) -> None:
            for alias in node.names:
                name = cstutil.dotted_name(alias.name)
                if name:
                    found.add(name)

        def visit_ImportFrom(self, node: cst.ImportFrom) -> None:
            if node.module is not None and not node.relative:
                name = cstutil.dotted_name(node.module)
                if name:
                    found.add(name)

    module.visit(_V())
    return found


def _driver_style(qualified: str) -> Optional[str]:
    """Paramstyle for a qualified imported name such as ``sqlite3.connect`` or ``django.db.connection.cursor``."""
    for prefix in sorted(DRIVER_STYLES, key=len, reverse=True):
        if qualified == prefix or qualified.startswith(prefix + "."):
            return DRIVER_STYLES[prefix]
    return None


def _assigned_values(root: cst.CSTNode, key: str) -> List[cst.BaseExpression]:
    found: List[cst.BaseExpression] = []

    class _V(cst.CSTVisitor):
        def visit_Assign(self, node: cst.Assign) -> None:
            for target in node.targets:
                if cstutil.dotted_name(target.target) == key:
                    found.append(node.value)

        def visit_AnnAssign(self, node: cst.AnnAssign) -> None:
            if node.value is not None and cstutil.dotted_name(node.target) == key:
                found.append(node.value)

        def visit_WithItem(self, node: cst.WithItem) -> None:
            if node.asname is not None and cstutil.dotted_name(node.asname.name) == key:  # type: ignore[arg-type]
                found.append(node.item)

    root.visit(_V())
    return found


class _DriverResolver:
    """Best-effort data flow: which DB driver does an expression come from?"""

    UNKNOWN = "?"

    def __init__(self, parsed: cstutil.ParsedSource) -> None:
        self.parsed = parsed

    def enclosing(self, node: cst.CSTNode) -> cst.CSTNode:
        cur: Optional[cst.CSTNode] = node
        while cur is not None:
            if isinstance(cur, cst.FunctionDef):
                return cur
            cur = self.parsed.parent_of(cur)
        return self.parsed.module

    def style_of(self, expr: cst.CSTNode, scope: cst.CSTNode, depth: int = 0,
                 seen: Optional[Set[Tuple[int, str]]] = None) -> Optional[str]:
        """The paramstyle of ``expr``'s driver, ``None`` when unknown or inconsistent."""
        if depth > 6:
            return None
        seen = seen if seen is not None else set()
        if isinstance(expr, cst.Await):
            return self.style_of(expr.expression, scope, depth + 1, seen)
        if isinstance(expr, cst.Subscript):
            base = self.parsed.imported_name(expr.value)
            if base and base.startswith("django.db.connections"):
                return "format"
            return None
        if isinstance(expr, cst.Call):
            func = expr.func
            qualified = self.parsed.imported_name(func)
            if qualified:
                if qualified.endswith(".connect") or qualified.startswith("django.db.connection"):
                    style = _driver_style(qualified)
                    if style:
                        return style
                if qualified.split(".")[0] in UNSUPPORTED_MODULES:
                    return None
            if isinstance(func, cst.Attribute) and func.attr.value in ("cursor", "execute", "executemany",
                                                                         "__enter__", "begin", "acquire"):
                return self.style_of(func.value, scope, depth + 1, seen)
            if isinstance(func, cst.Name):
                return self._function_returns(func.value, depth, seen)
            return None
        key = cstutil.dotted_name(expr)
        if key is None:
            return None
        qualified = self.parsed.imported_name(expr)
        if qualified and qualified.startswith("django.db.connection"):
            return "format"
        marker = (id(scope), key)
        if marker in seen:
            return None
        seen.add(marker)
        values = _assigned_values(scope, key)
        if not values and scope is not self.parsed.module:
            values = _assigned_values(self.parsed.module, key)
            scope = self.parsed.module
        if not values:
            return None
        styles = {self.style_of(v, scope, depth + 1, seen) for v in values}
        if len(styles) == 1:
            return next(iter(styles))
        return None

    def _function_returns(self, name: str, depth: int, seen: Set[Tuple[int, str]]) -> Optional[str]:
        for stmt in self.parsed.module.body:
            if isinstance(stmt, cst.FunctionDef) and stmt.name.value == name:
                returns: List[cst.BaseExpression] = []

                class _R(cst.CSTVisitor):
                    def visit_Return(self, node: cst.Return) -> None:
                        if node.value is not None:
                            returns.append(node.value)

                stmt.visit(_R())
                if not returns:
                    return None
                styles = {self.style_of(r, stmt, depth + 1, seen) for r in returns}
                return next(iter(styles)) if len(styles) == 1 else None
        return None


def infer_paramstyle(parsed: cstutil.ParsedSource, call: cst.Call) -> Tuple[Optional[str], str]:
    """``(paramstyle, why)``: the style of ``call``'s driver, or ``(None, reason)`` when it cannot be told."""
    resolver = _DriverResolver(parsed)
    func = call.func
    if isinstance(func, cst.Attribute):
        style = resolver.style_of(func.value, resolver.enclosing(call))
        if style:
            return style, "receiver traced to a DB-API driver"
    modules = _imported_modules(parsed.module)
    unsupported = sorted(m for m in modules if m.split(".")[0] in UNSUPPORTED_MODULES)
    if unsupported:
        return None, ("the DB layer is not a plain DB-API driver (%s imported) and the receiver could not be "
                      "traced" % ", ".join(unsupported))
    styles = {s for m in modules for s in [_driver_style(m)] if s}
    if len(styles) == 1:
        return next(iter(styles)), "single DB driver imported by the module"
    if not styles:
        return None, "no DB-API driver (sqlite3, psycopg2, pymysql, MySQLdb, Django) found in the module"
    return None, "the module uses drivers with different paramstyles and the receiver could not be traced"


# --------------------------------------------------------------------------------------------
# purity (executemany: the new parameters are evaluated once per row)
# --------------------------------------------------------------------------------------------

def _is_pure(expr: cst.BaseExpression) -> bool:
    if isinstance(expr, (cst.Name, cst.Integer, cst.Float, cst.SimpleString)):
        return True
    if isinstance(expr, cst.Attribute):
        return _is_pure(expr.value)
    if isinstance(expr, cst.Subscript):
        return _is_pure(expr.value) and all(
            isinstance(s, cst.SubscriptElement) and isinstance(s.slice, cst.Index)
            and isinstance(s.slice.value, (cst.SimpleString, cst.Integer, cst.Name)) for s in expr.slice)
    if isinstance(expr, cst.BinaryOperation) and isinstance(expr.operator, cst.Add):
        return _is_pure(expr.left) and _is_pure(expr.right)
    if isinstance(expr, cst.Call) and isinstance(expr.func, cst.Name) and expr.func.value in ("str", "int") \
            and len(expr.args) == 1 and not expr.args[0].star and expr.args[0].keyword is None:
        return _is_pure(expr.args[0].value)
    return False


# --------------------------------------------------------------------------------------------
# metrics for the postcondition
# --------------------------------------------------------------------------------------------

def _unguarded_interpolations(parsed: cstutil.ParsedSource) -> int:
    """Interpolations left in executed SQL builds: ``execute``/``executemany`` first arguments and
    ``name = <sql build>`` where ``name`` is such an argument."""
    total = 0

    def count(expr: cst.BaseExpression) -> int:
        try:
            build = cstutil.analyze_string_build(expr, parsed.imported_name)
        except cstutil.StringFormError:
            return 0
        n = 0
        for part in build.expressions:
            node = part.node
            if isinstance(node, cst.Call) and isinstance(node.func, cst.Name) and node.func.value == HELPER_NAME:
                continue
            n += 1
        return n

    executed: Set[str] = set()                  # names passed as the statement: their SQL builds are executed
    for call, _ in parsed.calls():
        if isinstance(call.func, cst.Attribute) and call.func.attr.value in SQL_METHODS and call.args \
                and not call.args[0].star:
            total += count(call.args[0].value)
            if isinstance(call.args[0].value, cst.Name):
                executed.add(call.args[0].value.value)

    class _A(cst.CSTVisitor):
        def visit_Assign(self, node: cst.Assign) -> None:
            nonlocal total
            targets = {t.target.value for t in node.targets if isinstance(t.target, cst.Name)}
            if not targets & executed:
                return                          # a text that is shown or logged, not executed
            first = None
            try:
                build = cstutil.analyze_string_build(node.value, parsed.imported_name)
                first = build.parts[0].text if build.parts and build.parts[0].kind == "lit" else None
            except cstutil.StringFormError:
                return
            if first is not None and _SQL_START_RE.match(first):
                total += count(node.value)

    parsed.module.visit(_A())
    return total


# --------------------------------------------------------------------------------------------
# the operator
# --------------------------------------------------------------------------------------------

class ParameterizedSqlOperator(FixOperator):
    id = OPERATOR_ID
    families = ("sql-injection",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "paramstyle": {
                "type": "string",
                "enum": ["auto", "qmark", "format"],
                "default": "auto",
                "description": "placeholder style; auto infers it from the DB driver (qmark '?', format '%s')",
            },
            "identifier_allowlist": {
                "type": "array",
                "items": {"type": "string", "minLength": 1, "maxLength": 80},
                "maxItems": 64,
                "default": [],
                "description": "SQL identifiers an interpolated table/column/ORDER BY slot may take; those slots "
                               "are guarded instead of bound (empty: such statements are refused)",
            },
        },
        "additionalProperties": False,
    }
    priority = 10

    def describe(self) -> str:
        return ("Bind interpolated SQL values as parameters (placeholders + params tuple, paramstyle per driver); "
                "identifiers only through an explicit allowlist")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)

        def accept(call: cst.Call) -> bool:
            return isinstance(call.func, cst.Attribute) and call.func.attr.value in SQL_METHODS

        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col, accept)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
        assert isinstance(call.func, cst.Attribute)
        method = call.func.attr.value
        if cstutil.has_star_args(call):
            raise NoSafeFix("the call uses *args/**kwargs: the statement and parameters cannot be determined", self.id)

        sql_pos, sql_arg = self._sql_argument(call)
        self._check_descriptor_argument(ctx, sql_arg)
        params_found = self._params_argument(call, sql_pos)
        if params_found is not None and method == "execute":
            value = params_found[1].value
            if not isinstance(value, (cst.Tuple, cst.List)):
                raise NoSafeFix("the existing parameters are not a literal tuple/list: they cannot be merged "
                                "with the new ones", self.id)
        if method == "executemany" and params_found is None:
            raise NoSafeFix("executemany without a rows argument", self.id)

        sql_expr = sql_arg.value
        assign: Optional[cst.Assign] = None
        bound_at_call = False
        if isinstance(sql_expr, cst.Name):
            try:
                assign = self._preceding_assignment(ctx, call, sql_expr)
                build_expr = assign.value
            except NoSafeFix as refusal:
                # built earlier in the function, or also shown or logged: bind its values at the call itself
                build_expr = self._definition_bound_at_call(ctx, call, sql_expr, refusal)
                bound_at_call = True
        else:
            build_expr = sql_expr

        style, why = infer_paramstyle(parsed, call)
        return Match(
            operator=self.id,
            file=ctx.file,
            node=call,
            description="%s with a built SQL string -> placeholders + parameters" % method,
            info={
                "parsed": parsed, "call": call, "method": method, "sql_pos": sql_pos,
                "params": params_found, "build_expr": build_expr, "assign": assign,
                "bound_at_call": bound_at_call, "style": style, "style_reason": why,
            },
        )

    # -- match helpers ----------------------------------------------------------------------
    def _sql_argument(self, call: cst.Call) -> Tuple[int, cst.Arg]:
        positional = [(i, a) for i, a in enumerate(call.args) if a.keyword is None]
        if positional:
            return positional[0]
        kws = cstutil.keyword_args(call)
        if any(n in kws for n in ("sql", "query", "operation", "statement")):
            raise NoSafeFix("the SQL statement is passed by keyword: parameters cannot be added after it by "
                            "position", self.id)
        raise NoSafeFix("the call has no SQL statement argument", self.id)

    def _params_argument(self, call: cst.Call, sql_pos: int) -> Optional[Tuple[int, cst.Arg]]:
        positional = [(i, a) for i, a in enumerate(call.args) if a.keyword is None and i != sql_pos]
        kws = cstutil.keyword_args(call)
        named = [kws[n] for n in ("parameters", "vars", "args", "params", "seq_of_parameters", "seq_of_params")
                 if n in kws]
        if len(positional) > 1:
            raise NoSafeFix("unexpected extra positional arguments", self.id)
        extra_kw = set(kws) - {"sql", "query", "operation", "statement", "parameters", "vars", "args", "params",
                               "seq_of_parameters", "seq_of_params"}
        if extra_kw:
            raise NoSafeFix("unsupported keyword argument(s): %s" % ", ".join(sorted(extra_kw)), self.id)
        if positional and named:
            raise NoSafeFix("the parameters are passed twice", self.id)
        if positional:
            return positional[0]
        return named[0] if named else None

    def _check_descriptor_argument(self, ctx: MatchContext, sql_arg: cst.Arg) -> None:
        info = ctx.descriptor.sink.argument
        if info.receiver:
            raise NoSafeFix("the dangerous part is the call receiver, not the SQL statement", self.id)
        if info.keyword is not None and sql_arg.keyword is not None and info.keyword != sql_arg.keyword.value:
            raise NoSafeFix("the dangerous argument %r is not the SQL statement" % info.keyword, self.id)
        if info.index is not None and info.index != 0 and sql_arg.keyword is None:
            raise NoSafeFix("the dangerous argument (index %d) is not the SQL statement" % info.index, self.id)
        span = ctx.argument_span()
        if span is not None:
            expr_span = ctx.parsed.span(sql_arg.value)
            if not expr_span.overlaps(span) and expr_span != span:
                # the Name case: the argument span of the descriptor may be the variable's definition
                if not isinstance(sql_arg.value, cst.Name):
                    raise NoSafeFix("the dangerous argument is not the SQL expression", self.id)

    def _definition_bound_at_call(self, ctx: MatchContext, call: cst.Call, name_node: cst.Name,
                                  refusal: NoSafeFix) -> cst.BaseExpression:
        """The statement the only assignment of ``name_node`` in the function builds, to be bound at the call itself:
        the variable keeps its text for its other uses (shown in a page, logged) and is no longer executed.

        ``refusal`` stands unless that assignment runs before the call on every path (in the call's block or in one
        that contains it), builds the statement from plain names (no call to evaluate twice), and none of those
        names is bound again after it, so reading them at the call gives the values the statement was built with."""
        parsed = ctx.parsed
        resolver = _DriverResolver(parsed)
        scope = resolver.enclosing(call)
        bindings = cstutil._assignments_at(parsed, call, name_node.value)
        target = getattr(bindings[0], "node", None) if len(bindings) == 1 else None
        holder = parsed.parent_of(target) if target is not None else None
        assign = parsed.parent_of(holder) if isinstance(holder, cst.AssignTarget) else None
        if not (isinstance(assign, cst.Assign) and len(assign.targets) == 1
                and resolver.enclosing(assign) is scope):
            raise refusal
        stmt = parsed.parent_of(assign)
        block = parsed.parent_of(stmt) if isinstance(stmt, cst.SimpleStatementLine) else None
        siblings = list(getattr(block, "body", []) or [])
        node: Optional[cst.CSTNode] = call
        while node is not None and parsed.parent_of(node) is not block:
            node = parsed.parent_of(node)
        if node is None or stmt not in siblings or node not in siblings or \
                siblings.index(stmt) >= siblings.index(node):
            raise refusal
        value = assign.value
        reads: List[str] = []

        class _Reads(cst.CSTVisitor):
            calls = 0

            def visit_Call(self, node: cst.Call) -> None:
                _Reads.calls += 1

            def visit_Name(self, node: cst.Name) -> None:
                parent = parsed.parent_of(node)
                if not (isinstance(parent, cst.Attribute) and parent.attr is node):
                    reads.append(node.value)

        value.visit(_Reads())
        if _Reads.calls:
            raise refusal
        built = parsed.span(assign).line
        for read in set(reads):
            for binding in cstutil._assignments_at(parsed, call, read):
                where = getattr(binding, "node", None)
                if isinstance(where, cst.CSTNode) and parsed.span(where).line > built:
                    raise refusal
        return value

    def _preceding_assignment(self, ctx: MatchContext, call: cst.Call, name_node: cst.Name) -> cst.Assign:
        parsed = ctx.parsed
        name = name_node.value
        stmt: Optional[cst.CSTNode] = call
        while stmt is not None and not isinstance(stmt, cst.SimpleStatementLine):
            if isinstance(stmt, (cst.BaseCompoundStatement, cst.IndentedBlock, cst.Module)):
                raise NoSafeFix("the SQL variable %r is used in a compound statement header: the assignment cannot "
                                "be rewritten safely" % name, self.id)
            stmt = parsed.parent_of(stmt)
        if stmt is None:
            raise NoSafeFix("cannot find the statement of the call", self.id)
        block = parsed.parent_of(stmt)
        siblings = list(getattr(block, "body", []))
        index = next((i for i, s in enumerate(siblings) if s is stmt), -1)
        if index <= 0:
            raise NoSafeFix("the SQL variable %r is not assigned immediately before the call" % name, self.id)
        prev = siblings[index - 1]
        if not (isinstance(prev, cst.SimpleStatementLine) and len(prev.body) == 1
                and isinstance(prev.body[0], cst.Assign) and len(prev.body[0].targets) == 1
                and isinstance(prev.body[0].targets[0].target, cst.Name)
                and prev.body[0].targets[0].target.value == name):
            raise NoSafeFix("the SQL variable %r is not assigned immediately before the call" % name, self.id)
        scope: cst.CSTNode = _DriverResolver(parsed).enclosing(call)
        uses = 0

        class _Count(cst.CSTVisitor):
            def visit_Name(self, node: cst.Name) -> None:
                nonlocal uses
                if node.value != name:
                    return
                parent = parsed.parent_of(node)
                if isinstance(parent, cst.Attribute) and parent.attr is node:
                    return
                if isinstance(parent, cst.Arg) and parent.keyword is node:
                    return
                uses += 1

        scope.visit(_Count())
        if uses != 2:
            raise NoSafeFix("the SQL variable %r is used elsewhere: rewriting its definition would change "
                            "other code" % name, self.id)
        return prev.body[0]

    # ---------------------------------------------------------------------------------------
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        method: str = info["method"]
        sql_pos: int = info["sql_pos"]
        params_found: Optional[Tuple[int, cst.Arg]] = info["params"]
        build_expr: cst.BaseExpression = info["build_expr"]
        assign: Optional[cst.Assign] = info["assign"]

        style = params["paramstyle"]
        if style == "auto":
            style = info["style"]
            if style is None:
                raise NoSafeFix("cannot determine the placeholder style: %s" % info["style_reason"], self.id)
        allowlist: List[str] = list(params["identifier_allowlist"])
        for entry in allowlist:
            if not _IDENT_RE.match(entry):
                raise NoSafeFix("identifier_allowlist entry %r is not a plain SQL identifier" % entry, self.id)

        existing = params_found is not None
        plan = plan_sql_build(parsed, build_expr, style, existing, allowlist)
        for builtin, used in (("str", plan.uses_str), ("int", plan.uses_int)):
            if used and any(not isinstance(a, BuiltinAssignment)
                            for a in cstutil._assignments_at(parsed, call, builtin)):
                raise NoSafeFix("the builtin %r is shadowed at the call site" % builtin, self.id)

        new_sql = render_sql(plan, style, allowlist, parsed.encoding, build_expr)
        notes: List[str] = []
        pairs: List[Tuple[cst.CSTNode, cst.CSTNode]] = []
        args = list(call.args)

        if method == "executemany":
            if plan.new_params:
                rows_pos, rows_arg = params_found  # type: ignore[misc]
                args[rows_pos] = rows_arg.with_changes(value=self._extend_rows(plan, rows_arg.value))
                notes.append("every row is extended with the interpolated value(s)")
            elif params_found is None:
                raise NoSafeFix("executemany without a rows argument", self.id)
        elif plan.new_params:
            if params_found is not None:
                pos, arg = params_found
                template = arg.value
                assert isinstance(template, (cst.Tuple, cst.List))
                args[pos] = arg.with_changes(value=merge_parameters(plan, template))
            else:
                container = merge_parameters(plan, None)
                args = self._append_arg(call, args, cst.Arg(value=container))

        if assign is None:
            if info.get("bound_at_call") and getattr(new_sql, "lpar", None):
                new_sql = new_sql.with_changes(lpar=[], rpar=[])     # the assignment's parentheses, not the call's
            args[sql_pos] = args[sql_pos].with_changes(value=new_sql)
        else:
            pairs.append((assign.value, new_sql))
        new_call = call.with_changes(args=args)
        pairs.append((call, new_call))
        module = cstutil.replace_nodes(parsed.module, pairs)

        if plan.idents:
            try:
                module = cstutil.add_module_function(module, HELPER_SOURCE)
            except cstutil.ImportConflict as exc:
                raise NoSafeFix(str(exc), self.id)
            notes.append("identifiers are guarded by %s() against the allowlist" % HELPER_NAME)
        if plan.new_params:
            notes.append("%d interpolated value(s) are now bound parameters (%s placeholders)"
                         % (len(plan.new_params), _PLACEHOLDER[style]))
        if info.get("bound_at_call"):
            notes.append("the statement is bound at the call; the variable keeps its text for its other uses and is "
                         "no longer executed")
        if style == "format" and not existing:
            notes.append("literal '%' characters of the statement are doubled for the driver")
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    @staticmethod
    def _append_arg(call: cst.Call, args: List[cst.Arg], new_arg: cst.Arg) -> List[cst.Arg]:
        last = args[-1]
        ws = call.whitespace_before_args if isinstance(call.whitespace_before_args, cst.ParenthesizedWhitespace) \
            else cst.SimpleWhitespace(" ")
        args = list(args)
        if isinstance(last.comma, cst.Comma):
            # a trailing comma already exists: the old argument gets the separator layout, the new one the
            # trailing comma (and the whitespace before the closing paren)
            args[-1] = last.with_changes(comma=last.comma.with_changes(whitespace_after=ws),
                                         whitespace_after_arg=cst.SimpleWhitespace(""))
            return args + [new_arg.with_changes(comma=last.comma, whitespace_after_arg=last.whitespace_after_arg)]
        args[-1] = last.with_changes(comma=cst.Comma(whitespace_after=ws),
                                     whitespace_after_arg=cst.SimpleWhitespace(""))
        return args + [new_arg.with_changes(whitespace_after_arg=last.whitespace_after_arg)]

    def _extend_rows(self, plan: SqlPlan, rows: cst.BaseExpression) -> cst.BaseExpression:
        if plan.n_existing == 0:
            raise NoSafeFix("executemany: the statement has no placeholders for the rows", self.id)
        positions = {np.before for np in plan.new_params}
        if not all(_is_pure(np.node) for np in plan.new_params):
            raise NoSafeFix("executemany: the interpolated values are not simple expressions (they would be "
                            "evaluated once per row)", self.id)
        if positions == {0}:
            leading = True
        elif positions == {plan.n_existing}:
            leading = False
        else:
            raise NoSafeFix("executemany: the interpolated values sit between the row placeholders", self.id)
        extra = cst.Tuple(elements=[cst.Element(value=np.node) for np in plan.new_params])
        row = cst.Name("_row")
        as_tuple = cstutil.call_node(cst.Name("tuple"), [row])
        element = cst.BinaryOperation(left=extra if leading else as_tuple, operator=cst.Add(),
                                      right=as_tuple if leading else extra)
        return cst.ListComp(elt=element, for_in=cst.CompFor(target=row, iter=rows))

    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            new_parsed = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        before = _unguarded_interpolations(ctx.parsed)
        after = _unguarded_interpolations(new_parsed)
        if after >= before:
            return ["the number of interpolations in SQL statements did not decrease (%d -> %d)" % (before, after)]
        return []


OPERATOR = ParameterizedSqlOperator()
