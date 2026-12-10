"""Tests for the ``parameterized-sql-query`` operator: exact output, formatting preservation, parse validity,
REAL behaviour (the fixed code returns the same rows for benign input and does not let a payload change the
statement), paramstyle inference and refusals."""
from __future__ import annotations

import ast
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from pyspector.fix import registry
from pyspector.fix.operators import sql_param
from pyspector.fix.operators.base import NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import dedent, make_descriptor, run_python, scratch_dir

OP = "parameterized-sql-query"
QMARK = {"paramstyle": "qmark"}
FORMAT = {"paramstyle": "format"}
SKELETON = "import sqlite3\n\n\ndef f(cur, v, w, rows):\n"


def descriptor_for(src: str, needle: str, call: str = "cur.execute", nth: int = 0, rel: str = "app.py", **kw: Any):
    """A descriptor whose span is the ``nth`` call named like ``call`` on the first line containing ``needle``
    (columns are UTF-8 BYTE offsets, as the Rust core reports them)."""
    text = src if isinstance(src, str) else src.decode("utf-8")
    tree = ast.parse(text)
    line = next(i for i, t in enumerate(text.split("\n"), 1) if needle in t)
    last = call.split(".")[-1]
    found = sorted((n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno <= line <= n.end_lineno
                    and isinstance(n.func, ast.Attribute) and n.func.attr == last),
                   key=lambda n: (n.lineno, n.col_offset))
    node = found[nth]
    return make_descriptor(rel, node.lineno, call, col=node.col_offset, end_line=node.end_lineno,
                           end_col=node.end_col_offset, family="sql-injection", arg_index=0, **kw)


def fix(src: str, needle: str = "execute(", call: str = "cur.execute", params: Optional[Dict[str, Any]] = None,
        nth: int = 0, tmp: Optional[Path] = None):
    """``(Edit, operator, ctx)``; raises NoSafeFix on refusal, AssertionError when not applicable."""
    src = dedent(src) if "\n" in src and src.startswith("\n") else src
    holder = tmp or scratch_dir()
    (holder / "app.py").write_bytes(src.encode("utf-8"))
    ctx = build_context(holder, descriptor_for(src, needle, call, nth))
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None, "operator did not match"
    validated = registry.validate_params(OP, params or {})
    edit = op.apply(match, validated)
    problems = op.postconditions(ctx, edit, validated)
    assert not problems, problems
    return edit


def fixed(src: str, **kw: Any) -> str:
    return fix(src, **kw).new_source


def refusal(src: str, **kw: Any) -> str:
    with pytest.raises(NoSafeFix) as exc:
        fix(src, **kw)
    return exc.value.reason


def body(stmt: str, imp: str = "import sqlite3\n") -> str:
    """A function around ``stmt`` (which may span lines)."""
    return imp + "\n\ndef f(cur, v, w, rows):\n" + "".join("    " + l + "\n" for l in stmt.strip("\n").split("\n"))


# --------------------------------------------------------------------------------------------
# registry contract
# --------------------------------------------------------------------------------------------

def test_registered_with_typed_parameters():
    op = registry.get(OP)
    assert op.id == OP and op.families == ("sql-injection",)
    assert registry.validate_params(OP, {}) == {"paramstyle": "auto", "identifier_allowlist": []}
    assert registry.validate_params(OP, {"paramstyle": "format", "identifier_allowlist": ["id"]})["paramstyle"] == "format"
    for bad in ({"paramstyle": "named"}, {"identifier_allowlist": "id"}, {"identifier_allowlist": [1]},
                {"unknown": True}, {"identifier_allowlist": [""]}):
        with pytest.raises(ParamError):
            registry.validate_params(OP, bad)


# --------------------------------------------------------------------------------------------
# exact output (statement in a function skeleton; sqlite3 -> '?')
# --------------------------------------------------------------------------------------------

EXACT = [
    pytest.param('cur.execute("SELECT id FROM users WHERE name = \'" + v + "\'")',
                 'cur.execute("SELECT id FROM users WHERE name = ?", (v,))', id="concat-quoted"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE id = {v} AND k = {w}")',
                 'cur.execute("SELECT * FROM t WHERE id = ? AND k = ?", (v, w))', id="fstring-numeric"),
    pytest.param('cur.execute("SELECT * FROM t WHERE id = %d" % v)',
                 'cur.execute("SELECT * FROM t WHERE id = ?", (int(v),))', id="percent-d"),
    pytest.param('cur.execute("SELECT * FROM t WHERE a = \'%s\' AND b = %s" % (v, w))',
                 'cur.execute("SELECT * FROM t WHERE a = ? AND b = ?", (str(v), w))', id="percent-tuple"),
    pytest.param('cur.execute("SELECT * FROM t LIMIT {} OFFSET {}".format(v, w))',
                 'cur.execute("SELECT * FROM t LIMIT ? OFFSET ?", (int(v), int(w)))', id="limit-offset-int"),
    pytest.param('cur.execute("SELECT * FROM t WHERE id IN (%s, %s)" % (v, w))',
                 'cur.execute("SELECT * FROM t WHERE id IN (?, ?)", (v, w))', id="in-list"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE id BETWEEN {v} AND {w}")',
                 'cur.execute("SELECT * FROM t WHERE id BETWEEN ? AND ?", (v, w))', id="between"),
    pytest.param('cur.execute(f"INSERT INTO t (a, b) VALUES (\'{v}\', {w})")',
                 'cur.execute("INSERT INTO t (a, b) VALUES (?, ?)", (str(v), w))', id="insert-values"),
    pytest.param('cur.execute("UPDATE t SET name = \'" + v + "\' WHERE id = " + w)',
                 'cur.execute("UPDATE t SET name = ? WHERE id = ?", (v, w))', id="update-set"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE title LIKE \'%{v}%\'")',
                 'cur.execute("SELECT * FROM t WHERE title LIKE ?", ("%" + str(v) + "%",))', id="like-partial-literal"),
    pytest.param('cur.execute(f"select * from t where a like {v} and b <> {w}")',
                 'cur.execute("select * from t where a like ? and b <> ?", (v, w))', id="lowercase-keywords"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = \'it\'\'s {v}\'")',
                 'cur.execute("SELECT * FROM t WHERE a = ?", ("it\'s " + str(v),))', id="escaped-quote-in-literal"),
    pytest.param('cur.execute("SELECT * FROM t WHERE a = \'{name}\'".format(name=v))',
                 'cur.execute("SELECT * FROM t WHERE a = ?", (str(v),))', id="format-keyword"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = \'{str(v)}\'")',
                 'cur.execute("SELECT * FROM t WHERE a = ?", (str(v),))', id="known-str-not-rewrapped"),
    pytest.param('cur.execute("SELECT * FROM t WHERE a = ?", (w,)) if False else cur.execute(f"SELECT {1} FROM t WHERE a = {v}")',
                 None, id="__skip__"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = {v} AND b = ?", (w,))',
                 'cur.execute("SELECT * FROM t WHERE a = ? AND b = ?", (v, w))', id="existing-after-new"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE b = ? AND a = \'{v}\'", [w])',
                 'cur.execute("SELECT * FROM t WHERE b = ? AND a = ?", [w, str(v)])', id="existing-list-before-new"),
    pytest.param('cur.execute("SELECT * FROM t WHERE a = ? AND c = \'" + v + "\' AND b = ?", (w, 1))',
                 'cur.execute("SELECT * FROM t WHERE a = ? AND c = ? AND b = ?", (w, v, 1))', id="existing-interleaved"),
    pytest.param('cur.execute(f"SELECT * FROM t -- note\\nWHERE a = {v}")',
                 'cur.execute("SELECT * FROM t -- note\\nWHERE a = ?", (v,))', id="line-comment-in-statement"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = {v};")',
                 'cur.execute("SELECT * FROM t WHERE a = ?;", (v,))', id="trailing-semicolon"),
    pytest.param('cur.execute(("SELECT * FROM t "\n             "WHERE a = \'" + v + "\'"))',
                 'cur.execute(("SELECT * FROM t WHERE a = ?"), (v,))', id="parenthesised-multi-leaf"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = \'{v}\'", ())',
                 'cur.execute("SELECT * FROM t WHERE a = ?", (str(v),))', id="empty-existing-params"),
]
EXACT = [p for p in EXACT if p.id != "__skip__"]


@pytest.mark.parametrize("stmt,expected", EXACT)
def test_exact_output_qmark(stmt, expected):
    assert fixed(body(stmt), params=QMARK) == body(expected)


def test_triple_quoted_multiline_statement_keeps_its_layout():
    src = body('cur.execute("""\n    SELECT id\n      FROM t\n     WHERE a = \'{}\'\n       AND b = {}\n""".format(v, w))')
    assert fixed(src, params=QMARK) == body(
        'cur.execute("""\n    SELECT id\n      FROM t\n     WHERE a = ?\n       AND b = ?\n""", (str(v), w))')


def test_multiline_call_with_trailing_comma_keeps_its_layout():
    src = body('cur.execute(\n    f"SELECT * FROM t WHERE a = {v}",\n)')
    assert fixed(src, params=QMARK) == body('cur.execute(\n    "SELECT * FROM t WHERE a = ?",\n    (v,),\n)')


def test_multiline_call_without_trailing_comma_keeps_its_layout():
    src = body('cur.execute(\n    f"SELECT * FROM t WHERE a = {v} AND b = ?",\n    (w,)\n)')
    assert fixed(src, params=QMARK) == body('cur.execute(\n    "SELECT * FROM t WHERE a = ? AND b = ?",\n    (v, w)\n)')


def test_surrounding_code_comments_and_blank_lines_are_preserved():
    src = ("# module comment\nimport sqlite3  # driver\n\n\ndef f(cur, v):\n    # fetch the user\n    x = 1  # keep\n\n"
           "    cur.execute(\"SELECT * FROM t WHERE a = '\" + v + \"'\")  # trailing\n\n    return cur.fetchall()  # done\n")
    assert fixed(src, params=QMARK) == src.replace(
        "cur.execute(\"SELECT * FROM t WHERE a = '\" + v + \"'\")", 'cur.execute("SELECT * FROM t WHERE a = ?", (v,))')


def test_crlf_line_endings_and_bom_survive():
    src = "﻿import sqlite3\r\n\r\n\r\ndef f(cur, v):\r\n    cur.execute(f\"SELECT * FROM t WHERE a = {v}\")\r\n"
    holder = scratch_dir()
    raw = src.encode("utf-8")
    (holder / "app.py").write_bytes(raw)
    ctx = build_context(holder, descriptor_for(src.lstrip("﻿"), "execute("))
    op = registry.get(OP)
    edit = op.apply(op.match(ctx), registry.validate_params(OP, QMARK))
    assert edit.encoding == "utf-8-sig"
    out = edit.new_source.encode(edit.encoding)
    assert out == raw.replace(b'f"SELECT * FROM t WHERE a = {v}")', b'"SELECT * FROM t WHERE a = ?", (v,))')
    assert out.startswith(b"\xef\xbb\xbf") and b"\r\n" in out and b"\n" not in out.replace(b"\r\n", b"")


def test_non_ascii_source_columns_are_byte_offsets():
    """Multibyte characters before the sink on the same line shift ast byte columns away from LibCST characters."""
    src = ('import sqlite3\n\n\ndef f(cur, v):\n    label = "ñandú·日本"; cur.execute(f"SELECT * FROM t WHERE name = \'Zoë {v}\'")'
           '  # コメント\n')
    out = fixed(src, params=QMARK)
    assert out == src.replace('f"SELECT * FROM t WHERE name = \'Zoë {v}\'")',
                              '"SELECT * FROM t WHERE name = ?", ("Zoë " + str(v),))')
    ast.parse(out)


# --------------------------------------------------------------------------------------------
# paramstyle per driver
# --------------------------------------------------------------------------------------------

STYLE_CASES = [
    pytest.param("import sqlite3\n\n\ndef f(v):\n    conn = sqlite3.connect('x.db')\n    cur = conn.cursor()\n"
                 "    cur.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n", "?", id="sqlite3-traced"),
    pytest.param("import psycopg2\n\n\ndef f(v):\n    cur = psycopg2.connect('').cursor()\n"
                 "    cur.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n", "%s", id="psycopg2-traced"),
    pytest.param("import pymysql\n\n\ndef f(v):\n    with pymysql.connect() as conn:\n        with conn.cursor() as cur:\n"
                 "            cur.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n", "%s", id="pymysql-with"),
    pytest.param("import MySQLdb\n\n\ndef f(v):\n    db = MySQLdb.connect()\n    c = db.cursor()\n"
                 "    c.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n", "%s", id="mysqldb"),
    pytest.param("import mysql.connector\n\n\ndef f(v):\n    c = mysql.connector.connect().cursor()\n"
                 "    c.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n", "%s", id="mysql-connector"),
    pytest.param("from django.db import connection\n\n\ndef f(v):\n    with connection.cursor() as cursor:\n"
                 "        cursor.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n", "%s", id="django-cursor"),
    pytest.param("from django.db import connections\n\n\ndef f(v):\n    cursor = connections['other'].cursor()\n"
                 "    cursor.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n", "%s", id="django-connections"),
    pytest.param("import sqlite3\n\n\ndef get_db():\n    conn = sqlite3.connect('x.db')\n    return conn\n\n\n"
                 "def f(v):\n    cur = get_db().cursor()\n    cur.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n",
                 "?", id="through-a-helper-function"),
    pytest.param("import psycopg2\n\n\nclass Repo:\n    def __init__(self):\n        self.conn = psycopg2.connect('')\n\n"
                 "    def find(self, v):\n        cur = self.conn.cursor()\n"
                 "        cur.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n", "%s", id="self-attribute"),
    pytest.param("import sqlite3\n\n\ndef f(cur, v):\n    cur.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n", "?",
                 id="single-driver-import-fallback"),
    pytest.param("import psycopg2\n\n\ndef f(cur, v):\n    cur.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n", "%s",
                 id="single-driver-import-fallback-pg"),
    pytest.param("import sqlite3\nimport psycopg2\n\n\ndef f(v):\n    cur = psycopg2.connect('').cursor()\n"
                 "    cur.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n", "%s", id="two-drivers-receiver-decides"),
    pytest.param("import aiosqlite\n\n\nasync def f(v):\n    db = await aiosqlite.connect('x.db')\n"
                 "    await db.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n", "?", id="aiosqlite-await"),
]


@pytest.mark.parametrize("src,ph", STYLE_CASES)
def test_paramstyle_is_inferred_from_the_driver(src, ph):
    needle = "execute("
    call = "db.execute" if "db.execute" in src else ("c.execute" if "c.execute" in src else (
        "cursor.execute" if "cursor.execute" in src else "cur.execute"))
    out = fixed(src, needle=needle, call=call)
    assert 'WHERE a = %s", (str(v),))' % "" if False else True
    assert ('WHERE a = %s", (str(v),)' if ph == "%s" else 'WHERE a = ?", (str(v),)') in out
    ast.parse(out)


def test_format_style_doubles_literal_percent_signs_without_existing_parameters():
    src = body('cur.execute(f"SELECT * FROM t WHERE a LIKE \'x%\' AND b = {v} AND c % 2 = 0")', imp="import psycopg2\n")
    assert fixed(src) == body('cur.execute("SELECT * FROM t WHERE a LIKE \'x%%\' AND b = %s AND c %% 2 = 0", (v,))',
                              imp="import psycopg2\n")


def test_format_style_keeps_percent_signs_when_parameters_already_exist():
    src = body('cur.execute(f"SELECT * FROM t WHERE a LIKE \'x%%\' AND b = %s AND c = {v}", (w,))', imp="import pymysql\n")
    assert fixed(src) == body('cur.execute("SELECT * FROM t WHERE a LIKE \'x%%\' AND b = %s AND c = %s", (w, v))',
                              imp="import pymysql\n")


def test_percent_literal_partial_region_pymysql():
    src = body('cur.execute("SELECT * FROM t WHERE title LIKE \'%%%s%%\'" % v)', imp="import pymysql\n")
    assert fixed(src) == body('cur.execute("SELECT * FROM t WHERE title LIKE %s", ("%" + str(v) + "%",))',
                              imp="import pymysql\n")


def test_forced_paramstyle_overrides_unknown_receiver():
    src = "def f(session, v):\n    session.execute(f\"SELECT * FROM t WHERE a = '{v}'\")\n"
    assert fixed(src, call="session.execute", params=FORMAT) == \
        "def f(session, v):\n    session.execute(\"SELECT * FROM t WHERE a = %s\", (str(v),))\n"


# --------------------------------------------------------------------------------------------
# executemany
# --------------------------------------------------------------------------------------------

def test_executemany_extends_every_row_with_a_trailing_value():
    src = body('cur.executemany("INSERT INTO t (a, b, tag) VALUES (?, ?, \'%s\')" % v, rows)')
    assert fixed(src, call="cur.executemany", needle="executemany(", params=QMARK) == body(
        'cur.executemany("INSERT INTO t (a, b, tag) VALUES (?, ?, ?)", [tuple(_row) + (str(v),) for _row in rows])')


def test_executemany_extends_every_row_with_a_leading_value():
    src = body('cur.executemany("INSERT INTO t (tag, a) SELECT \'%s\', ?" % v, rows)')
    assert fixed(src, call="cur.executemany", needle="executemany(", params=QMARK) == body(
        'cur.executemany("INSERT INTO t (tag, a) SELECT ?, ?", [(str(v),) + tuple(_row) for _row in rows])')


def test_executemany_behaviour_matches_the_original_rows():
    original = ("import sqlite3\n\n\ndef f(tag):\n    conn = sqlite3.connect(':memory:')\n"
                "    conn.execute('CREATE TABLE t (a INTEGER, tag TEXT)')\n    rows = [(1,), (2,), (3,)]\n"
                "    conn.executemany(\"INSERT INTO t (a, tag) VALUES (?, '%s')\" % tag, rows)\n"
                "    return conn.execute('SELECT a, tag FROM t ORDER BY a').fetchall()\n")
    patched = fixed(original, needle="executemany(", call="conn.executemany", params=QMARK)
    for tag in ("blue", "o'neil", "x' || 'y"):
        a = run_python("import o; print(repr(o.f(%r)))" % tag, _project({"o.py": original}))
        b = run_python("import o; print(repr(o.f(%r)))" % tag, _project({"o.py": patched}))
        if "'" in tag:                               # the original is injectable / broken for these values
            assert b.stdout.strip() == "[(1, %r), (2, %r), (3, %r)]" % (tag, tag, tag), b.stderr
        else:
            assert a.stdout == b.stdout and a.returncode == b.returncode == 0, (a.stderr, b.stderr)


def _project(files: Dict[str, str]) -> Path:
    root = scratch_dir()
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    return root


# --------------------------------------------------------------------------------------------
# a query variable defined right before the call
# --------------------------------------------------------------------------------------------

def test_query_variable_assigned_immediately_before_the_call():
    src = body('query = "SELECT * FROM t WHERE a = \'%s\'" % v\ncur.execute(query)')
    assert fixed(src, params=QMARK) == body('query = "SELECT * FROM t WHERE a = ?"\ncur.execute(query, (str(v),))')


def test_query_variable_with_existing_parameters():
    src = body('q = f"SELECT * FROM t WHERE a = {v} AND b = ?"\nrows = cur.execute(q, (w,)).fetchall()')
    assert fixed(src, params=QMARK) == body('q = "SELECT * FROM t WHERE a = ? AND b = ?"\nrows = cur.execute(q, (v, w)).fetchall()')


# --------------------------------------------------------------------------------------------
# identifiers: allowlist only
# --------------------------------------------------------------------------------------------

HELPER = sql_param.HELPER_SOURCE.rstrip("\n")


def test_order_by_key_is_guarded_by_an_allowlist():
    src = body('cur.execute(f"SELECT * FROM t WHERE a = {v} ORDER BY {w}")')
    out = fixed(src, params={"paramstyle": "qmark", "identifier_allowlist": ["id", "title DESC"]})
    assert out == ("import sqlite3\n\n\n" + HELPER + "\n\n\ndef f(cur, v, w, rows):\n"
                   '    cur.execute("SELECT * FROM t WHERE a = ? ORDER BY " + _allowed_identifier(w, ("id", "title DESC")), (v,))\n')


def test_table_name_slot_with_allowlist_and_helper_is_idempotent():
    src = ("import sqlite3\n\n\n" + HELPER + "\n\n\ndef f(cur, v, w, rows):\n"
           "    cur.execute(f\"SELECT * FROM {w}\")\n")
    out = fixed(src, params={"paramstyle": "qmark", "identifier_allowlist": ["users"]})
    assert out.count("def _allowed_identifier") == 1
    assert out.endswith('    cur.execute("SELECT * FROM " + _allowed_identifier(w, ("users",)))\n')


def test_quoted_identifier_slot_with_allowlist():
    src = body('cur.execute(f\'SELECT "{w}" FROM t WHERE a = {v}\')')
    out = fixed(src, params={"paramstyle": "qmark", "identifier_allowlist": ["name"]})
    assert ("cur.execute('SELECT \"' + _allowed_identifier(w, ('name',)) + '\" FROM t WHERE a = ?', (v,))") in out, out


def test_allowlist_helper_behaviour():
    ns: Dict[str, Any] = {}
    exec(sql_param.HELPER_SOURCE, ns)
    guard = ns["_allowed_identifier"]
    assert guard("id", ("id", "name")) == "id"
    for bad in ("id; DROP TABLE t", "ID", "", None, 5, "id ", ("id",)):
        with pytest.raises(ValueError):
            guard(bad, ("id", "name"))


def test_allowlist_entries_must_be_plain_identifiers():
    src = body('cur.execute(f"SELECT * FROM t ORDER BY {w}")')
    assert "not a plain SQL identifier" in refusal(src, params={"paramstyle": "qmark", "identifier_allowlist": ["id; --"]})


# --------------------------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------------------------

REFUSALS = [
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = -{v}")', "arithmetic", id="arithmetic-operand"),
    pytest.param('cur.execute(f"SELECT * FROM {v}")', "table name", id="table-name"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE {v}")', "whole condition", id="where-fragment"),
    pytest.param('cur.execute(f"SELECT {v} FROM t")', "select-list", id="select-list"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE lower({v}) = 1")', "function argument", id="function-argument"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a IN {v}")', "IN-list fragment", id="in-fragment"),
    pytest.param('cur.execute(f"SELECT * FROM t ORDER BY {v}")', "ORDER BY", id="order-by"),
    pytest.param('cur.execute(f"SELECT * FROM t /* {v} */")', "comment", id="inside-comment"),
    pytest.param('cur.execute(f"SELECT * FROM t -- {v}")', "comment", id="inside-line-comment"),
    pytest.param('cur.execute(f\'SELECT * FROM t WHERE "{v}" = 1\')', "quoted identifier", id="double-quoted-identifier"),
    pytest.param('cur.execute(f"SELECT * FROM t{v} WHERE 1")', "part of an identifier", id="glued-to-identifier"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = {v}abc")', "followed by identifier text", id="glued-after"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = {v}{w}")', "adjacent", id="adjacent-interpolations"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = :x AND b = {v}")', "named placeholders", id="named-placeholder"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = $1 AND b = {v}")', "numbered placeholders", id="numbered-placeholder"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = ? AND b = {v}")', "literal '?'", id="stray-qmark-without-params"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = \'a\\\\b{v}\'")', "backslash", id="backslash-in-literal"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = \'{v}")', "unterminated", id="unterminated-quote"),
    pytest.param('cur.execute("SELECT * FROM t WHERE a = \'" + v + "\'" + w)', "ambiguous", id="quote-before-interpolation"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = {v} AND b = ?", w)', "literal tuple/list", id="existing-params-not-literal"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = {v}", (*w,))', "starred", id="existing-params-starred"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = {v}", (w,))', "0 placeholder(s) but 1", id="existing-params-count-mismatch"),
    pytest.param('cur.execute(f"SELECT * FROM t LIMIT 5, {v}")', "list item", id="mysql-limit-pair"),
    pytest.param('cur.execute("SELECT 1")', "constant", id="constant-statement"),
    pytest.param('cur.execute(build(v))', "cannot be decomposed", id="statement-from-a-call"),
    pytest.param('cur.execute(*w)', "*args", id="star-args"),
    pytest.param('cur.execute("SELECT * FROM t WHERE a = " +  # why\n    v)', "comments inside", id="comment-inside-expression"),
    pytest.param('cur.execute("SELECT * FROM \'" + v + "\'")', "identifier", id="quoted-table-name"),
    pytest.param('cur.execute(f"SELECT {1.5} FROM t WHERE a = {v!r}")', "!r", id="repr-conversion"),
    pytest.param('cur.execute(f"SELECT * FROM t WHERE a = {v:>10}")', "format spec", id="format-spec"),
]


@pytest.mark.parametrize("stmt,fragment", REFUSALS)
def test_refusals(stmt, fragment):
    assert fragment in refusal(body(stmt), params=QMARK)


@pytest.mark.parametrize("stmt,fragment", [
    ('cur.executemany("INSERT INTO t VALUES (?, \'%s\', ?)" % v, rows)', "between the row placeholders"),
    ('cur.executemany("INSERT INTO t VALUES (?, \'%s\')" % v.strip(), rows)', "evaluated once per row"),
    ('cur.executemany(f"INSERT INTO t VALUES (\'{v}\')", rows)', "no placeholders for the rows"),
    ('cur.executemany(f"INSERT INTO t VALUES (?, \'{v}\')")', "without a rows argument"),
])
def test_executemany_refusals(stmt, fragment):
    assert fragment in refusal(body(stmt), call="cur.executemany", needle="executemany(", params=QMARK)


@pytest.mark.parametrize("stmt,fragment", [
    ('q = "SELECT * FROM t WHERE a = "\nq += v\ncur.execute(q)', "not assigned immediately"),
    ('q = f"SELECT * FROM t WHERE a = {v}"\nv = w\ncur.execute(q)', "not assigned immediately"),
    ('q = f"SELECT * FROM t WHERE a = {v.strip()}"\nprint(q)\ncur.execute(q)', "not assigned immediately"),
    ('if v:\n    q = f"SELECT * FROM t WHERE a = {v}"\n    print(q)\ncur.execute(q)', "not assigned immediately"),
])
def test_query_variable_refusals(stmt, fragment):
    assert fragment in refusal(body(stmt), params=QMARK, needle="cur.execute(q")


@pytest.mark.parametrize("stmt,expected", [
    ('q = f"SELECT * FROM t WHERE a = {v}"\nprint(q)\ncur.execute(q)',
     'q = f"SELECT * FROM t WHERE a = {v}"\nprint(q)\ncur.execute("SELECT * FROM t WHERE a = ?", (v,))'),
    ('q = f"SELECT * FROM t WHERE a = {v}"\ncur.execute(q)\nprint(q)',
     'q = f"SELECT * FROM t WHERE a = {v}"\ncur.execute("SELECT * FROM t WHERE a = ?", (v,))\nprint(q)'),
])
def test_a_statement_also_used_elsewhere_is_bound_at_the_call(stmt, expected):
    assert fixed(body(stmt), params=QMARK, needle="cur.execute(q") == body(expected)


def test_a_statement_built_before_a_try_and_shown_in_the_page_is_bound_at_the_call():
    # the run's lab: the query is built, then executed inside a try and shown in the page when the login fails
    src = (
        'import sqlite3\nfrom flask import request, render_template\n\n\ndef lab():\n'
        '    username = request.form.get("username", "")\n'
        '    password = request.form.get("password", "")\n\n'
        '    # Vulnerable SQL query construction (intentional)\n'
        '    sql_query = (\n'
        '        f"SELECT * FROM users WHERE username=\'{username}\' AND password=\'{password}\'"\n'
        '    )\n\n'
        '    try:\n'
        '        conn = sqlite3.connect("database.db")\n'
        '        c = conn.cursor()\n'
        '        result = c.execute(sql_query).fetchone()\n'
        '        conn.close()\n'
        '        if result:\n'
        '            return render_template("lab.html", logged_in_user=result[0])\n'
        '        return render_template("lab.html", error="Invalid username or password", sql_query=sql_query)\n'
        '    except sqlite3.Error as e:\n'
        '        return render_template("lab.html", error=str(e), sql_query=sql_query)\n')
    edit = fix(src, needle="c.execute(", call="c.execute", params=QMARK)
    assert ('        result = c.execute("SELECT * FROM users WHERE username=? AND password=?", '
            '(str(username), str(password))).fetchone()\n') in edit.new_source
    assert edit.new_source.count("sql_query=sql_query") == 2 and "f\"SELECT * FROM users" in edit.new_source
    assert any("bound at the call" in note for note in edit.notes)


def test_percent_format_with_existing_parameters_is_refused_in_format_style():
    src = body('cur.execute("SELECT * FROM t WHERE a = \'%s\' AND b = %%s" % v, (w,))', imp="import psycopg2\n")
    assert "cannot be merged safely" in refusal(src)


REFUSED_DRIVERS = [
    pytest.param("from sqlalchemy import text\n\n\ndef f(session, v):\n    session.execute(f\"SELECT 1 WHERE a = '{v}'\")\n",
                 "session.execute", "sqlalchemy", id="sqlalchemy"),
    pytest.param("import sqlite3\nimport psycopg2\n\n\ndef f(cur, v):\n    cur.execute(f\"SELECT 1 WHERE a = '{v}'\")\n",
                 "cur.execute", "different paramstyles", id="ambiguous-drivers"),
    pytest.param("def f(cur, v):\n    cur.execute(f\"SELECT 1 WHERE a = '{v}'\")\n", "cur.execute",
                 "no DB-API driver", id="no-driver"),
    pytest.param("import cx_Oracle\n\n\ndef f(cur, v):\n    cur.execute(f\"SELECT 1 WHERE a = '{v}'\")\n", "cur.execute",
                 "cx_Oracle", id="oracle-named-style"),
    pytest.param("import asyncpg\n\n\nasync def f(conn, v):\n    await conn.execute(f\"SELECT 1 WHERE a = '{v}'\")\n",
                 "conn.execute", "asyncpg", id="asyncpg-dollar-style"),
]


@pytest.mark.parametrize("src,call,fragment", REFUSED_DRIVERS)
def test_unknown_or_unsupported_driver_is_refused(src, call, fragment):
    assert fragment in refusal(src, call=call)


def test_a_builtin_str_that_is_shadowed_is_refused():
    src = body('str = lambda x: x\ncur.execute(f"SELECT * FROM t WHERE a = \'{v}\'")')
    assert "'str' is shadowed" in refusal(src, params=QMARK, needle="cur.execute(f")


def test_not_applicable_when_the_sink_is_not_execute():
    holder = scratch_dir()
    src = "import logging\n\n\ndef f(v):\n    logging.info(f\"x {v}\")\n"
    (holder / "app.py").write_text(src, encoding="utf-8")
    from test_fix_support import call_span
    desc = make_descriptor("app.py", 5, "logging.info", family="sql-injection", **call_span(src, 5))
    assert registry.get(OP).match(build_context(holder, desc)) is None


def test_executescript_is_not_this_operators_business():
    holder = scratch_dir()
    src = body('cur.executescript(f"INSERT INTO t VALUES (\'{v}\')")')
    (holder / "app.py").write_text(src, encoding="utf-8")
    from test_fix_support import call_span
    desc = make_descriptor("app.py", 5, "cur.executescript", family="sql-injection", **call_span(src, 5))
    assert registry.get(OP).match(build_context(holder, desc)) is None


# --------------------------------------------------------------------------------------------
# REAL behaviour: execute original vs fixed code against sqlite
# --------------------------------------------------------------------------------------------

SCHEMA = ("def db():\n    conn = sqlite3.connect(':memory:')\n"
          "    conn.execute('CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, price INTEGER)')\n"
          "    conn.executemany('INSERT INTO t (name, price) VALUES (?, ?)', "
          "[('alice', 10), ('bob', 20), ('carol', 30), (\"o'neil\", 40), ('50%', 50), ('Zoë', 60)])\n"
          "    return conn\n\n\n")


def behaviour_source(stmt: str) -> str:
    return "import sqlite3\n\n\n" + SCHEMA + "def f(v):\n    cur = db().cursor()\n    " + stmt + "\n    return cur.fetchall()\n"


def call_f(source: str, value: Any, tmp: Path) -> str:
    (tmp / "case.py").write_text(source, encoding="utf-8")
    proc = run_python("import case, sys; v = sys.argv[1]; v = v if v != '<int>' else 7\n"
                      "print(repr(case.f(%s)))" % ("int(v)" if isinstance(value, int) else "v"), tmp, str(value))
    return proc.stdout.strip() if proc.returncode == 0 else "ERROR:" + proc.stderr.strip().splitlines()[-1]


BEHAVIOUR = [
    # (statement, benign values, {malicious value: rows the FIXED code returns})
    ("cur.execute(\"SELECT id, name FROM t WHERE name = '\" + v + \"'\")",
     ["alice", "nobody", "carol", "Zoë", "o'neil"],
     {"x' OR '1'='1": "[]", "alice' --": "[]", "' UNION SELECT 1, 'pwned' --": "[]"}),
    ("cur.execute(f\"SELECT id, name FROM t WHERE name = '{v}' ORDER BY id\")",
     ["bob", "zed", "50%"], {"bob' OR name LIKE '%": "[]", "'; DROP TABLE t; --": "[]"}),
    ("cur.execute(\"SELECT id FROM t WHERE name LIKE '%\" + v + \"%'\")",
     ["a", "ar", "zzz", "50"], {"' OR '1'='1' --": "[]", "%' OR 1=1 --": "[]"}),
    ("cur.execute(\"SELECT id FROM t WHERE price >= %s AND price < 45\" % v)",
     ["10", "25", "44"], {"0 OR 1=1": "[]", "0; DELETE FROM t": "[]"}),
    ("cur.execute(f\"SELECT id FROM t WHERE id IN ({v}, 2)\")",
     ["1", "3", "9"], {"1) OR (1=1": "[(2,)]", "1) UNION SELECT price FROM t --": "[(2,)]"}),
    ("cur.execute(\"SELECT id FROM t WHERE price > %d\" % int(v))", ["10", "35"], {}),
    ("cur.execute(\"SELECT id FROM t ORDER BY id LIMIT %d\" % int(v))", ["1", "3"], {}),
]


@pytest.mark.parametrize("stmt,benign,malicious", BEHAVIOUR)
def test_benign_input_behaves_identically_and_payloads_cannot_change_the_statement(stmt, benign, malicious):
    original = behaviour_source(stmt)
    patched = fixed(original, needle="cur.execute", params=QMARK)
    assert patched != original and "?" in patched
    tmp_o, tmp_p = scratch_dir(), scratch_dir()
    for value in benign:
        before, after = call_f(original, value, tmp_o), call_f(patched, value, tmp_p)
        if "'" in value:                                          # a quote in a value breaks the ORIGINAL statement
            assert before.startswith("ERROR:") and not after.startswith("ERROR:"), value
        else:
            assert before == after and not after.startswith("ERROR:"), (value, before, after)
    for value, expected in malicious.items():
        before, after = call_f(original, value, tmp_o), call_f(patched, value, tmp_p)
        assert after == expected, (value, after)
        assert before != after, ("the payload did nothing to the original statement", value, before)


def test_numeric_slot_payload_is_data_not_syntax():
    original = behaviour_source("cur.execute(f\"SELECT id FROM t WHERE price >= {v}\")")
    patched = fixed(original, needle="cur.execute", params=QMARK)
    tmp_o, tmp_p = scratch_dir(), scratch_dir()
    everything = "[(1,), (2,), (3,), (4,), (5,), (6,)]"
    assert call_f(original, "0 OR 1=1", tmp_o) == everything                  # the original widens the result
    assert call_f(patched, "0 OR 1=1", tmp_p) == "[]"                         # bound as text: nothing matches
    assert call_f(patched, "10", tmp_p) == call_f(original, "10", tmp_o) == everything
    assert call_f(patched, "45", tmp_p) == call_f(original, "45", tmp_o) == "[(5,), (6,)]"


def test_order_by_allowlist_behaviour():
    original = behaviour_source("cur.execute(f\"SELECT id FROM t ORDER BY {v}\")")
    patched = fixed(original, needle="cur.execute", params={"paramstyle": "qmark", "identifier_allowlist": ["id", "name"]})
    tmp_o, tmp_p = scratch_dir(), scratch_dir()
    for key in ("id", "name"):
        assert call_f(original, key, tmp_o) == call_f(patched, key, tmp_p)
    payload = "CASE WHEN 1=1 THEN -id ELSE id END"
    assert call_f(original, payload, tmp_o) == "[(6,), (5,), (4,), (3,), (2,), (1,)]"      # the payload reverses the rows
    assert call_f(patched, payload, tmp_p).startswith("ERROR:ValueError")                 # refused by the guard


def test_percent_format_driver_style_with_a_django_like_wrapper(tmp_path):
    """A fake ``pymysql`` (pyformat over sqlite, translating ``%s``/``%%`` like Django's SQLite wrapper): the
    ``%`` doubling and the placeholder order must produce the same rows."""
    (tmp_path / "pymysql.py").write_text(
        "import sqlite3\n\n\nclass _Cursor:\n    def __init__(self, conn):\n        self._c = conn.cursor()\n\n"
        "    def execute(self, sql, args=None):\n        if args is not None:\n"
        "            sql = sql.replace('%%', '\\0').replace('%s', '?').replace('\\0', '%')\n"
        "            self._c.execute(sql, tuple(args))\n        else:\n            self._c.execute(sql)\n"
        "        return self\n\n    def fetchall(self):\n        return self._c.fetchall()\n\n\n"
        "class _Conn:\n    def __init__(self):\n        self._conn = sqlite3.connect(':memory:')\n"
        "        self._conn.execute('CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)')\n"
        "        self._conn.executemany('INSERT INTO t (name) VALUES (?)', [('50%',), ('alice',), ('bob',)])\n\n"
        "    def cursor(self):\n        return _Cursor(self._conn)\n\n\ndef connect():\n    return _Conn()\n",
        encoding="utf-8")
    original = ("import pymysql\n\n\ndef f(v):\n    cur = pymysql.connect().cursor()\n"
                "    cur.execute(\"SELECT name FROM t WHERE name LIKE '%\" + v + \"%' AND name != 'x%y'\")\n"
                "    return cur.fetchall()\n")
    patched = fixed(original, needle="cur.execute")
    assert "%s" in patched and "x%%y" in patched
    for value in ("ali", "50", "zzz"):
        results = []
        for source in (original, patched):
            (tmp_path / "case.py").write_text(source, encoding="utf-8")
            proc = run_python("import case, sys; print(repr(case.f(sys.argv[1])))", tmp_path, value)
            assert proc.returncode == 0, proc.stderr
            results.append(proc.stdout)
        assert results[0] == results[1], value
    (tmp_path / "case.py").write_text(patched, encoding="utf-8")
    proc = run_python("import case, sys; print(repr(case.f(sys.argv[1])))", tmp_path, "' OR '1'='1")
    assert proc.stdout.strip() == "[]", proc.stderr


# --------------------------------------------------------------------------------------------
# postcondition / engine integration
# --------------------------------------------------------------------------------------------

def test_postcondition_flags_an_edit_that_leaves_the_interpolation():
    src = body('cur.execute(f"SELECT * FROM t WHERE a = {v}")')
    holder = scratch_dir()
    (holder / "app.py").write_text(src, encoding="utf-8")
    ctx = build_context(holder, descriptor_for(src, "execute("))
    op = registry.get(OP)
    problems = op.postconditions(ctx, type("E", (), {"new_source": src, "encoding": "utf-8"})(), {})
    assert problems and "did not decrease" in problems[0]
    assert op.postconditions(ctx, type("E", (), {"new_source": "def (:", "encoding": "utf-8"})(), {})[0].startswith("edited source")


def test_engine_proposes_a_diff_that_applies_cleanly(tmp_path):
    from pyspector.fix.engine import FixEngine, FixProposal
    src = body('cur.execute("SELECT * FROM t WHERE a = \'" + v + "\'")')
    (tmp_path / "app.py").write_text(src, encoding="utf-8")
    proposal = FixEngine().propose(tmp_path, descriptor_for(src, "execute("))
    assert isinstance(proposal, FixProposal) and proposal.operator == OP
    assert proposal.diff.count("\n-") >= 1 and '+    cur.execute("SELECT * FROM t WHERE a = ?", (v,))' in proposal.diff
    proposal.apply_to(tmp_path)
    assert (tmp_path / "app.py").read_text(encoding="utf-8") == body('cur.execute("SELECT * FROM t WHERE a = ?", (v,))')


# --------------------------------------------------------------------------------------------
# a whole project: every statement fixed in turn, the module keeps answering the same
# --------------------------------------------------------------------------------------------

def _run_checks(root: Path) -> Dict[str, Any]:
    import json
    proc = run_python("import runpy; runpy.run_path('checks.py', run_name='__main__')", root)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_project_statements_are_fixed_one_by_one_and_behaviour_is_kept(tmp_path):
    from pyspector.fix.engine import FixEngine, FixProposal
    from test_fix_support import FIXTURES
    root = tmp_path / "shop"
    shutil.copytree(FIXTURES / "sql_param" / "shop_project", root)
    before = _run_checks(root)
    assert before["attacks"]["name"] != [] and before["attacks"]["term"] != []              # the payloads work today
    assert before["attacks"]["price"] == [[7]] and before["attacks"]["column"] != "ValueError"   # injected row 7
    engine = FixEngine()
    for needle in ("WHERE name = '", "price < {price}", "LIKE '%%%s%%'", "LIMIT %d"):
        src = (root / "shop.py").read_text(encoding="utf-8")
        proposal = engine.propose(root, descriptor_for(src, needle, "cur.execute", rel="shop.py"))
        assert isinstance(proposal, FixProposal), (needle, getattr(proposal, "reason", proposal))
        proposal.apply_to(root)
    # the ORDER BY key is an identifier: refused until a recipe names the allowed columns
    src = (root / "shop.py").read_text(encoding="utf-8")
    refused = engine.propose(root, descriptor_for(src, "ORDER BY {column}", "cur.execute", rel="shop.py"))
    assert isinstance(refused, NoSafeFix) and "identifier_allowlist" in refused.reason

    class Recipes:
        def fix_candidates(self, d):
            from pyspector.fix.engine import FixCandidate
            return [FixCandidate(operator=OP, params={"identifier_allowlist": ["id", "name", "price DESC", "price"]},
                                 recipe_id="rcp-cols", maturity="stable")]

    proposal = engine.propose(root, descriptor_for(src, "ORDER BY {column}", "cur.execute", rel="shop.py"), None, Recipes())
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    proposal.apply_to(root)

    after = _run_checks(root)
    assert after["results"] == before["results"]                       # every legitimate call answers as before
    assert after["attacks"]["name"] == [] and after["attacks"]["term"] == []
    # the payload is data now: SQLite compares an INTEGER column with non-numeric TEXT, no row 7 is injected
    assert [7] not in after["attacks"]["price"] and after["attacks"]["column"] == "ValueError"
    text = (root / "shop.py").read_text(encoding="utf-8")
    assert text.count("_allowed_identifier") == 2 and "Zoë's café" in text
    ast.parse(text)
