"""Tests for the ``orm-field-allowlist`` operator: allowlists derived from model classes (same module, imported
modules, re-exports, abstract bases, SQLAlchemy columns), recipe overrides, ``raw``/``extra`` parameterisation,
exact output, formatting preservation, REAL behaviour of the injected guard and of patched code, and refusals."""
from __future__ import annotations

import ast
import shutil
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from pyspector.fix import registry
from pyspector.fix.operators import orm_allowlist
from pyspector.fix.operators.base import NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import FIXTURES, dedent, make_descriptor, run_python, scratch_dir

OP = "orm-field-allowlist"
HELPER = orm_allowlist.HELPER_SOURCE.rstrip("\n")
MODEL = ('from django.db import models\n\n\nclass Entry(models.Model):\n    title = models.CharField(max_length=10)\n'
         '    price = models.IntegerField()\n    author = models.ForeignKey("a.Author", on_delete=models.CASCADE)\n\n\n')
FIELDS = '("author", "author_id", "id", "pk", "price", "title")'


def descriptor_for(src: str, needle: str, call: str, rel: str = "app.py", arg_index: Optional[int] = 0,
                   keyword: Optional[str] = None, with_arg_span: bool = False):
    tree = ast.parse(src)
    line = next(i for i, t in enumerate(src.split("\n"), 1) if needle in t)
    last = call.split(".")[-1]
    found = sorted((n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno <= line <= n.end_lineno
                    and isinstance(n.func, ast.Attribute) and n.func.attr == last),
                   key=lambda n: (n.lineno, n.col_offset))
    node = found[0]
    d = make_descriptor(rel, node.lineno, call, col=node.col_offset, end_line=node.end_lineno, end_col=node.end_col_offset,
                        family="orm-injection", arg_index=arg_index, arg_keyword=keyword)
    if with_arg_span:
        from pyspector.findings.model import Location
        target = next(k.value for k in node.keywords if k.arg == keyword) if keyword else node.args[arg_index or 0]
        d.sink.argument.location = Location(file=rel, line=target.lineno, col=target.col_offset,
                                            end_line=target.end_lineno, end_col=target.end_col_offset)
    return d


def fix(src: str, needle: str, call: str, params: Optional[Dict[str, Any]] = None, root: Optional[Path] = None,
        rel: str = "app.py", **desc_kw: Any):
    holder = root
    if holder is None:
        holder = scratch_dir()
        (holder / rel).write_bytes(src.encode("utf-8"))
    ctx = build_context(holder, descriptor_for(src, needle, call, rel, **desc_kw))
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None, "operator did not match"
    validated = registry.validate_params(OP, params or {})
    edit = op.apply(match, validated)
    problems = op.postconditions(ctx, edit, validated)
    assert not problems, problems
    return edit


def fixed(*a: Any, **kw: Any) -> str:
    return fix(*a, **kw).new_source


def refusal(*a: Any, **kw: Any) -> str:
    with pytest.raises(NoSafeFix) as exc:
        fix(*a, **kw)
    return exc.value.reason


def with_helper(src_after_imports: str, imports: str = "from django.db import models\n") -> str:
    return imports + "\n\n" + HELPER + "\n\n\n" + src_after_imports


# --------------------------------------------------------------------------------------------
# contract
# --------------------------------------------------------------------------------------------

def test_registered_with_typed_parameters():
    op = registry.get(OP)
    assert op.id == OP and op.families == ("orm-injection",)
    assert registry.validate_params(OP, {}) == {"allowed": [], "allow_descending": True, "fallback": ""}
    for bad in ({"allowed": "id"}, {"allowed": [3]}, {"allow_descending": "yes"}, {"x": 1}, {"fallback": 3}):
        with pytest.raises(ParamError):
            registry.validate_params(OP, bad)


def test_helper_behaviour():
    ns: Dict[str, Any] = {}
    exec(orm_allowlist.HELPER_SOURCE, ns)
    guard = ns["_allowed_field"]
    allowed = ("id", "title")
    assert guard("id", allowed) == "id" and guard("-title", allowed, True) == "-title"
    assert guard("title", allowed, True) == "title"
    for bad, desc in (("-title", False), ("title; --", True), ("TITLE", True), ("", True), (None, True),
                      ("-", True), ("--id", True), ("id\n", True), ("author__name", True), ("?", True), (7, False),
                      (("id",), True), ("pk", True)):
        with pytest.raises(ValueError):
            guard(bad, allowed, desc)
    assert guard("nope", allowed, True, "id") == "id"
    assert guard("-nope", allowed, True, fallback="title") == "title"


# --------------------------------------------------------------------------------------------
# allowlist derived from the model
# --------------------------------------------------------------------------------------------

EXACT = [
    pytest.param("def f(request):\n    sort = request.GET.get('sort')\n    return Entry.objects.order_by(sort)\n",
                 "order_by(", "Entry.objects.order_by",
                 "    return Entry.objects.order_by(_allowed_field(sort, %s, True))\n" % FIELDS, id="order-by-name"),
    pytest.param("def f(request):\n    return Entry.objects.values_list(request.GET['f'], flat=True)\n",
                 "values_list(", "Entry.objects.values_list",
                 "    return Entry.objects.values_list(_allowed_field(request.GET['f'], %s), flat=True)\n" % FIELDS,
                 id="values-list-keeps-flat"),
    pytest.param("def f(request):\n    return Entry.objects.values('id', request.GET['f'])\n",
                 "values(", "Entry.objects.values",
                 "    return Entry.objects.values('id', _allowed_field(request.GET['f'], %s))\n" % FIELDS,
                 id="values-only-the-dangerous-argument-is-wrapped"),
    pytest.param("def f(request):\n    return Entry.objects.filter(price__gt=1).exclude(title='x').order_by(request.GET['s'])\n",
                 "order_by(", "Entry.objects.filter(price__gt=1).exclude(title='x').order_by",
                 "    return Entry.objects.filter(price__gt=1).exclude(title='x').order_by("
                 "_allowed_field(request.GET['s'], %s, True))\n" % FIELDS, id="chained-queryset"),
    pytest.param("def f(request):\n    qs = Entry.objects.all()\n    return qs.order_by('-' + request.GET['s'])\n",
                 "order_by(", "qs.order_by",
                 "    return qs.order_by(_allowed_field('-' + request.GET['s'], %s, True))\n" % FIELDS,
                 id="variable-receiver-concat"),
    pytest.param("def f(request):\n    names = request.GET.getlist('s')\n    return Entry.objects.order_by(*names)\n",
                 "order_by(", "Entry.objects.order_by",
                 "    return Entry.objects.order_by(*[_allowed_field(_field_name, %s, True) for _field_name in names])\n"
                 % FIELDS, id="starred-argument"),
    pytest.param("def f(request):\n    return Entry.objects.extra(order_by=[request.GET['s']])\n",
                 "extra(", "Entry.objects.extra",
                 "    return Entry.objects.extra(order_by=[_allowed_field(request.GET['s'], %s, True)])\n" % FIELDS,
                 id="extra-order-by"),
    pytest.param("def f(request):\n    return Entry.objects.extra(order_by=['title', request.GET['s']])\n",
                 "extra(", "Entry.objects.extra",
                 "    return Entry.objects.extra(order_by=['title', _allowed_field(request.GET['s'], %s, True)])\n"
                 % FIELDS, id="extra-order-by-constant-sibling"),
]


@pytest.mark.parametrize("body,needle,call,expected_line", [(p.values[0], p.values[1], p.values[2], p.values[3])
                                                              for p in EXACT], ids=[p.id for p in EXACT])
def test_exact_output_with_derived_allowlist(body, needle, call, expected_line):
    src = MODEL + body
    kw = {"arg_index": 1} if "values('id'" in body else {}
    out = fixed(src, needle, call, **kw)
    last_line = body.splitlines(keepends=True)[-1]
    expected_body = body[: len(body) - len(last_line)] + expected_line
    assert out == with_helper(MODEL[len("from django.db import models\n\n\n"):] + expected_body)


def test_code_comments_blank_lines_and_trailing_comments_are_preserved():
    src = MODEL + ("# the listing view\ndef f(request):\n    # sort order chosen by the user\n    sort = request.GET['s']\n\n"
                   "    rows = Entry.objects.order_by(sort)  # trailing comment\n\n    return rows  # done\n")
    out = fixed(src, "order_by(", "Entry.objects.order_by")
    assert out.endswith("# the listing view\ndef f(request):\n    # sort order chosen by the user\n"
                        "    sort = request.GET['s']\n\n    rows = Entry.objects.order_by(_allowed_field(sort, %s, True))"
                        "  # trailing comment\n\n    return rows  # done\n" % FIELDS)


def test_crlf_and_non_ascii_source():
    src = (MODEL + "def f(request):\n    label = 'ñandú'; return Entry.objects.order_by(request.GET['s'])  # コメント\n"
           ).replace("\n", "\r\n")
    holder = scratch_dir()
    (holder / "app.py").write_bytes(src.encode("utf-8"))
    plain = src.replace("\r\n", "\n")
    ctx = build_context(holder, descriptor_for(plain, "order_by(", "Entry.objects.order_by"))
    op = registry.get(OP)
    edit = op.apply(op.match(ctx), registry.validate_params(OP, {}))
    assert "\r\n" in edit.new_source and "\n" not in edit.new_source.replace("\r\n", "")
    assert "label = 'ñandú'; return Entry.objects.order_by(_allowed_field(request.GET['s'], %s, True))  # コメント" % FIELDS \
        in edit.new_source
    ast.parse(edit.new_source)


def test_descriptor_span_selects_the_dangerous_argument():
    src = MODEL + "def f(request, a):\n    return Entry.objects.values(a, request.GET['f'])\n"
    out = fixed(src, "values(", "Entry.objects.values", arg_index=1, with_arg_span=True)
    assert "Entry.objects.values(a, _allowed_field(request.GET['f']" in out
    out0 = fixed(src, "values(", "Entry.objects.values", arg_index=0, with_arg_span=True)
    assert "Entry.objects.values(_allowed_field(a, " in out0 and "request.GET['f'])" in out0


def test_implicit_django_id_and_pk_unless_a_primary_key_is_declared():
    custom = ("from django.db import models\n\n\nclass Entry(models.Model):\n"
              "    code = models.CharField(max_length=3, primary_key=True)\n\n\n"
              "def f(request):\n    return Entry.objects.values(request.GET['f'])\n")
    out = fixed(custom, "values(", "Entry.objects.values")
    assert '("code", "pk")' in out and '"id"' not in out.split("def f(request)")[1]


def test_sqlalchemy_columns_do_not_get_implicit_names(tmp_path):
    shutil.copytree(FIXTURES / "orm_allowlist" / "flask_sqlalchemy_project", tmp_path / "p")
    src = (tmp_path / "p" / "views.py").read_text(encoding="utf-8")
    out = fixed(src, "order_by(", "session.query(Item).order_by", root=tmp_path / "p", rel="views.py")
    assert 'order_by(_allowed_field(request.args["sort"], ("id", "name", "price"), True))' in out
    out2 = fixed(src, "values_list(", "Item.query.values_list", root=tmp_path / "p", rel="views.py")
    assert 'values_list(_allowed_field(request.args["col"], ("id", "name", "price")))' in out2


# --------------------------------------------------------------------------------------------
# models found through project imports
# --------------------------------------------------------------------------------------------

@pytest.fixture
def django_project(tmp_path):
    root = tmp_path / "proj"
    shutil.copytree(FIXTURES / "orm_allowlist" / "django_project", root)
    return root


PRODUCT_FIELDS = '("category", "category_id", "created", "id", "pk", "price", "title")'


def test_relative_import_foreign_key_abstract_base_and_many_to_many(django_project):
    src = (django_project / "shop" / "views.py").read_text(encoding="utf-8")
    out = fixed(src, "order_by(", "Product.objects.filter(price__gt=0).order_by", root=django_project,
                rel="shop/views.py")
    assert "order_by(_allowed_field(sort, %s, True))" % PRODUCT_FIELDS in out
    assert "tags" not in out.split("def listing")[1] and "display_name" not in out    # M2M / property are not fields


def test_module_import_attribute_access(django_project):
    src = (django_project / "shop" / "other.py").read_text(encoding="utf-8")
    out = fixed(src, "values_list(", "models.Product.objects.values_list", root=django_project, rel="shop/other.py")
    assert "values_list(_allowed_field(field, %s), flat=True)" % PRODUCT_FIELDS in out


def test_reexport_through_a_package_init_and_explicit_primary_key(django_project):
    src = (django_project / "shop" / "widgets.py").read_text(encoding="utf-8")
    out = fixed(src, "order_by(", "Widget.objects.order_by", root=django_project, rel="shop/widgets.py")
    assert '_allowed_field(request.GET["order"], ("label", "pk", "pk_code"), True)' in out


def test_manager_parameter_is_refused_but_a_recipe_allowlist_fixes_it(django_project):
    src = (django_project / "shop" / "dynamic.py").read_text(encoding="utf-8")
    assert "function parameter" in refusal(src, "order_by(", "manager.order_by", root=django_project, rel="shop/dynamic.py")
    out = fixed(src, "order_by(", "manager.order_by", root=django_project, rel="shop/dynamic.py",
                params={"allowed": ["title", "price"]})
    assert 'manager.order_by(_allowed_field(key, ("title", "price"), True))' in out


# --------------------------------------------------------------------------------------------
# parameters
# --------------------------------------------------------------------------------------------

def test_recipe_allowlist_overrides_the_model():
    src = MODEL + "def f(request):\n    return Entry.objects.order_by(request.GET['s'])\n"
    out = fixed(src, "order_by(", "Entry.objects.order_by", params={"allowed": ["price", "price", "title"]})
    assert '_allowed_field(request.GET[\'s\'], ("price", "title"), True)' in out


def test_allow_descending_false_drops_the_flag():
    src = MODEL + "def f(request):\n    return Entry.objects.order_by(request.GET['s'])\n"
    out = fixed(src, "order_by(", "Entry.objects.order_by", params={"allow_descending": False})
    assert "_allowed_field(request.GET['s'], %s)" % FIELDS in out


def test_fallback_is_passed_as_a_keyword():
    src = MODEL + "def f(request):\n    return Entry.objects.order_by(request.GET['s'])\n"
    out = fixed(src, "order_by(", "Entry.objects.order_by", params={"fallback": "title"})
    assert "_allowed_field(request.GET['s'], %s, True, fallback=\"title\")" % FIELDS in out
    assert "is not one of the allowed" in refusal(src, "order_by(", "Entry.objects.order_by", params={"fallback": "nope"})


def test_helper_already_present_is_not_duplicated():
    src = MODEL.replace("from django.db import models\n\n\n", "from django.db import models\n\n\n" + HELPER + "\n\n\n") \
        + "def f(request):\n    return Entry.objects.order_by(request.GET['s'])\n"
    assert fixed(src, "order_by(", "Entry.objects.order_by").count("def _allowed_field") == 1


def test_helper_name_taken_by_something_else_is_refused():
    src = MODEL + "def _allowed_field(a, b):\n    return a\n\n\ndef f(request):\n    return Entry.objects.order_by(request.GET['s'])\n"
    assert "already defined differently" in refusal(src, "order_by(", "Entry.objects.order_by")


# --------------------------------------------------------------------------------------------
# raw() and extra(where=...)
# --------------------------------------------------------------------------------------------

RAW_EXACT = [
    pytest.param("def f(t):\n    return Entry.objects.raw(\"SELECT * FROM e WHERE title = '%s'\" % t)\n",
                 "raw(", "Entry.objects.raw",
                 "def f(t):\n    return Entry.objects.raw(\"SELECT * FROM e WHERE title = %s\", [str(t)])\n", id="raw-percent"),
    pytest.param("def f(t, p):\n    return Entry.objects.raw(f\"SELECT * FROM e WHERE title = '{t}' AND price > {p}\")\n",
                 "raw(", "Entry.objects.raw",
                 "def f(t, p):\n    return Entry.objects.raw(\"SELECT * FROM e WHERE title = %s AND price > %s\", [str(t), p])\n",
                 id="raw-fstring-two-values"),
    pytest.param("def f(t):\n    return Entry.objects.raw(\"SELECT * FROM e WHERE title LIKE '%\" + t + \"%'\")\n",
                 "raw(", "Entry.objects.raw",
                 "def f(t):\n    return Entry.objects.raw(\"SELECT * FROM e WHERE title LIKE %s\", [\"%\" + t + \"%\"])\n",
                 id="raw-like-concat"),
    pytest.param("def f(t, p):\n    return Entry.objects.raw(f\"SELECT * FROM e WHERE price > %s AND title = '{t}'\", [p])\n",
                 "raw(", "Entry.objects.raw",
                 "def f(t, p):\n    return Entry.objects.raw(\"SELECT * FROM e WHERE price > %s AND title = %s\", [p, str(t)])\n",
                 id="raw-existing-params-list"),
    pytest.param("def f(t, p):\n    return Entry.objects.raw(f\"SELECT * FROM e WHERE title = '{t}' AND price > %s\", params=[p])\n",
                 "raw(", "Entry.objects.raw",
                 "def f(t, p):\n    return Entry.objects.raw(\"SELECT * FROM e WHERE title = %s AND price > %s\", params=[str(t), p])\n",
                 id="raw-existing-params-keyword"),
    pytest.param("def f(t):\n    return Entry.objects.extra(where=[\"title = '%s'\" % t])\n",
                 "extra(", "Entry.objects.extra",
                 "def f(t):\n    return Entry.objects.extra(where=[\"title = %s\"], params=[str(t)])\n", id="extra-where-percent"),
    pytest.param("def f(t):\n    return Entry.objects.extra(where=[f\"title = '{t}'\"], select={'x': '1'})\n",
                 "extra(", "Entry.objects.extra",
                 "def f(t):\n    return Entry.objects.extra(where=[\"title = %s\"], select={'x': '1'}, params=[str(t)])\n",
                 id="extra-where-fstring-other-keywords"),
    pytest.param("def f(t):\n    return Entry.objects.extra(where=['price > 0', f\"title = '{t}'\"])\n",
                 "extra(", "Entry.objects.extra",
                 "def f(t):\n    return Entry.objects.extra(where=['price > 0', \"title = %s\"], params=[str(t)])\n",
                 id="extra-where-with-constant-sibling"),
]


@pytest.mark.parametrize("body,needle,call,expected", [(p.values[0], p.values[1], p.values[2], p.values[3])
                                                       for p in RAW_EXACT], ids=[p.id for p in RAW_EXACT])
def test_raw_and_extra_where_are_parameterised(body, needle, call, expected):
    prefix = "class Entry:\n    objects = None\n\n\n"
    assert fixed(prefix + body, needle, call) == prefix + expected


def test_raw_identifier_slot_needs_the_allowlist_parameter():
    src = "class Entry:\n    objects = None\n\n\ndef f(c, t):\n    return Entry.objects.raw(f\"SELECT * FROM e ORDER BY {c}\")\n"
    assert "identifier_allowlist" in refusal(src, "raw(", "Entry.objects.raw")
    out = fixed(src, "raw(", "Entry.objects.raw", params={"allowed": ["title", "price"]})
    assert 'Entry.objects.raw("SELECT * FROM e ORDER BY " + _allowed_identifier(c, ("title", "price")))' in out


# --------------------------------------------------------------------------------------------
# REAL behaviour
# --------------------------------------------------------------------------------------------

FAKE_ORM = '''
import sqlite3


def _conn():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE e (id INTEGER PRIMARY KEY, title TEXT, price INTEGER)")
    conn.executemany("INSERT INTO e (title, price) VALUES (?, ?)", [("b", 20), ("a", 10), ("c", 30), ("it's", 40)])
    return conn


class IntegerField:
    def __init__(self, **kw): pass


class CharField(IntegerField):
    pass


class Manager:
    def order_by(self, *fields):
        sql = "SELECT id, title FROM e ORDER BY " + ", ".join(fields)
        return [list(r) for r in _conn().execute(sql).fetchall()]

    def values_list(self, *cols, flat=False):
        sql = "SELECT " + ", ".join(cols) + " FROM e"
        rows = [list(r) for r in _conn().execute(sql).fetchall()]
        return [r[0] for r in rows] if flat else rows

    def raw(self, sql, params=()):
        if params:
            sql = sql.replace("%s", "?").replace("%%", "%")
        return [list(r) for r in _conn().execute(sql, tuple(params)).fetchall()]

    def extra(self, where=None, params=(), order_by=None):
        sql = "SELECT id, title FROM e"
        if where:
            sql += " WHERE " + " AND ".join("(%s)" % w for w in where)
        if order_by:
            sql += " ORDER BY " + ", ".join(order_by)
        if params:
            sql = sql.replace("%s", "?").replace("%%", "%")
        return [list(r) for r in _conn().execute(sql, tuple(params)).fetchall()]


'''
ENTRY = "class Entry:\n    id = IntegerField()\n    title = CharField()\n    price = IntegerField()\n    objects = Manager()\n\n\n"


def run_call(source: str, expr: str, tmp: Path) -> str:
    (tmp / "case.py").write_text(source, encoding="utf-8")
    proc = run_python("import case, sys; print(repr(%s))" % expr, tmp, sys_arg(expr))
    return proc.stdout.strip() if proc.returncode == 0 else "ERROR:" + (proc.stderr.strip().splitlines() or ["?"])[-1]


def sys_arg(expr: str) -> str:
    return "x"


def call_with(source: str, func: str, value: str, tmp: Path) -> str:
    (tmp / "case.py").write_text(source, encoding="utf-8")
    proc = run_python("import case, sys; print(repr(case.%s(sys.argv[1])))" % func, tmp, value)
    return proc.stdout.strip() if proc.returncode == 0 else "ERROR:" + (proc.stderr.strip().splitlines() or ["?"])[-1]


def test_order_by_behaviour_original_vs_fixed():
    original = FAKE_ORM + ENTRY + "def f(sort):\n    return Entry.objects.order_by(sort)\n"
    patched = fixed(original, "order_by(sort)", "Entry.objects.order_by")
    o, p = scratch_dir(), scratch_dir()
    for value in ("id", "title", "-title", "-price", "price"):
        assert call_with(original, "f", value, o) == call_with(patched, "f", value, p) != "" and \
            not call_with(patched, "f", value, p).startswith("ERROR"), value
    payload = "CASE WHEN 1=1 THEN -id ELSE id END"
    assert call_with(original, "f", payload, o) == "[[4, \"it's\"], [3, 'c'], [2, 'a'], [1, 'b']]"      # original: reversed
    assert call_with(patched, "f", payload, p).startswith("ERROR:ValueError")
    for payload in ("id; DROP TABLE e", "(SELECT 1)", "-", "author__name", "rowid", "id DESC", "1"):
        assert call_with(patched, "f", payload, p).startswith("ERROR:ValueError"), payload


def test_values_list_flat_behaviour_original_vs_fixed():
    original = FAKE_ORM + ENTRY + "def f(col):\n    return Entry.objects.values_list(col, flat=True)\n"
    patched = fixed(original, "values_list(col", "Entry.objects.values_list")
    o, p = scratch_dir(), scratch_dir()
    for value in ("title", "price", "id"):
        assert call_with(original, "f", value, o) == call_with(patched, "f", value, p)
    marker = "'h1'||'h2'"
    assert call_with(original, "f", marker, o) == "['h1h2', 'h1h2', 'h1h2', 'h1h2']"
    assert call_with(patched, "f", marker, p).startswith("ERROR:ValueError")


def test_raw_behaviour_original_vs_fixed():
    original = FAKE_ORM + ENTRY + "def f(t):\n    return Entry.objects.raw(\"SELECT id, title FROM e WHERE title LIKE '%\" + t + \"%'\")\n"
    patched = fixed(original, "Entry.objects.raw(", "Entry.objects.raw")
    o, p = scratch_dir(), scratch_dir()
    for value in ("a", "b", "zz", "c"):
        assert call_with(original, "f", value, o) == call_with(patched, "f", value, p), value
    assert call_with(patched, "f", "it's", p) == "[[4, \"it's\"]]"                       # quotes are data now
    assert call_with(original, "f", "it's", o).startswith("ERROR:")                      # ... they broke the original
    evil = "' OR '1'='1' --"
    assert call_with(original, "f", evil, o).count("[") > 2                              # the original widens
    assert call_with(patched, "f", evil, p) == "[]"


def test_extra_where_behaviour_original_vs_fixed():
    original = FAKE_ORM + ENTRY + "def f(t):\n    return Entry.objects.extra(where=[\"title = '%s'\" % t])\n"
    patched = fixed(original, "Entry.objects.extra(", "Entry.objects.extra")
    o, p = scratch_dir(), scratch_dir()
    for value in ("a", "zz"):
        assert call_with(original, "f", value, o) == call_with(patched, "f", value, p)
    assert call_with(patched, "f", "x' OR '1'='1", p) == "[]"
    assert call_with(original, "f", "x' OR '1'='1", o) != "[]"


# --------------------------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------------------------

REFUSALS = [
    pytest.param("def f(qs, request):\n    return qs.order_by(request.GET['s'])\n", "order_by(", "qs.order_by",
                 "function parameter", id="queryset-parameter"),
    pytest.param("class V:\n    def f(self, request):\n        return self.model.objects.order_by(request.GET['s'])\n",
                 "order_by(", "self.model.objects.order_by", "self/cls", id="self-model"),
    pytest.param("def f(request):\n    return get_model().objects.order_by(request.GET['s'])\n", "order_by(",
                 "get_model().objects.order_by", "comes from a call of get_model()", id="model-from-a-call"),
    pytest.param("def f(request):\n    return Missing.objects.order_by(request.GET['s'])\n", "order_by(",
                 "Missing.objects.order_by", "not defined in the project", id="model-not-in-the-project"),
    pytest.param("class Entry:\n    objects = None\n\n\ndef f(request):\n    return Entry.objects.order_by(request.GET['s'])\n",
                 "order_by(", "Entry.objects.order_by", "declares no recognisable fields", id="model-without-fields"),
    pytest.param("def f(request):\n    qs = A.objects.all()\n    qs = B.objects.all()\n    return qs.order_by(request.GET['s'])\n",
                 "order_by(", "qs.order_by", "assigned more than once", id="variable-assigned-twice"),
]


@pytest.mark.parametrize("body,needle,call,fragment", REFUSALS)
def test_unknowable_model_is_refused(body, needle, call, fragment):
    reason = refusal(body, needle, call)
    assert fragment in reason and "allowed" in reason


@pytest.mark.parametrize("stmt,needle,call,fragment,kw", [
    ("Entry.objects.order_by('title')", "order_by(", "Entry.objects.order_by", "constant string", {}),
    ("Entry.objects.values(**{request.GET['k']: 'x'})", "values(", "Entry.objects.values", "alias form", {}),
    ("Entry.objects.values(alias=request.GET['k'])", "values(", "Entry.objects.values", "alias/expression", {}),
    ("Entry.objects.order_by()", "order_by(", "Entry.objects.order_by", "no positional field", {}),
    ("Entry.objects.extra(where=[request.GET['w']])", "extra(", "Entry.objects.extra",
     "whole WHERE fragment", {"keyword": "where", "arg_index": None}),
    ("Entry.objects.extra(select={'x': request.GET['w']})", "extra(", "Entry.objects.extra",
     "no safe subset exists", {"keyword": "select", "arg_index": None}),
    ("Entry.objects.extra(where=[f\"a = '{t}'\", f\"b = '{u}'\"])", "extra(", "Entry.objects.extra",
     "several dangerous", {"keyword": "where", "arg_index": None}),
    ("Entry.objects.extra(where=[f\"a = '{t}'\"], params=[1])", "extra(", "Entry.objects.extra",
     "0 placeholder(s) but 1", {"keyword": "where", "arg_index": None}),
    ("Entry.objects.extra(where=['x LIKE \\'a%\\'', f\"a = '{t}'\"])", "extra(", "Entry.objects.extra",
     "not a plain constant", {"keyword": "where", "arg_index": None}),
    ("Entry.objects.extra(*a, where=[f\"a = '{t}'\"])", "extra(", "Entry.objects.extra", "*args/**kwargs", {}),
    ("Entry.objects.raw(sql)", "raw(", "Entry.objects.raw", "is a variable", {}),
    ("Entry.objects.raw(\"SELECT 1\")", "raw(", "Entry.objects.raw", "constant string", {}),
    ("Entry.objects.raw(f\"SELECT * FROM e WHERE a = '{t}'\", params)", "raw(", "Entry.objects.raw",
     "not a literal list/tuple", {}),
    ("Entry.objects.raw(f\"SELECT * FROM {t}\")", "raw(", "Entry.objects.raw", "table name", {}),
    ("Entry.objects.raw(build(t))", "raw(", "Entry.objects.raw", "cannot be decomposed", {}),
])
def test_other_refusals(stmt, needle, call, fragment, kw):
    src = MODEL + "def f(request, t, u, a, sql, params):\n    return " + stmt + "\n"
    assert fragment in refusal(src, needle, call, **kw)


def test_raw_with_other_keywords_gets_params_as_a_keyword():
    src = MODEL + "def f(t):\n    return Entry.objects.raw(f\"SELECT * FROM e WHERE a = '{t}'\", translations={}, using='db')\n"
    out = fixed(src, "raw(", "Entry.objects.raw")
    assert out.endswith("def f(t):\n    return Entry.objects.raw(\"SELECT * FROM e WHERE a = %s\", translations={}, "
                        "using='db', params=[str(t)])\n")
    ast.parse(out)


def test_not_applicable_for_other_sinks():
    src = "import sqlite3\n\n\ndef f(cur, v):\n    cur.execute(f\"SELECT {v}\")\n"
    holder = scratch_dir()
    (holder / "app.py").write_text(src, encoding="utf-8")
    from test_fix_support import call_span
    d = make_descriptor("app.py", 5, "cur.execute", family="orm-injection", **call_span(src, 5))
    assert registry.get(OP).match(build_context(holder, d)) is None


def test_engine_integration_proposes_and_applies(tmp_path):
    from pyspector.fix.engine import FixEngine, FixProposal
    src = MODEL + "def f(request):\n    return Entry.objects.order_by(request.GET['s'])\n"
    (tmp_path / "app.py").write_text(src, encoding="utf-8")
    proposal = FixEngine().propose(tmp_path, descriptor_for(src, "order_by(", "Entry.objects.order_by"))
    assert isinstance(proposal, FixProposal) and proposal.operator == OP
    proposal.apply_to(tmp_path)
    ast.parse((tmp_path / "app.py").read_text(encoding="utf-8"))
    assert "_allowed_field(request.GET['s']" in (tmp_path / "app.py").read_text(encoding="utf-8")
