"""Tests for the ``framework-password-hashing`` operator: store shapes, scheme selection (Werkzeug / Django /
hashlib.scrypt fallback), exact output, formatting preservation, REAL behaviour (the stored value is a hash that
the matching check function verifies; the plaintext is gone) and refusals - above all the plaintext comparison
sites the operator must never leave behind."""
from __future__ import annotations

import ast
import hashlib
import shutil
import sqlite3
from pathlib import Path
from typing import Any, Dict, Optional

import libcst as cst
import pytest

from pyspector.fix import registry
from pyspector.fix.operators import password_hash
from pyspector.fix.operators.base import NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import FIXTURES, dedent, make_descriptor, run_python, scratch_dir

#: the generated fallback hashes with hashlib.scrypt, which an interpreter linked against LibreSSL lacks
needs_scrypt = pytest.mark.skipif(not hasattr(hashlib, "scrypt"), reason="hashlib.scrypt is unavailable")

OP = "framework-password-hashing"
FLASK = "from flask import Flask\n\n\n"


def descriptor_for(src: str, needle: str, call: str, rel: str = "app.py", keyword: Optional[str] = "password",
                   arg_index: Optional[int] = None, framework: Optional[str] = None):
    tree = ast.parse(src)
    line = next(i for i, t in enumerate(src.split("\n"), 1) if needle in t)
    last = call.split(".")[-1]
    found = sorted((n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno <= line <= n.end_lineno
                    and (isinstance(n.func, ast.Attribute) and n.func.attr == last
                         or isinstance(n.func, ast.Name) and n.func.id == last)),
                   key=lambda n: (n.lineno, n.col_offset))
    node = found[0]
    d = make_descriptor(rel, node.lineno, call, col=node.col_offset, end_line=node.end_lineno, end_col=node.end_col_offset,
                        family="plaintext-password", arg_keyword=keyword, arg_index=arg_index)
    if framework:
        d.entry.framework = framework
    return d


def fix(src: str, needle: str, call: str, params: Optional[Dict[str, Any]] = None, root: Optional[Path] = None,
        rel: str = "app.py", **kw: Any):
    holder = root
    if holder is None:
        holder = scratch_dir()
        (holder / rel).write_bytes(src.encode("utf-8"))
    ctx = build_context(holder, descriptor_for(src, needle, call, rel, **kw))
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


WZ = "from werkzeug.security import generate_password_hash\n"
FLASK_WZ = "from flask import Flask\n" + WZ + "\n\n"      # the new import follows the existing ones


# --------------------------------------------------------------------------------------------
# contract
# --------------------------------------------------------------------------------------------

def test_registered_with_typed_parameters():
    op = registry.get(OP)
    assert op.id == OP and op.families == ("plaintext-password",)
    assert registry.validate_params(OP, {}) == {"scheme": "auto", "include_verifier": True, "check_other_modules": True}
    for bad in ({"scheme": "bcrypt"}, {"include_verifier": 1}, {"check_other_modules": "no"}, {"x": 1}):
        with pytest.raises(ParamError):
            registry.validate_params(OP, bad)


# --------------------------------------------------------------------------------------------
# store shapes (Flask -> Werkzeug)
# --------------------------------------------------------------------------------------------

SHAPES = [
    pytest.param(
        FLASK + "def f(u, pw):\n    User.objects.create(username=u, password=pw)\n",
        "create(", "User.objects.create", {"keyword": "password"},
        FLASK_WZ + "def f(u, pw):\n    User.objects.create(username=u, password=generate_password_hash(pw))\n",
        id="create-keyword"),
    pytest.param(
        FLASK + "def f(u):\n    User.objects.create(username=u, password=request.form['password'], note='x')\n",
        "create(", "User.objects.create", {"keyword": "password"},
        FLASK_WZ + "def f(u):\n    User.objects.create(username=u, password=generate_password_hash(request.form['password']), note='x')\n",
        id="create-request-form"),
    pytest.param(
        FLASK + "def f(u, pw):\n    return Account(username=u, passwd=pw)\n",
        "Account(", "Account", {"keyword": "passwd"},
        FLASK_WZ + "def f(u, pw):\n    return Account(username=u, passwd=generate_password_hash(pw))\n",
        id="constructor-passwd"),
    pytest.param(
        FLASK + "def f(u, pw):\n    Account(username=u, password=pw).save()\n",
        "save()", "Account(username=u, password=pw).save", {"keyword": None},
        FLASK_WZ + "def f(u, pw):\n    Account(username=u, password=generate_password_hash(pw)).save()\n",
        id="constructor-then-save"),
    pytest.param(
        FLASK + "def f(u, pw):\n    User.objects.get_or_create(username=u, defaults={'password': pw, 'active': True})\n",
        "get_or_create(", "User.objects.get_or_create", {"keyword": "defaults"},
        FLASK_WZ + "def f(u, pw):\n    User.objects.get_or_create(username=u, defaults={'password': generate_password_hash(pw), 'active': True})\n",
        id="defaults-dict"),
    pytest.param(
        FLASK + "def f(u, pw):\n    account = Account(username=u)\n    account.password = pw\n    account.save()\n",
        "save()", "account.save", {"keyword": None},
        FLASK_WZ + "def f(u, pw):\n    account = Account(username=u)\n    account.password = generate_password_hash(pw)\n    account.save()\n",
        id="assignment-then-save"),
    pytest.param(
        FLASK + "def f(db, u, pw):\n    account = Account(username=u)\n    account.pwd = pw\n    db.session.add(account)\n",
        "add(", "db.session.add", {"keyword": None, "arg_index": 0},
        FLASK_WZ + "def f(db, u, pw):\n    account = Account(username=u)\n    account.pwd = generate_password_hash(pw)\n    db.session.add(account)\n",
        id="assignment-then-session-add"),
    pytest.param(
        FLASK + "def f(conn, u, pw):\n    conn.execute(\"INSERT INTO users (username, password) VALUES (?, ?)\", (u, pw))\n",
        "execute(", "conn.execute", {"keyword": None, "arg_index": 1},
        FLASK_WZ + "def f(conn, u, pw):\n    conn.execute(\"INSERT INTO users (username, password) VALUES (?, ?)\", (u, generate_password_hash(pw)))\n",
        id="sql-insert"),
    pytest.param(
        FLASK + "def f(cur, u, pw, n):\n    cur.execute('INSERT INTO users (id, name, passwd, note) VALUES (1, %s, %s, %s)', [u, pw, n])\n",
        "execute(", "cur.execute", {"keyword": None, "arg_index": 1},
        FLASK_WZ + "def f(cur, u, pw, n):\n    cur.execute('INSERT INTO users (id, name, passwd, note) VALUES (1, %s, %s, %s)', [u, generate_password_hash(pw), n])\n",
        id="sql-insert-middle-column-literal-value"),
    pytest.param(
        FLASK + "def f(cur, u, pw, i):\n    cur.execute(\"UPDATE users SET name = ?, password = ? WHERE id = ?\", (u, pw, i))\n",
        "execute(", "cur.execute", {"keyword": None, "arg_index": 1},
        FLASK_WZ + "def f(cur, u, pw, i):\n    cur.execute(\"UPDATE users SET name = ?, password = ? WHERE id = ?\", (u, generate_password_hash(pw), i))\n",
        id="sql-update-set"),
]


@pytest.mark.parametrize("src,needle,call,kw,expected", SHAPES)
def test_exact_output(src, needle, call, kw, expected):
    assert fixed(src, needle, call, **kw) == expected


def test_existing_import_and_alias_are_reused():
    src = ("from werkzeug.security import generate_password_hash as gph\nfrom flask import Flask\n\n\n"
           "def f(u, pw):\n    User.objects.create(username=u, password=pw)\n")
    assert fixed(src, "create(", "User.objects.create") == src.replace("password=pw)", "password=gph(pw))")


def test_import_goes_after_docstring_future_and_existing_imports_without_moving_anything():
    src = ('"""Module docs."""\nfrom __future__ import annotations\n\nimport os\nfrom flask import Flask  # web\n\n'
           'APP = Flask(__name__)\n\n\ndef f(u, pw):\n    User.objects.create(username=u, password=pw)\n')
    out = fixed(src, "create(", "User.objects.create")
    assert out == ('"""Module docs."""\nfrom __future__ import annotations\n\nimport os\nfrom flask import Flask  # web\n'
                   + WZ + '\nAPP = Flask(__name__)\n\n\ndef f(u, pw):\n'
                   '    User.objects.create(username=u, password=generate_password_hash(pw))\n')


def test_comments_blank_lines_crlf_and_non_ascii_are_preserved():
    src = (FLASK + "def f(u, pw):\n    # store it\n    nom = 'ñandú'; User.objects.create(username=u, password=pw)  # コメント\n"
           "\n    return nom\n").replace("\n", "\r\n")
    holder = scratch_dir()
    (holder / "app.py").write_bytes(src.encode("utf-8"))
    plain = src.replace("\r\n", "\n")
    ctx = build_context(holder, descriptor_for(plain, "create(", "User.objects.create"))
    op = registry.get(OP)
    edit = op.apply(op.match(ctx), registry.validate_params(OP, {}))
    out = edit.new_source
    assert "\r\n" in out and "\n" not in out.replace("\r\n", "")
    assert "nom = 'ñandú'; User.objects.create(username=u, password=generate_password_hash(pw))  # コメント\r\n" in out
    assert "    # store it\r\n" in out and out.count("from werkzeug.security import") == 1
    ast.parse(out)


# --------------------------------------------------------------------------------------------
# scheme selection
# --------------------------------------------------------------------------------------------

def test_django_module_uses_make_password():
    src = "from django.http import HttpResponse\n\n\ndef f(u, pw):\n    User.objects.create(username=u, password=pw)\n"
    out = fixed(src, "create(", "User.objects.create")
    assert out == ("from django.http import HttpResponse\nfrom django.contrib.auth.hashers import make_password\n\n\n"
                   "def f(u, pw):\n    User.objects.create(username=u, password=make_password(pw))\n")


def test_django_existing_make_password_import_is_reused():
    src = ("from django.contrib.auth.hashers import make_password as mk\n\n\ndef f(u, pw):\n"
           "    User.objects.create(username=u, password=pw)\n")
    assert fixed(src, "create(", "User.objects.create") == src.replace("password=pw)", "password=mk(pw))")


def test_descriptor_framework_decides_when_the_module_does_not():
    src = "def f(u, pw):\n    User.objects.create(username=u, password=pw)\n"
    assert "make_password(pw)" in fixed(src, "create(", "User.objects.create", framework="django")
    assert "generate_password_hash(pw)" in fixed(src, "create(", "User.objects.create", framework="flask")


def test_no_framework_falls_back_to_a_self_contained_scrypt_helper():
    src = "from fastapi import FastAPI\n\napp = FastAPI()\n\n\ndef f(u, pw):\n    User.objects.create(username=u, password=pw)\n"
    out = fixed(src, "create(", "User.objects.create")
    assert "password=_hash_password_securely(pw)" in out
    assert "def _hash_password_securely(password):" in out and "def _check_password_hash(stored, password):" in out
    assert "import hashlib" in out and "pyspector" not in out and "werkzeug" not in out
    assert out.index("def _hash_password_securely") < out.index("def f(u, pw)")


def test_scrypt_without_verifier_and_idempotent_helpers():
    src = "def f(u, pw):\n    User.objects.create(username=u, password=pw)\n"
    out = fixed(src, "create(", "User.objects.create", params={"scheme": "scrypt", "include_verifier": False})
    assert "_check_password_hash" not in out and out.count("def _hash_password_securely") == 1
    again = fixed(out.replace("password=_hash_password_securely(pw)", "password=pw"), "create(", "User.objects.create",
                  params={"scheme": "scrypt", "include_verifier": False})
    assert again == out


def test_both_frameworks_without_an_explicit_scheme_is_refused():
    src = "import django\nimport flask\n\n\ndef f(u, pw):\n    User.objects.create(username=u, password=pw)\n"
    assert "set the scheme explicitly" in refusal(src, "create(", "User.objects.create")
    assert "make_password(pw)" in fixed(src, "create(", "User.objects.create", params={"scheme": "django"})


# --------------------------------------------------------------------------------------------
# REAL behaviour
# --------------------------------------------------------------------------------------------

def run_case(source: str, func: str, *args: str) -> Any:
    tmp = scratch_dir()
    (tmp / "case.py").write_text(source, encoding="utf-8")
    proc = run_python("import case, sys; print(repr(case.%s(*sys.argv[1:])))" % func, tmp, *args)
    assert proc.returncode == 0, proc.stderr
    return ast.literal_eval(proc.stdout.strip())


STORE_ORIGINAL = ('import sqlite3\n\n\ndef register(user, pw):\n    conn = sqlite3.connect(":memory:")\n'
                  '    conn.execute("CREATE TABLE users (username TEXT, password TEXT, note TEXT)")\n'
                  '    conn.execute("INSERT INTO users (username, password, note) VALUES (?, ?, ?)", (user, pw, "n"))\n'
                  '    return conn.execute("SELECT username, password, note FROM users").fetchall()[0]\n')


@needs_scrypt
def test_sql_insert_stores_a_checkable_hash_and_leaves_other_columns_alone():
    from werkzeug.security import check_password_hash
    patched = fixed("from flask import Flask\n" + STORE_ORIGINAL, "execute(\"INSERT", "conn.execute",
                    keyword=None, arg_index=1)
    plain = run_case(STORE_ORIGINAL, "register", "zoe", "pässwörd-日本")
    assert plain == ("zoe", "pässwörd-日本", "n")
    user, stored, note = run_case(patched, "register", "zoe", "pässwörd-日本")
    assert (user, note) == ("zoe", "n") and stored != "pässwörd-日本" and "pässwörd" not in stored
    assert check_password_hash(stored, "pässwörd-日本") and not check_password_hash(stored, "pässwörd")
    assert run_case(patched, "register", "zoe", "x")[1] != run_case(patched, "register", "zoe", "x")[1]   # salted


@needs_scrypt
def test_scrypt_fallback_hash_is_werkzeug_compatible_and_checks_constant_time():
    from werkzeug.security import check_password_hash, generate_password_hash
    patched = fixed("def register(user, pw):\n    return {'username': user, 'password': pw}\n\n\n"
                    "def create(**kw):\n    return kw\n\n\ndef go(pw):\n    return create(username='u', password=pw)\n",
                    "create(username", "create", params={"scheme": "scrypt"}, keyword="password")
    ns: Dict[str, Any] = {}
    exec(compile(patched, "case.py", "exec"), ns)
    stored = ns["go"]("tr0ub4dor&3")["password"]
    assert stored.startswith("scrypt:32768:8:1$") and "tr0ub4dor" not in stored
    assert check_password_hash(stored, "tr0ub4dor&3") and ns["_check_password_hash"](stored, "tr0ub4dor&3") is True
    assert ns["_check_password_hash"](stored, "tr0ub4dor&4") is False
    assert ns["_check_password_hash"](generate_password_hash("abc", method="scrypt"), "abc") is True   # reads Werkzeug's own
    for junk in ("", "plain", "scrypt:1:1:1$x", None, "pbkdf2:sha256:1$a$b"):
        assert ns["_check_password_hash"](junk, "abc") is False
    assert ns["go"]("same")["password"] != ns["go"]("same")["password"]


def test_django_make_password_checks_with_check_password():
    pytest.importorskip("django")
    patched = fixed("from django.http import HttpResponse\n\n\ndef create(**kw):\n    return kw\n\n\ndef go(pw):\n"
                    "    return create(username='u', password=pw)\n", "create(username", "create", keyword="password")
    import django.conf
    if not django.conf.settings.configured:
        django.conf.settings.configure(PASSWORD_HASHERS=["django.contrib.auth.hashers.PBKDF2PasswordHasher"],
                                       DEFAULT_CHARSET="utf-8")
    from django.contrib.auth.hashers import check_password
    ns: Dict[str, Any] = {}
    exec(compile(patched, "case.py", "exec"), ns)
    stored = ns["go"]("s3cret")["password"]
    assert stored.startswith("pbkdf2_sha256$") and check_password("s3cret", stored) and not check_password("s3", stored)


@needs_scrypt
def test_update_statement_behaviour():
    from werkzeug.security import check_password_hash
    original = ('import sqlite3\n\n\ndef change(new):\n    conn = sqlite3.connect(":memory:")\n'
                '    conn.execute("CREATE TABLE users (id INTEGER, name TEXT, password TEXT)")\n'
                '    conn.execute("INSERT INTO users VALUES (1, \'a\', \'old\')")\n'
                '    conn.execute("UPDATE users SET name = ?, password = ? WHERE id = ?", ("b", new, 1))\n'
                '    return conn.execute("SELECT name, password FROM users").fetchone()\n')
    patched = fixed("from flask import Flask\n" + original, "UPDATE", "conn.execute", keyword=None, arg_index=1)
    name, stored = run_case(patched, "change", "n3w")
    assert name == "b" and check_password_hash(stored, "n3w") and run_case(original, "change", "n3w") == ("b", "n3w")


# --------------------------------------------------------------------------------------------
# plaintext comparison sites -> refuse
# --------------------------------------------------------------------------------------------

STORE = FLASK + "def register(u, pw):\n    User.objects.create(username=u, password=pw)\n\n\n"

COMPARISONS = [
    pytest.param("def login(user, given):\n    return user.password == given\n", "comparison", id="attribute-equals"),
    pytest.param("def login(row, pw):\n    return row['password'] != pw\n", "comparison", id="subscript-key-not-equals"),
    pytest.param("def login(stored, password):\n    if stored == password:\n        return True\n", "comparison",
                 id="names"),
    pytest.param("def login(rec, pw):\n    return rec.get('password') == pw\n", "comparison", id="dict-get"),
    pytest.param("import hmac\n\n\ndef login(user, pw):\n    return hmac.compare_digest(user.password, pw)\n",
                 "compare_digest", id="compare-digest"),
    pytest.param("def login(u, pw):\n    return User.objects.filter(username=u, password=pw).exists()\n",
                 "lookup .filter(password=...)", id="orm-lookup-by-password"),
    pytest.param("def login(db, u, pw):\n    return db.execute(\"SELECT id FROM users WHERE username = ? AND password = ?\", (u, pw))\n",
                 "SQL comparison", id="sql-select-where-password"),
    pytest.param("def login(db, u, pw):\n    return db.execute(f\"select id from users where name = '{u}' and passwd = '{pw}'\")\n",
                 "SQL comparison", id="sql-fstring-compare"),
]


@pytest.mark.parametrize("extra,fragment", COMPARISONS)
def test_plaintext_comparison_in_the_same_module_is_refused(extra, fragment):
    reason = refusal(STORE + extra, "create(", "User.objects.create")
    assert "plaintext password comparison" in reason and fragment in reason
    assert "check_password_hash" in reason and "line " in reason


@pytest.mark.parametrize("extra", [
    pytest.param("def ok(password, confirm_password):\n    return password == confirm_password\n", id="confirm-field"),
    pytest.param("def ok(password):\n    return password == ''\n", id="empty-literal"),
    pytest.param("def ok(password):\n    return password != None\n", id="none-literal"),
    pytest.param("import hmac\n\n\ndef ok(token, given):\n    return hmac.compare_digest(token, given)\n", id="token-compare"),
    pytest.param("def ok(user):\n    return user.username == 'admin'\n", id="not-a-password"),
    pytest.param("def ok(db, u):\n    return db.execute('SELECT password FROM users WHERE username = ?', (u,))\n",
                 id="select-the-hash-for-checking"),
    pytest.param("def ok(a, b):\n    return a.compass == b.bypass\n", id="names-containing-pass-inside-words"),
])
def test_harmless_comparisons_do_not_block_the_fix(extra):
    assert "generate_password_hash(pw)" in fixed(STORE + extra, "create(", "User.objects.create")


def test_comparison_in_another_project_module_is_refused(tmp_path):
    root = tmp_path / "p"
    shutil.copytree(FIXTURES / "password_hash" / "flask_project", root)
    src = (root / "app.py").read_text(encoding="utf-8")
    reason = refusal(src, "create(", "User.objects.create", root=root)
    assert "auth.py" in reason and "plaintext password comparison" in reason
    # ... unless the recipe says other modules are not to be searched
    out = fixed(src, "create(", "User.objects.create", root=root, params={"check_other_modules": False})
    assert "generate_password_hash(request.form[\"password\"])" in out


def test_clean_project_with_confirm_checks_is_fixed(tmp_path):
    root = tmp_path / "p"
    shutil.copytree(FIXTURES / "password_hash" / "clean_project", root)
    src = (root / "app.py").read_text(encoding="utf-8")
    out = fixed(src, "create(", "User.objects.create", root=root)
    assert "password=generate_password_hash(password)" in out and out.count("from werkzeug") == 1


def test_comparison_scan_ignores_tests_and_unparsable_files(tmp_path):
    root = tmp_path / "p"
    shutil.copytree(FIXTURES / "password_hash" / "clean_project", root)
    (root / "tests").mkdir()
    (root / "tests" / "check_login.py").write_text("def t(user, p):\n    assert user.password == p\n", encoding="utf-8")
    (root / "test_login.py").write_text("def t(user, p):\n    assert user.password == p\n", encoding="utf-8")
    (root / "broken.py").write_text("def (:\n", encoding="utf-8")
    (root / "node_modules").mkdir()
    (root / "node_modules" / "x.py").write_text("def t(user, p):\n    return user.password == p\n", encoding="utf-8")
    src = (root / "app.py").read_text(encoding="utf-8")
    assert "generate_password_hash(password)" in fixed(src, "create(", "User.objects.create", root=root)


# --------------------------------------------------------------------------------------------
# other refusals
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("src,needle,call,kw,fragment", [
    (FLASK + "def f(u):\n    User.objects.create(username=u, password='changeme')\n", "create(", "User.objects.create",
     {"keyword": "password"}, "constant"),
    (FLASK + "def f(u, pw):\n    User.objects.create(username=u, password=generate_password_hash(pw))\n", "create(",
     "User.objects.create", {"keyword": "password"}, "already hashed"),
    (FLASK + "import hashlib\n\n\ndef f(u, pw):\n    User.objects.create(username=u, password=hashlib.sha256(pw.encode()).hexdigest())\n",
     "create(", "User.objects.create", {"keyword": "password"}, "already hashed"),
    (FLASK + "def f(u, pw):\n    User.objects.create(username=u, password=make_password(pw))\n", "create(",
     "User.objects.create", {"keyword": "password"}, "already hashed"),
    (FLASK + "def f(u, **kw):\n    User.objects.create(username=u, **kw)\n", "create(", "User.objects.create",
     {"keyword": "password"}, "**kwargs"),
    (FLASK + "def f(u, pw):\n    a = Account(u)\n    a.save()\n", "save()", "a.save", {"keyword": None},
     "no assignment of a.password"),
    (FLASK + "def f(u, pw):\n    a = Account(u)\n    a.password = pw\n    a.password = pw.strip()\n    a.save()\n",
     "save()", "a.save", {"keyword": None}, "assigned several times"),
    (FLASK + "def f(u, pw):\n    a = Account(u)\n    a.save()\n    a.password = pw\n", "save()", "a.save",
     {"keyword": None}, "no assignment of a.password"),
    (FLASK + "def f(u, pw):\n    accounts[0].save()\n", "save()", "accounts[0].save", {"keyword": None},
     "not a plain variable"),
    (FLASK + "def f(db, u, pw):\n    db.session.add(Account(u))\n", "add(", "db.session.add",
     {"keyword": None, "arg_index": 0}, "without a plain object name"),
    (FLASK + "def f(cur, q, u, pw):\n    cur.execute(q, (u, pw))\n", "execute(", "cur.execute", {"keyword": None, "arg_index": 1},
     "not a literal string"),
    (FLASK + "def f(cur, u, pw):\n    cur.execute('INSERT INTO t (name, password) VALUES (?, ?)', u)\n", "execute(",
     "cur.execute", {"keyword": None, "arg_index": 1}, "literal tuple/list"),
    (FLASK + "def f(cur, u, pw):\n    cur.execute('INSERT INTO t (name, note) VALUES (?, ?)', (u, pw))\n", "execute(",
     "cur.execute", {"keyword": None, "arg_index": 1}, "no password column"),
    (FLASK + "def f(cur, u, pw):\n    cur.execute('INSERT INTO t (name, password) VALUES (?, \\'x\\')', (u,))\n",
     "execute(", "cur.execute", {"keyword": None, "arg_index": 1}, "no password column"),
    (FLASK + "def f(cur, u, pw):\n    cur.execute('INSERT INTO t (name, password) VALUES (?, ?)', (u,))\n", "execute(",
     "cur.execute", {"keyword": None, "arg_index": 1}, "more placeholders than parameters"),
    (FLASK + "def f(cur, u, pw):\n    cur.execute('INSERT INTO t (name, password) VALUES (:n, :p)', (u, pw))\n",
     "execute(", "cur.execute", {"keyword": None, "arg_index": 1}, "no password column"),
    (FLASK + "def f(cur, u, pw):\n    cur.executemany('INSERT INTO t (name, password) VALUES (?, ?)', rows)\n",
     "executemany(", "cur.executemany", {"keyword": None, "arg_index": 1}, "only execute("),
    (FLASK + "def f(cur, u, pw):\n    cur.execute('DELETE FROM t WHERE name = ?', (u,))\n", "execute(", "cur.execute",
     {"keyword": None, "arg_index": 1}, "no password column"),
])
def test_refusals(src, needle, call, kw, fragment):
    assert fragment in refusal(src, needle, call, **kw)


def test_hash_name_bound_to_something_else_is_refused():
    src = FLASK + "def generate_password_hash(x):\n    return x\n\n\ndef f(u, pw):\n    User.objects.create(username=u, password=pw)\n"
    assert "already bound to something else" in refusal(src, "create(", "User.objects.create")


def test_scrypt_helper_name_taken_is_refused():
    src = "def _hash_password_securely(x):\n    return x\n\n\ndef f(u, pw):\n    User.objects.create(username=u, password=pw)\n"
    assert "already defined differently" in refusal(src, "create(", "User.objects.create", params={"scheme": "scrypt"})


def test_not_applicable_for_unrelated_calls():
    src = "def f(u):\n    print(u)\n"
    holder = scratch_dir()
    (holder / "app.py").write_text(src, encoding="utf-8")
    from test_fix_support import call_span
    d = make_descriptor("app.py", 2, "print", family="plaintext-password", **call_span(src, 2))
    assert registry.get(OP).match(build_context(holder, d)) is None


def test_engine_integration(tmp_path):
    from pyspector.fix.engine import FixEngine, FixProposal
    src = FLASK + "def f(u, pw):\n    User.objects.create(username=u, password=pw)\n"
    (tmp_path / "app.py").write_text(src, encoding="utf-8")
    proposal = FixEngine().propose(tmp_path, descriptor_for(src, "create(", "User.objects.create"))
    assert isinstance(proposal, FixProposal) and proposal.operator == OP
    proposal.apply_to(tmp_path)
    assert "generate_password_hash(pw)" in (tmp_path / "app.py").read_text(encoding="utf-8")


def test_comparison_detector_unit():
    sites = password_hash._compare_sites(cst.parse_module(
        "def a(u, p):\n    return u.password == p\n\n\ndef b(a, b):\n    return a == b\n\n\ndef c(p, confirm):\n    return p == confirm\n"))
    assert len(sites) == 1 and "u.password == p" in sites[0][0]
