"""Source the scanner used to leave out: a file starting with a UTF-8 byte order mark (12126 parse failures in
run43-30d's log, ``invalid non-printable character U+FEFF``) and a file written for Python 3.14 with PEP 758's
unparenthesized ``except`` list (10318, ``multiple exception types must be parenthesized``).  Python reads both;
the scanner and the verifier now do too."""
from __future__ import annotations

import ast
import textwrap
from pathlib import Path

import pytest

from pyspector._ast_encode import parenthesize_except_lists, parse_source

PEP758 = textwrap.dedent('''
    import json


    def load(raw):
        try:
            return json.loads(raw)
        except json.JSONDecodeError, KeyError:
            return None
        except ValueError as exc:
            raise RuntimeError(exc)


    def close(handle):
        try:
            handle.close()
        except (OSError, AttributeError):
            pass
        except TypeError, \\
                LookupError:  # a comment
            pass
''')


def test_an_unparenthesized_except_list_is_written_with_parentheses_on_the_same_lines():
    fixed = parenthesize_except_lists(PEP758)
    assert "except (json.JSONDecodeError, KeyError):" in fixed
    assert "except (TypeError, \\\n            LookupError):  # a comment" in fixed
    assert "except ValueError as exc:" in fixed and "except (OSError, AttributeError):" in fixed
    assert len(fixed.splitlines()) == len(PEP758.splitlines())


def test_a_pep758_file_parses_as_its_parenthesized_equivalent():
    tree = parse_source(PEP758)
    assert ast.dump(tree) == ast.dump(ast.parse(parenthesize_except_lists(PEP758)))
    handler = tree.body[1].body[0].handlers[0]
    assert isinstance(handler.type, ast.Tuple) and handler.lineno == 8


def test_other_syntax_errors_are_raised_as_they_are():
    with pytest.raises(SyntaxError):
        parse_source("print 'hello'\n")
    with pytest.raises(SyntaxError):
        parse_source("try:\n    pass\nexcept A, B as e:\n    pass\n")      # still needs the parentheses


def scan(tmp_path: Path, name: str, data: bytes):
    from pyspector._rust_core import run_scan
    from pyspector.cli import get_python_file_asts
    from pyspector.config import get_default_rules

    (tmp_path / name).write_bytes(data)
    files = get_python_file_asts(tmp_path)
    found = run_scan(str(tmp_path), get_default_rules(), {"exclude": []}, files)
    return files, [(r.rule_id, r.line_number) for r in found]


VIEW = textwrap.dedent('''
    import sqlite3
    from flask import Flask, request

    app = Flask(__name__)


    @app.route("/user")
    def user():
        name = request.args.get("name")
        try:
            conn = sqlite3.connect("app.db")
        except OSError%s:
            return "unavailable"
        return str(conn.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall())
''')


def test_a_file_with_a_byte_order_mark_is_scanned_without_it(tmp_path):
    files, found = scan(tmp_path, "views.py", b"\xef\xbb\xbf" + (VIEW % "").encode())
    (record,) = files
    assert record["ast_json"] and not record["content"].startswith("\ufeff")
    assert any(rule == "PY101" for rule, _line in found), found


def test_a_file_with_a_pep758_except_list_is_scanned(tmp_path):
    files, found = scan(tmp_path, "views.py", (VIEW % ", ValueError").encode())
    (record,) = files
    assert record["ast_json"] and "except OSError, ValueError:" in record["content"]
    assert any(rule == "PY101" for rule, _line in found), found


def test_the_verifier_reads_a_project_file_without_its_byte_order_mark(tmp_path):
    from pyspector.verify.families.base import read_project_file

    (tmp_path / "app.py").write_bytes(b"\xef\xbb\xbfimport os\n")
    assert read_project_file(tmp_path, "app.py") == "import os\n"
