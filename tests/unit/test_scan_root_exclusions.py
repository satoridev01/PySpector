"""Exclusions are matched against paths BELOW the scan root.

Regression: a project cloned under a directory whose name merely contains an excluded term
(``.../buildcheck/copy``, ``.../demo/app``, ``.../tests-area/x``) was silently scanned as empty, because
exclusion patterns (``build``, ``dist``, ``*tests*``, ``*/demo/*`` ...) were matched against the absolute
path.  Directories INSIDE the project that match a pattern must still be excluded.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from pyspector.cli import _is_path_excluded, cli, should_skip_file

APP = '''import os
from flask import Flask, request
app = Flask(__name__)

@app.route("/run")
def run():
    host = request.args.get("host", "x")
    os.system("echo " + host)
    return "done"
'''


def scan(path: Path) -> list:
    out = path.parent / (path.name + ".report.json")
    result = CliRunner().invoke(cli, ["scan", str(path), "-f", "json", "-o", str(out)])
    assert result.exit_code == 0, result.output
    return json.loads(out.read_text())["issues"]


@pytest.mark.parametrize("parents", [
    "buildcheck/copy", "build/proj", "dist/proj", "demo/app", "tests-area/svc", "fixtures/svc",
    "examples/svc", "docs/svc", "vendor/svc", "node_modules/svc", "my_fixtures/svc", "testdata/svc",
])
def test_a_project_under_an_excluded_looking_parent_is_still_scanned(tmp_path: Path, parents: str):
    root = tmp_path / parents
    root.mkdir(parents=True)
    (root / "app.py").write_text(APP)
    rules = {i["rule_id"] for i in scan(root)}
    assert "PY103" in rules, rules


@pytest.mark.parametrize("inner", ["build", "dist", "tests/fixtures", "docs", "examples", "node_modules", "demo"])
def test_directories_inside_the_project_that_match_are_still_excluded(tmp_path: Path, inner: str):
    root = tmp_path / "proj"
    (root / inner).mkdir(parents=True)
    (root / inner / "app.py").write_text(APP)
    (root / "main.py").write_text("x = 1\n")
    assert not [i for i in scan(root) if i["rule_id"] == "PY103"]


@pytest.mark.parametrize("inner", [".venv312/Lib/site-packages/dotenv", "myenv/Lib/site-packages/pkg",
                                   "agent_env/lib/python3.12/site-packages/pkg"])
def test_the_packages_of_a_committed_virtualenv_are_not_scanned(tmp_path: Path, inner: str):
    # run43-30d: 336 findings of a day were third-party code in the site-packages of virtualenvs committed under
    # names the defaults did not know (three repositories)
    root = tmp_path / "proj"
    (root / inner).mkdir(parents=True)
    (root / inner / "main.py").write_text(APP)
    (root / "app.py").write_text(APP)
    found = [i for i in scan(root) if i["rule_id"] == "PY103"]
    assert found and all("site-packages" not in i["file_path"] for i in found)


def test_python_side_helpers_only_look_below_the_root(tmp_path: Path):
    root = tmp_path / "build" / "fixtures" / "proj"
    (root / "pkg").mkdir(parents=True)
    f = root / "pkg" / "x.py"
    f.write_text("x = 1\n")
    assert not _is_path_excluded(f, root, ["build", "dist", "*/tests/fixtures/*"])
    assert not should_skip_file(f, root)
    inner = root / "build" / "y.py"
    inner.parent.mkdir()
    inner.write_text("y = 1\n")
    assert _is_path_excluded(inner, root, ["build"])
    fx = root / "tests" / "fixtures" / "z.py"
    fx.parent.mkdir(parents=True)
    fx.write_text("z = 1\n")
    assert should_skip_file(fx, root) and _is_path_excluded(fx, root, ["*/tests/fixtures/*"])
    assert should_skip_file(Path("/srv/fixtures/a.py"))            # no root given: path as given (old behaviour)


def test_pycrypto_rule_needs_a_real_import(tmp_path: Path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "bot.py").write_text(
        '"""Receives payment notifications from CryptoBot."""\n'
        "from services.crypto_bot import CryptoBotService\n"
        "# invoice object from CryptoBot webhook\n"
    )
    (root / "legacy.py").write_text("from Crypto.Cipher import AES\nimport Crypto\nimport Crypto.Hash.SHA256\n")
    issues = [i for i in scan(root) if i["rule_id"] == "PY204"]
    assert {Path(i["file_path"]).name for i in issues} == {"legacy.py"}
    assert sorted(i["line_number"] for i in issues) == [1, 2, 3]
