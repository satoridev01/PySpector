"""Docker variant of the Flask command-injection end-to-end test (``--runtime docker``).

Skips cleanly when no Docker daemon or no local ``python:3.12-slim`` base image is available.  The whole run
is offline: the project vendors the (pure Python) Flask dependencies from the running interpreter into
``vendor/`` instead of listing a ``requirements.txt``, so the image build needs no package index.  Only
``pyspector-*`` Docker resources are created; every one that did not exist before the test is removed afterwards
(containers, networks, images) - nothing is ever pruned and nothing foreign is touched.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Set

import pytest

import pyspector.cli as cli_module
from pyspector.fix.models import PROOF_SANDWICH_STEPS
from pyspector.verify.presentation import TARGET_DEFAULT
from pyspector.verify.sandbox.network import DockerCLI, docker_available
from test_e2e_flask_command import apply_diff, find, run_cli, tree_digest, validate

BASE_IMAGE = "python:3.12-slim"
CLI = DockerCLI()
VENDORED = ("flask", "werkzeug", "jinja2", "markupsafe", "itsdangerous", "click", "blinker")

APP = '''\
"""Vulnerable Flask app (command injection); dependencies are vendored so the image build is offline."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor"))

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "healthy"


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    os.system("echo " + host)
    return "pinged"
'''


def _docker_ok() -> bool:
    try:
        return docker_available(CLI) and CLI.run(["image", "inspect", BASE_IMAGE], timeout=30, check=False).returncode == 0
    except Exception:  # pragma: no cover - any CLI trouble means "no docker"
        return False


pytestmark = pytest.mark.skipif(not _docker_ok(), reason="Docker daemon or %s not available" % BASE_IMAGE)


def _names(kind: str) -> Set[str]:
    """Names (images: repo:tag) of ``pyspector-*`` Docker objects."""
    if kind == "container":
        args = ["ps", "-a", "--filter", "name=pyspector-", "--format", "{{.Names}}"]
    elif kind == "network":
        args = ["network", "ls", "--filter", "name=pyspector-", "--format", "{{.Name}}"]
    else:
        args = ["images", "--format", "{{.Repository}}:{{.Tag}}"]
    out = CLI.run(args, timeout=60, check=False).out.split()
    return {n for n in out if n.startswith("pyspector-")}


def _created_by_this_run(events: List[Dict[str, Any]]) -> Dict[str, Set[str]]:
    """What the run's own event log says it created: run ids (containers/networks/probe images are named
    ``pyspector-<kind>-<run id>``) and image tags it built.  Scoping the cleanup to these keeps it from touching
    ``pyspector-*`` resources a concurrent run elsewhere on the machine created."""
    runs = {str(e["run"]) for e in events if e.get("run")}
    tags = {str(e["tag"]) for e in events if e.get("tag") and str(e["event"]).endswith("build.start")}
    return {"runs": runs, "tags": tags}


def _belongs(name: str, runs: Set[str]) -> bool:
    return any(name.endswith(run) or ("-" + run) in name or name.endswith(":" + run) for run in runs)


def _cleanup(events: List[Dict[str, Any]]) -> List[str]:
    """Remove this run's containers, networks and images (idempotent); returns what was removed."""
    mine = _created_by_this_run(events)
    removed: List[str] = []
    for name in sorted(n for n in _names("container") if _belongs(n, mine["runs"])):
        CLI.run(["rm", "-f", name], timeout=60, check=False)
        removed.append("container " + name)
    for name in sorted(n for n in _names("network") if _belongs(n, mine["runs"])):
        CLI.run(["network", "rm", name], timeout=60, check=False)
        removed.append("network " + name)
    images = {n for n in _names("image") if _belongs(n, mine["runs"])} | (mine["tags"] & _names("image"))
    for name in sorted(images):
        CLI.run(["rmi", name], timeout=120, check=False)
        removed.append("image " + name)
    return removed


def _leftovers(events: List[Dict[str, Any]]) -> Set[str]:
    mine = _created_by_this_run(events)
    found = {n for kind in ("container", "network") for n in _names(kind) if _belongs(n, mine["runs"])}
    found |= {n for n in _names("image") if _belongs(n, mine["runs"])} | (mine["tags"] & _names("image"))
    return found


def _vendor(dest: Path) -> None:
    for module in VENDORED:
        spec = importlib.util.find_spec(module)
        assert spec is not None and spec.submodule_search_locations, "%s is not installed" % module
        source = Path(list(spec.submodule_search_locations)[0])
        shutil.copytree(source, dest / source.name,
                        ignore=shutil.ignore_patterns("__pycache__", "*.so", "*.pyd", "*.pyc", "py.typed"))


@pytest.fixture(scope="module")
def docker_run(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    mp.setattr(cli_module, "get_startup_note", lambda: "note")
    mp.delenv("PYSPECTOR_DISPOSABLE", raising=False)               # prove the Docker path needs no host trust
    mp.setenv("PYSPECTOR_VERIFY_ORACLE_WAIT", "2")
    workspace = tmp_path_factory.mktemp("e2edocker")
    root = workspace / "flaskapp"
    root.mkdir()
    (root / "app.py").write_text(APP, encoding="utf-8")
    (root / ".python-version").write_text("3.12\n", encoding="utf-8")
    _vendor(root / "vendor")
    before_tree = tree_digest(root)
    events_path = workspace / "events.jsonl"
    events: List[Dict[str, Any]] = []
    try:
        result, report = run_cli([str(root), "--verify", "strict", "--fix", "--runtime", "docker",
                                  "--events-file", str(events_path), "--docker-memory", "512m"],
                                 workspace / "report.json")
        events = [json.loads(line) for line in events_path.read_text().splitlines()] if events_path.exists() else []
        yield {"root": root, "tree": before_tree, "result": result, "report": report, "workspace": workspace,
               "events": events}
    finally:
        mp.undo()
        if events_path.exists():
            events = [json.loads(line) for line in events_path.read_text().splitlines()]
        _cleanup(events)
        left = _leftovers(events)
        assert not left, "pyspector-* Docker resources leaked: %s" % sorted(left)


def test_docker_run_verifies_and_proves_the_fix(docker_run):
    result, report = docker_run["result"], docker_run["report"]
    assert result.exit_code == 0, result.output + result.stderr
    assert report is not None and validate(report) == []
    assert report["verify"]["runtime"] == "docker" and report["verify"]["mode"] == "strict"
    issue = find(report, "PY103")
    exploitation = issue["exploitation"]
    assert exploitation["outcome"] == "verified" and exploitation["runtime"] == "docker"
    assert exploitation["evidence"]["sink"]["matched_planned_sink"] is True
    assert exploitation["evidence"]["sink"]["carries_canary"] is True
    assert exploitation["evidence"]["oracle"]["observed"] is True
    assert any(c["kind"] == "negative" and c["passed"] for c in exploitation["controls"])
    assert issue["poc"]["command"].startswith(TARGET_DEFAULT + "; curl ")
    fix = issue["fix"]
    assert fix["outcome"] == "proven", fix.get("reason")
    assert [s["name"] for s in fix["validation"]["steps"]] == list(PROOF_SANDWICH_STEPS)
    assert all(s["passed"] for s in fix["validation"]["steps"])


def test_docker_scan_never_modifies_the_tree_and_the_diff_applies(docker_run):
    assert tree_digest(docker_run["root"]) == docker_run["tree"]
    patched = docker_run["workspace"] / "patched"
    shutil.copytree(docker_run["root"], patched)
    apply_diff(find(docker_run["report"], "PY103")["fix"]["diff"], patched, docker_run["workspace"])
    text = (patched / "app.py").read_text()
    assert "subprocess" in text and 'os.system("echo "' not in text


def test_docker_events_show_isolated_runtime(docker_run):
    names = [e["event"] for e in docker_run["events"]]
    assert "sandbox.image.build" + ".start" in names or "sandbox.image.cached" in names
    assert any(n.startswith("sandbox.start") for n in names)
    assert names[-1] == "pipeline.end"
    # the project's tests step ran through the container executor (no host process executed repository code)
    fix = find(docker_run["report"], "PY103")["fix"]
    tests_step = [s for s in fix["validation"]["steps"] if s["name"] == "build-and-tests"][0]
    # (the vendored packages contain ``test*.py`` modules; the test image now carries pytest - installed at build
    # time so the project's own tests are never silently skipped - and collects no real test from them)
    assert tests_step["passed"] and tests_step["data"]["framework"] in ("pytest", "unittest", "compileall")
    assert any(e["event"] == "pipeline.tests.container" for e in docker_run["events"])


def test_this_runs_containers_and_networks_are_already_gone(docker_run):
    """The engine/executor release their own containers and the per-run network in ``finally`` (images are cached
    by content hash on purpose and removed by this module's fixture)."""
    left = {n for kind in ("container", "network") for n in _names(kind)
            if _belongs(n, _created_by_this_run(docker_run["events"])["runs"])}
    assert not left, sorted(left)
