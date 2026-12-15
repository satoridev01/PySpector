"""End to end in Docker: the request's Origin granted with credentials (``CORS001``) verified through the real scanner,
the Docker sandbox and the probe at the header assignment.

An ``after_request`` hook that writes the request's ``Origin`` into ``Access-Control-Allow-Origin`` beside
``Access-Control-Allow-Credentials: true`` must be ``verified`` from a per-run foreign origin, with the request without
an ``Origin`` as its clean negative control.  A handler that echoes the origin without granting credentials must not
be: a browser never sends the user's cookies to it.

Needs Docker and the ``python:3.12-slim`` image.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from pyspector.verify.sandbox.network import DockerCLI, docker_available
from test_e2e_flask_command import run_cli

CLI = DockerCLI()
FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask" / "cors_credentials"


def _ready() -> bool:
    try:
        return docker_available(CLI) and CLI.run(["image", "inspect", "python:3.12-slim"], timeout=30,
                                                 check=False).returncode == 0
    except Exception:  # pragma: no cover
        return False


pytestmark = pytest.mark.skipif(not _ready(), reason="Docker or the python:3.12-slim image is not available")


def _issue(report, marker: str, root: Path):
    line = next(i for i, text in enumerate((root / "app.py").read_text().splitlines(), 1) if marker in text)
    found = [i for i in report["issues"] if i["rule_id"] == "CORS001" and i["line_number"] == line]
    assert found, [(i["rule_id"], i["line_number"]) for i in report["issues"]]
    return found[0]


def test_the_origin_granted_with_credentials_is_verified_and_without_credentials_is_not(tmp_path: Path):
    root = tmp_path / "site"
    shutil.copytree(FIXTURE, root)
    result, report = run_cli([str(root), "--verify", "strict", "--runtime", "docker"], tmp_path / "report.json")
    assert result.exit_code == 0, result.output

    hook = _issue(report, "# sink: hook", root)
    exploitation = hook["exploitation"]
    assert hook["classification"] == "causal" and hook["family"] == "cross-origin-access"
    assert exploitation["outcome"] == "verified", exploitation
    oracle = exploitation["evidence"]["oracle"]
    assert oracle["kind"] == "credentialed-cors" and oracle["observed"]
    origin = oracle["data"]["origin"]
    assert origin.endswith(".pys-foreign.invalid") and oracle["data"]["allow_origin"] == origin
    assert exploitation["evidence"]["sink"]["matched_planned_sink"] and exploitation["evidence"]["sink"]["carries_canary"]
    negative = [c for c in exploitation["controls"] if c["kind"] == "negative"]
    assert negative and all(c["passed"] and not c["effect_observed"] for c in negative)
    assert "Origin:" in hook["poc"]["command"] and "Access-Control-Allow-Credentials" in hook["poc"]["evidence"]

    public = _issue(report, "# sink: public", root)
    assert public["exploitation"]["outcome"] == "not-reproduced", public["exploitation"]
