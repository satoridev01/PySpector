"""End to end in Docker: an upload saved under its sender's name and served back as a page (``UPLOAD001``) verified by
REAL script execution in Chromium running in a container on the sandbox network
(``verify.oracle.docker_browser``).

``/upload`` saves the file under its own name and serves the directory inline: the per-run ``.html`` upload comes back
from the application's origin as ``text/html`` and its script runs in the browser with the plan's token, while the
same page uploaded as ``.txt`` comes back as ``text/plain`` and runs nothing.  ``/attach`` serves its directory only as
downloads: it must not verify.

Needs Docker and the browser image (built from ``mcr.microsoft.com/playwright/python``, ~3 GB): skips unless a browser
image (or its base) is present locally or ``PYSPECTOR_E2E_PULL=1``.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from test_e2e_flask_command import run_cli
from test_e2e_xss_docker import _ready

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask" / "upload_served"

pytestmark = pytest.mark.skipif(not _ready(), reason="Docker or the Playwright browser image is not available")


def _issue(report, marker: str, root: Path):
    line = next(i for i, text in enumerate((root / "app.py").read_text().splitlines(), 1) if marker in text)
    found = [i for i in report["issues"] if i["rule_id"] == "UPLOAD001" and i["line_number"] == line]
    assert found, [(i["rule_id"], i["line_number"]) for i in report["issues"]]
    return found[0]


def test_an_upload_served_inline_runs_its_script_and_one_served_as_a_download_does_not(tmp_path: Path):
    root = tmp_path / "site"
    shutil.copytree(FIXTURE, root)
    result, report = run_cli([str(root), "--verify", "strict", "--runtime", "docker"], tmp_path / "report.json")
    assert result.exit_code == 0, result.output

    inline = _issue(report, "# sink: inline", root)
    exploitation = inline["exploitation"]
    assert inline["classification"] == "causal" and inline["family"] == "unrestricted-upload"
    assert exploitation["outcome"] == "verified", exploitation
    oracle = exploitation["evidence"]["oracle"]
    assert oracle["kind"] == "served-upload" and oracle["observed"]
    served = oracle["data"]["served"]
    assert served["path"].startswith("/uploads/") and served["path"].endswith(".html")
    assert served["content_type"].startswith("text/html")
    assert exploitation["evidence"]["sink"]["matched_planned_sink"] and exploitation["evidence"]["sink"]["carries_canary"]
    negative = [c for c in exploitation["controls"] if c["kind"] == "negative"]
    assert negative and all(c["passed"] and not c["effect_observed"] for c in negative)
    assert "text/plain" in negative[0]["detail"]

    download = _issue(report, "# sink: download", root)
    assert download["exploitation"]["outcome"] == "not-reproduced", download["exploitation"]
