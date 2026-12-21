"""Private benchmark import of pinned Odoo Apps artifacts and their reviewed cases."""
from __future__ import annotations

import hashlib
import json
import stat
import zipfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from pyspector.cli import cli
from pyspector.evolve import odoo_bench, satori_bench as SB


def _app(state: Path, technical: str, series: str, publisher: str, decision: str,
         *, suffix: str = "") -> Path:
    listing = "https://apps.odoo.com/apps/modules/%s/%s" % (series, technical)
    archive = state / "artifacts" / (technical + series + suffix + ".zip")
    archive.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive, "w") as output:
        output.writestr(technical + "/__manifest__.py", repr({"name": technical, "version": series + ".1.0"}))
        output.writestr(technical + "/__init__.py", "from . import models\n")
        output.writestr(technical + "/models.py", "def search(x):\n    return x\n")
    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    repo_dir = state / "runs" / (technical + series + suffix)
    repo_dir.mkdir(parents=True)
    result = {"repo": "odoo-apps-%s/%s" % (series[:2], technical), "outcome": "done",
              "source_kind": "odoo_apps", "source_url": listing, "revision": "sha256:" + sha,
              "publisher_id": publisher, "artifact_path": str(archive)}
    issue = {"finding_id": "pys1-" + sha[:16], "rule_id": "PY101",
             "file_path": technical + "/models.py", "line_number": 2, "family": "sql-injection",
             "exploitation": {"outcome": "verified"}, "peer_review": {"decision": decision},
             "fix": {"outcome": "proven" if decision == "publish_fixed" else "not-attempted"}}
    SB.write_private(repo_dir / "result.json", result)
    SB.write_private(repo_dir / "report.json", {"schema_version": 2, "issues": [issue,
                     dict(issue, finding_id="unreviewed-" + sha[:8], peer_review={})]})
    return archive


def test_import_pins_reviewed_positive_and_negative_and_hydrates(tmp_path):
    state, bench = tmp_path / "state", tmp_path / "bench"
    SB.write_private(state / "state.json", {"status": "finished"})
    _app(state, "sample", "19.0", "apps-author:seller-1", "publish_fixed")
    _app(state, "sample", "20.0", "apps-author:seller-2", "delete_false_positive")
    _app(state, "other", "19.0", "apps-author:seller-2", "publish_unfixed")
    outcome = odoo_bench.import_run(state, bench)
    assert outcome == {"imported": 3, "existing": 0, "skipped": 3, "artifacts": 3}
    manifest = SB.load_manifest(bench / SB.MANIFEST_NAME)
    cases = manifest["cases"]
    assert len(cases) == 3 and {c["label"] for c in cases} == {"positive", "negative"}
    assert len({c["partition"] for c in cases}) == 1  # shared technical name bridges the two sellers
    assert all(c["revision"].startswith("sha256:") for c in cases)
    assert len(SB.select(manifest)) == 2
    for case in cases:
        archive = bench / case["archive"]
        assert archive.is_file() and stat.S_IMODE(archive.stat().st_mode) == 0o600
        checkout = SB.hydrate(case, bench / "cache")
        assert (checkout / case["file"]).is_file()
        assert SB.hydrate(case, bench / "cache") == checkout
    assert stat.S_IMODE((bench / SB.MANIFEST_NAME).stat().st_mode) == 0o600
    assert odoo_bench.import_run(state, bench)["existing"] == 3
    assert len(SB.load_manifest(bench / SB.MANIFEST_NAME)["cases"]) == 3


def test_import_requires_finished_run_and_matching_artifact(tmp_path):
    state, bench = tmp_path / "state", tmp_path / "bench"
    archive = _app(state, "sample", "19.0", "apps-author:seller-1", "publish_unfixed")
    SB.write_private(state / "state.json", {"status": "running"})
    with pytest.raises(ValueError, match="not finished"):
        odoo_bench.import_run(state, bench)
    SB.write_private(state / "state.json", {"status": "finished"})
    archive.write_bytes(archive.read_bytes() + b"tampered")
    with pytest.raises(ValueError, match="differs from its pinned revision"):
        odoo_bench.import_run(state, bench)
    assert not (bench / SB.MANIFEST_NAME).exists()


def test_import_skips_finished_app_with_no_reportable_findings(tmp_path):
    state, bench = tmp_path / "state", tmp_path / "bench"
    SB.write_private(state / "state.json", {"status": "finished"})
    _app(state, "empty", "20.0", "apps-author:seller-1", "publish_unfixed")
    _app(state, "with_finding", "19.0", "apps-author:seller-2", "publish_fixed")
    empty_dir = state / "runs" / "empty20.0"
    result_path = empty_dir / "result.json"
    result = json.loads(result_path.read_text(encoding="utf-8"))
    result.update(findings=0, result_path=None)
    SB.write_private(result_path, result)
    (empty_dir / "report.json").unlink()

    outcome = odoo_bench.import_run(state, bench)
    assert outcome == {"imported": 1, "existing": 0, "skipped": 2, "artifacts": 1}
    (case,) = SB.load_manifest(bench / SB.MANIFEST_NAME)["cases"]
    assert case["technical_name"] == "with_finding"


@pytest.mark.parametrize("claimed_findings", [1, None])
def test_import_rejects_missing_report_when_result_does_not_prove_empty(tmp_path, claimed_findings):
    state, bench = tmp_path / "state", tmp_path / "bench"
    SB.write_private(state / "state.json", {"status": "finished"})
    _app(state, "sample", "20.0", "apps-author:seller-1", "publish_unfixed")
    repo_dir = state / "runs" / "sample20.0"
    result_path = repo_dir / "result.json"
    result = json.loads(result_path.read_text(encoding="utf-8"))
    if claimed_findings is not None:
        result["findings"] = claimed_findings
    SB.write_private(result_path, result)
    (repo_dir / "report.json").unlink()

    with pytest.raises(ValueError, match="cannot import marketplace result"):
        odoo_bench.import_run(state, bench)
    assert not (bench / SB.MANIFEST_NAME).exists()


def test_real_attempt_refutation_is_a_negative_only_when_sink_was_reached_without_a_cut(tmp_path):
    state, bench = tmp_path / "state", tmp_path / "bench"
    SB.write_private(state / "state.json", {"status": "finished"})
    _app(state, "sample", "19.0", "apps-author:seller-1", "publish_unfixed")
    report_path = next((state / "runs").glob("*/report.json"))
    report = json.loads(report_path.read_text())
    first = report["issues"][0]
    first.pop("peer_review")
    first["exploitation"] = {"outcome": "not-reproduced", "tried": 1,
                             "attempts": [{"status": 200, "sink_reached": True,
                                           "canary_at_sink": True, "effect": False}]}
    second = report["issues"][1]
    second["exploitation"] = {"outcome": "not-reproduced", "tried": 1,
                              "attempts": [{"status": 200, "sink_reached": False,
                                            "canary_at_sink": False, "effect": False}]}
    third = dict(first, finding_id="cut-finding", exploitation=dict(first["exploitation"],
                                                                    timing={"cut_s": 30}))
    report["issues"].append(third)
    SB.write_private(report_path, report)
    outcome = odoo_bench.import_run(state, bench)
    assert outcome["imported"] == 1 and outcome["skipped"] == 2
    (case,) = SB.load_manifest(bench / SB.MANIFEST_NAME)["cases"]
    assert case["label"] == "negative" and case["expected_outcome"] == "not-reproduced"
    assert case["source"] == "odoo-apps-refutation"


def test_import_command_is_private_and_does_not_need_satori(tmp_path):
    state, bench = tmp_path / "state", tmp_path / "bench"
    SB.write_private(state / "state.json", {"status": "finished"})
    _app(state, "sample", "19.0", "apps-author:seller-1", "publish_unfixed")
    result = CliRunner().invoke(cli, ["evolve", "import-odoo", "--state-dir", str(state), "--dir", str(bench)])
    assert result.exit_code == 0, result.output
    assert "1 reviewed case(s) imported" in result.output
    assert "apps.odoo.com" not in result.output


def test_rebuilding_satori_manifest_preserves_private_artifact_cases(tmp_path, monkeypatch):
    from pyspector.evolve import evolve_cli

    state, bench = tmp_path / "state", tmp_path / "bench"
    SB.write_private(state / "state.json", {"status": "finished"})
    _app(state, "sample", "19.0", "apps-author:seller-1", "publish_unfixed")
    odoo_bench.import_run(state, bench)
    before = SB.load_manifest(bench / SB.MANIFEST_NAME)["cases"]
    monkeypatch.setattr(evolve_cli, "_client", lambda profile: None)
    monkeypatch.setattr(SB, "build_manifest", lambda *args, **kwargs: {
        "schema_version": 1, "kind": SB.MANIFEST_KIND, "seed": SB.DEFAULT_SEED,
        "holdout_percent": SB.DEFAULT_HOLDOUT_PERCENT, "cases": [], "repositories": 0,
        "advisories": 0, "left_out": {}})
    result = CliRunner().invoke(cli, ["evolve", "manifest", "--dir", str(bench)])
    assert result.exit_code == 0, result.output
    assert SB.load_manifest(bench / SB.MANIFEST_NAME)["cases"] == before


def test_multiple_reviewed_findings_share_one_pinned_zip(tmp_path):
    state, bench = tmp_path / "state", tmp_path / "bench"
    SB.write_private(state / "state.json", {"status": "finished"})
    _app(state, "sample", "19.0", "apps-author:seller-1", "publish_unfixed")
    report_path = next((state / "runs").glob("*/report.json"))
    report = json.loads(report_path.read_text())
    report["issues"][1]["peer_review"] = {"decision": "delete_false_positive"}
    SB.write_private(report_path, report)
    assert odoo_bench.import_run(state, bench) == {"imported": 2, "existing": 0,
                                                 "skipped": 0, "artifacts": 1}
    assert len(list((bench / "artifacts" / "sha256").glob("*.zip"))) == 1
