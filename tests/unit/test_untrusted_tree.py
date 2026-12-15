"""A tree PySpector does not own - a ``scan --url`` clone, an online run's checkout - cannot steer its own scan: its
``.pyspector_baseline.json`` is not read, and the AST cache is private (never written or read in the tree, so a
``.pyspector_cache`` the tree ships is neither followed nor trusted).  A local scan of the user's own tree keeps both,
as before.  (PySpector reads no configuration file from a scanned tree and has no inline-ignore comments.)"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from click_compat import CliRunner

import pyspector.cli as cli_module
from pyspector.ast_cache import IncrementalAstCache, private_cache
from pyspector.cli import cli
from pyspector.online.pipeline import scan_repository
from test_report_v2_support import PROJECTS, write_files

symlinks = pytest.mark.skipif(os.name == "nt", reason="needs POSIX symlinks")


@pytest.fixture()
def project(tmp_path_factory):
    """``flask_cmd``: PY103 (found by the taint engine, from the AST) and FLASK001."""
    return write_files(tmp_path_factory.mktemp("tree") / "app", PROJECTS["flask_cmd"])


def rules(outcome):
    return sorted(issue.rule_id for issue in outcome.issues)


def listing(root: Path):
    return sorted(str(path.relative_to(root)) for path in root.rglob("*"))


def baseline_everything(root: Path) -> int:
    fingerprints = [issue.get_fingerprint() for issue in scan_repository(root, trusted_tree=False).issues]
    (root / ".pyspector_baseline.json").write_text(json.dumps({"ignored_fingerprints": fingerprints}))
    return len(fingerprints)


def test_an_untrusted_tree_cannot_baseline_its_own_findings(project):
    found = rules(scan_repository(project, trusted_tree=False))
    assert baseline_everything(project) == len(found) == 2
    assert scan_repository(project).issues == []                        # a local scan honors it, as before
    untrusted = scan_repository(project, trusted_tree=False)
    assert rules(untrusted) == found and untrusted.baseline_ignored == 0


def test_an_untrusted_tree_gets_a_private_ast_cache(project):
    before = listing(project)
    scan_repository(project, trusted_tree=False)
    assert listing(project) == before                                   # nothing written in the tree
    scan_repository(project)
    assert any((project / ".pyspector_cache" / "ast").glob("*.json"))   # a local scan caches in the tree, as before


def test_a_cache_entry_planted_in_an_untrusted_tree_is_not_read(project):
    """An entry for app.py with the real content hash and the AST of other code hides the taint finding from a scan
    that reads the tree's cache."""
    found = rules(scan_repository(project, trusted_tree=False))
    cache_dir = project / ".pyspector_cache" / "ast"
    IncrementalAstCache(cache_dir=cache_dir).get_ast_json(project / "app.py", "import os\n")
    (entry_file,) = cache_dir.glob("*.json")
    entry = json.loads(entry_file.read_text())
    entry["file_hash"] = hashlib.sha256((project / "app.py").read_text().encode()).hexdigest()
    entry_file.write_text(json.dumps(entry))
    assert "PY103" in found and "PY103" not in rules(scan_repository(project))
    assert rules(scan_repository(project, trusted_tree=False)) == found


@symlinks
def test_a_cache_symlink_in_an_untrusted_tree_is_not_followed(project, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (project / ".pyspector_cache").symlink_to(outside, target_is_directory=True)
    scan_repository(project, trusted_tree=False)
    assert list(outside.iterdir()) == []


@symlinks
def test_the_private_cache_is_a_private_directory_removed_after_the_scan(project):
    with private_cache() as cache:
        cache.get_ast_json(project / "app.py", (project / "app.py").read_text())
        directory = cache._cache_dir.parent
        assert any(cache._cache_dir.glob("*.json")) and directory.stat().st_mode & 0o777 == 0o700
        assert project.resolve() not in directory.resolve().parents
    assert not directory.exists()


@symlinks
def test_scan_url_treats_the_clone_as_untrusted(project, tmp_path, tmp_path_factory, monkeypatch):
    monkeypatch.setattr(cli_module, "get_startup_note", lambda: "note")
    count = baseline_everything(project)
    outside = tmp_path_factory.mktemp("outside")
    (project / ".pyspector_cache").symlink_to(outside, target_is_directory=True)
    real_run = subprocess.run

    def clone(argv, *args, **kwargs):
        if list(argv[:2]) != ["git", "clone"]:
            return real_run(argv, *args, **kwargs)
        shutil.copytree(str(project), argv[-1], symlinks=True, dirs_exist_ok=True)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(cli_module.subprocess, "run", clone)
    report = tmp_path / "remote.json"
    result = CliRunner().invoke(cli, ["scan", "--url", "https://github.com/example/app", "-f", "json",
                                      "-o", str(report)])
    assert result.exit_code == 0, result.output
    assert len(json.loads(report.read_text())["issues"]) == count == 2  # the clone's baseline is not read
    assert list(outside.iterdir()) == []                                # nor its cache symlink followed
    local = tmp_path / "local.json"
    assert CliRunner().invoke(cli, ["scan", str(project), "-f", "json", "-o", str(local)]).exit_code == 0
    assert json.loads(local.read_text())["issues"] == []                # the same tree, local: as before


def test_the_online_pipeline_scans_its_checkouts_as_untrusted_trees(tmp_path_factory):
    from pyspector.online.pipeline import process_repo
    from test_online_pipeline import make_ctx, row

    seen = []

    def scan(root, **kwargs):
        seen.append(kwargs)
        raise RuntimeError("stop after the scan")

    process_repo(row(), make_ctx(tmp_path_factory.mktemp("proc"), scan=scan))
    assert [kwargs["trusted_tree"] for kwargs in seen] == [False]
