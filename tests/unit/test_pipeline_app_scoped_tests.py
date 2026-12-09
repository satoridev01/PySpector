"""The fix proof runs the project's tests in the finding's own application directory (a repository of several
applications, e.g. several services under a root project of another framework, must not be judged by the root
project's build)."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from pyspector.verify.pipeline import _AppScopedTests, _BaselineTestsCache, finding_app_dir


class Recorder:
    def __init__(self):
        self.calls = []

    def run(self, tree, modified_files):
        self.calls.append((Path(tree), list(modified_files)))
        return SimpleNamespace(timed_out=False, inconclusive=False, passed=None)


def _tree(tmp_path: Path) -> Path:
    (tmp_path / "services" / "api").mkdir(parents=True)
    (tmp_path / "services" / "api" / "app.py").write_text("x = 1\n")
    (tmp_path / "manage.py").write_text("import django\n")
    return tmp_path


def test_patch_inside_the_app_runs_the_app_directory_with_relative_paths(tmp_path):
    tree, rec = _tree(tmp_path), Recorder()
    scoped = _AppScopedTests(rec, "services/api")
    scoped.run(tree, ["services/api/app.py"])
    scoped.run(tree, [])                     # the vulnerable-tree baseline follows the patched run's scope
    assert rec.calls == [(tree / "services" / "api", ["app.py"]), (tree / "services" / "api", [])]


def test_patch_outside_the_app_falls_back_to_the_repository_root(tmp_path):
    tree, rec = _tree(tmp_path), Recorder()
    scoped = _AppScopedTests(rec, "services/api")
    scoped.run(tree, ["services/api/app.py", "common/util.py"])
    scoped.run(tree, [])
    assert rec.calls == [(tree, ["services/api/app.py", "common/util.py"]), (tree, [])]


def test_a_root_application_or_unknown_dir_keeps_the_root(tmp_path):
    tree, rec = _tree(tmp_path), Recorder()
    _AppScopedTests(rec, "").run(tree, ["manage.py"])
    _AppScopedTests(rec, "labs/missing").run(tree, ["labs/missing/app.py"])
    assert rec.calls == [(tree, ["manage.py"]), (tree, ["labs/missing/app.py"])]


def test_dot_prefixed_paths_are_normalised_not_stripped(tmp_path):
    (tmp_path / ".apps" / "a").mkdir(parents=True)
    rec = Recorder()
    _AppScopedTests(rec, ".apps/a").run(tmp_path, ["./.apps/a/main.py"])
    assert rec.calls == [(tmp_path / ".apps" / "a", ["main.py"])]


def test_the_baseline_cache_wraps_the_scoped_runner(tmp_path):
    tree, rec = _tree(tmp_path), Recorder()
    cache = _BaselineTestsCache(_AppScopedTests(rec, "services/api"))
    cache.run(tree, [])
    cache.run(tree, [])
    assert rec.calls == [(tree / "services" / "api", [])]


def test_finding_app_dir_reads_the_engine_detection():
    descriptor = SimpleNamespace(finding_id="f")
    engine = SimpleNamespace(_detect=lambda d: (object(), SimpleNamespace(app_dir="services/api/")))
    assert finding_app_dir(engine, descriptor) == "services/api"
    assert finding_app_dir(SimpleNamespace(_detect=lambda d: (object(), SimpleNamespace(app_dir="."))), descriptor) == ""
    assert finding_app_dir(SimpleNamespace(_detect=lambda d: None), descriptor) == ""
    assert finding_app_dir(SimpleNamespace(_detect=lambda d: (object(), SimpleNamespace(app_dir="../x"))), descriptor) == ""

    def boom(d):
        raise RuntimeError("detection failed")

    assert finding_app_dir(SimpleNamespace(_detect=boom), descriptor) == ""
    assert finding_app_dir(object(), descriptor) == ""
