"""A directory the app could not write while it served a finding's attempts (``Read-only file system`` in a
response or in its log) is made writable, as the start remedies make one the app writes at startup; the engine then
restarts the app and tries the finding once more."""
from __future__ import annotations

from pathlib import Path

from pyspector.verify.engine import MAX_RUNTIME_WRITABLE, runtime_writable
from pyspector.verify.models import AttemptRecord, VerificationResult
from pyspector.verify.sandbox.base import LaunchSpec


def _result(*bodies: str) -> VerificationResult:
    return VerificationResult(finding_id="pys1-0000000000000000", outcome="not-reproduced", attempts=[
        AttemptRecord(strategy="native:multipart:traversal", status=500, body_excerpt=body) for body in bodies])


def test_a_project_directory_a_request_could_not_write_becomes_writable(tmp_path: Path):
    # as the online run's apps answered: the upload or the registry they save under the project's data directory
    (tmp_path / "data" / "registry").mkdir(parents=True)
    (tmp_path / "data" / "registry" / "index.json").write_text("{}")
    launch = LaunchSpec(command=["python", "app.py"])
    result = _result('{"detail":"[Errno 30] Read-only file system: \'/app/data/registry/models.json.tmp\'"}')
    new, note = runtime_writable(launch, result, "", tmp_path)
    assert "data/registry" in new.seeded_dirs                         # the directory keeps what the project ships
    assert note.startswith("verify: requests make the app write data/registry")


def test_a_directory_the_app_creates_per_request_makes_the_shipped_one_it_lives_in_writable(tmp_path: Path):
    # each export gets a directory of its own under the shipped storage/exports: the next one has another name
    (tmp_path / "storage" / "exports").mkdir(parents=True)
    (tmp_path / "storage" / "exports" / ".gitkeep").write_text("")
    launch = LaunchSpec(command=["python", "app.py"])
    (tmp_path / "storage" / "uploads").mkdir()
    (tmp_path / "storage" / "uploads" / ".gitkeep").write_text("")
    result = _result("OSError: [Errno 30] Read-only file system: '/app/storage/exports/afa7d7ba'",
                     "OSError: [Errno 30] Read-only file system: '/app/storage/uploads/d6ae82bf_sample.txt'")
    new, _note = runtime_writable(launch, result, "", tmp_path)
    made = new.seeded_dirs + new.writable_dirs
    assert "storage/exports" in made and "storage/uploads" in made          # both, for one restart
    assert "storage/exports/afa7d7ba" not in made


def test_a_directory_outside_the_project_gets_a_scratch_directory_and_the_log_counts_too(tmp_path: Path):
    launch = LaunchSpec(command=["python", "app.py"])
    log = "ERROR in app: Exception on /api/movies [POST]\nOSError: [Errno 30] Read-only file system: '/data/movies'\n"
    new, _note = runtime_writable(launch, _result("Internal Server Error"), log, tmp_path)
    assert new.scratch_dirs == ["/data/movies"]


def test_nothing_to_make_writable_when_no_request_met_a_read_only_directory(tmp_path: Path):
    launch = LaunchSpec(command=["python", "app.py"], writable_dirs=["out"])
    assert runtime_writable(launch, _result('{"detail":"Not Found"}'), "GET /x 404", tmp_path) is None
    # the directory is writable already: the app failed for another reason
    again = _result("OSError: [Errno 30] Read-only file system: '/app/out/report.pdf'")
    assert runtime_writable(launch, again, "", tmp_path) is None
    assert MAX_RUNTIME_WRITABLE >= 1
