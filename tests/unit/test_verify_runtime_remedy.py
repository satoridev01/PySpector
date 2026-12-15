"""What an app met while it served a finding's attempts (in a response or in its log) is remedied as the start
remedies remedy a start that fails on it - a directory it could not write (``Read-only file system``) made writable,
its schema initialised when a table of its own did not exist; the engine then restarts the app and tries again."""
from __future__ import annotations

from pathlib import Path

from pyspector.verify.adapters._fastapi_launch import LAUNCHER_NAME, render_launcher
from pyspector.verify.engine import MAX_RUNTIME_REMEDIES, runtime_remedy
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
    new, note = runtime_remedy(launch, result, "", tmp_path)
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
    new, _note = runtime_remedy(launch, result, "", tmp_path)
    made = new.seeded_dirs + new.writable_dirs
    assert "storage/exports" in made and "storage/uploads" in made          # both, for one restart
    assert "storage/exports/afa7d7ba" not in made


def test_a_directory_outside_the_project_gets_a_scratch_directory_and_the_log_counts_too(tmp_path: Path):
    launch = LaunchSpec(command=["python", "app.py"])
    log = "ERROR in app: Exception on /api/movies [POST]\nOSError: [Errno 30] Read-only file system: '/data/movies'\n"
    new, _note = runtime_remedy(launch, _result("Internal Server Error"), log, tmp_path)
    assert new.scratch_dirs == ["/data/movies"]


def test_nothing_to_make_writable_when_no_request_met_a_read_only_directory(tmp_path: Path):
    launch = LaunchSpec(command=["python", "app.py"], writable_dirs=["out"])
    assert runtime_remedy(launch, _result('{"detail":"Not Found"}'), "GET /x 404", tmp_path) is None
    # the directory is writable already: the app failed for another reason
    again = _result("OSError: [Errno 30] Read-only file system: '/app/out/report.pdf'")
    assert runtime_remedy(launch, again, "", tmp_path) is None
    assert MAX_RUNTIME_REMEDIES >= 1


def test_a_table_the_app_lacks_at_sign_in_initialises_its_schema_with_the_projects_own_function(tmp_path: Path):
    # the sign-in route of an app that started on an empty database answered 500 for its users table
    (tmp_path / "main.py").write_text("from fastapi import FastAPI\n\napp = FastAPI()\n\n\n"
                                      "def init_db():\n    pass\n")
    launch = LaunchSpec(command=["python", LAUNCHER_NAME, "{port}"],
                        extra_files={LAUNCHER_NAME: render_launcher("main", "main.py", "app", False, ["."])})
    log = ('sqlalchemy.exc.ProgrammingError: (psycopg.errors.UndefinedTable) relation "users" does not exist\n'
           'LINE 2: FROM users')
    new, note = runtime_remedy(launch, _result("Internal Server Error"), log, tmp_path)
    assert new.env["PYSPECTOR_INIT_DB"] == "main:init_db"
    assert "initialised its schema" in note


def test_a_table_the_app_lacks_runs_the_projects_alembic_migrations_before_it(tmp_path: Path):
    (tmp_path / "alembic.ini").write_text("[alembic]\nscript_location = migrations\n")
    launch = LaunchSpec(command=["python", "-m", "uvicorn", "app.main:app", "--port", "{port}"])
    new, _note = runtime_remedy(launch, _result("sqlite3.OperationalError: no such table: items"), "", tmp_path)
    assert new.command[:2] == ["sh", "-c"] and "alembic upgrade head" in new.command[2]
    # remedied already: nothing more to do
    assert runtime_remedy(new, _result("sqlite3.OperationalError: no such table: items"), "", tmp_path) is None


def test_a_missing_table_inside_a_sign_in_transcript_still_calls_for_the_schema(tmp_path: Path):
    # as the attempt recorded it: the sign-in steps, one of them refused for want of the users table
    (tmp_path / "alembic.ini").write_text("[alembic]\nscript_location = migrations\n")
    launch = LaunchSpec(command=["python", "-m", "uvicorn", "app.main:app", "--port", "{port}"])
    result = VerificationResult(finding_id="pys1-0000000000000000", outcome="not-reproduced", attempts=[AttemptRecord(
        strategy="native:query:plain", status=401, body_excerpt='{"detail":"Not authenticated"}',
        detail='signing in as a sandbox-only user failed (POST /users/ -> 401: {"detail":"Could not validate '
               'credentials"}; POST /auth/login -> 500: Internal Server Error [app: sqlalchemy.exc.ProgrammingError: '
               '(psycopg.errors.UndefinedTable) relation "users" does not exist])')])
    new, _note = runtime_remedy(launch, result, "", tmp_path)
    assert "alembic upgrade head" in new.command[2]
