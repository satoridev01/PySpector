"""End-to-end (Docker): a mass-assignment finding through the real scanner, ``VerificationEngine`` with the Flask adapter
and the Docker sandbox (which installs the fixture's Flask-SQLAlchemy), then the allowlist fix and its proof.

The route builds its account from the whole JSON body: the write plus the model's ``role`` field, which the model fills
itself and the route does not expect, must be ``verified`` through the app's own read route (``stored-value``); the
fix keeps the field the route names and the proof replays the exploit (blocked) and the route's own write (kept).
Skips cleanly without Docker; the scan passes absolute paths, as the online pipeline does.
"""
from __future__ import annotations

import pytest

pytest.importorskip("flask")

from pyspector.fix.engine import FixEngine, FixProposal  # noqa: E402
from pyspector.fix.models import PROOF_SANDWICH_STEPS  # noqa: E402
from pyspector.fix.proof import prove_fix  # noqa: E402
from pyspector.fix.tests_runner import TestsRunner  # noqa: E402
from pyspector.verify.engine import VerificationEngine  # noqa: E402
from pyspector.verify.options import VerifyOptions  # noqa: E402
from pyspector.verify.pipeline import EngineExploitRunner  # noqa: E402
from pyspector.verify.sandbox.limits import ResourceLimits  # noqa: E402
from pyspector.verify.sandbox.network import DockerCLI, docker_available  # noqa: E402
from test_e2e_families_path import (  # noqa: E402
    _disposable,  # noqa: F401  (autouse fixture: the proof runs the project's tests)
    assert_verified,
    copy_fixture,
    line_of,
    scan_absolute,
)

OPERATOR = "mass-assignment-allowlist"


def _docker_ok() -> bool:
    try:
        return docker_available(DockerCLI())
    except Exception:  # pragma: no cover - any CLI trouble means "no docker"
        return False


pytestmark = pytest.mark.skipif(not _docker_ok(), reason="Docker daemon not available")


@pytest.fixture(scope="module")
def account_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "mass_assign_account")
    sink = line_of(root, "app.py", "# sink")
    found = [d for d in scan_absolute(root) if d.rule_id == "MASS_ASSIGN001" and d.line_number == sink]
    assert found and found[0].classification == "causal", found
    options = VerifyOptions(runtime="docker", install_deps=True, oracle_wait_s=1.5, max_attempts=4,
                            limits=ResourceLimits(build_timeout_s=900, start_timeout_s=180, request_timeout_s=20))
    engine = VerificationEngine(root, options)
    return root, found[0], engine, engine.verify([found[0]])[found[0].finding_id]


def test_a_role_written_through_the_whole_body_is_verified_by_the_read_route(account_app):
    _root, _finding, _engine, result = account_app
    assert_verified(result, "mass_assignment")
    assert result.oracle.kind == "stored-value"
    assert result.oracle.data["field"] == "role" and result.oracle.data["source"] == "/accounts"
    assert result.plan.request.json["role"] == result.oracle.data["value"]
    assert set(result.plan.request.json) == {"username", "role"}
    negative = next(c for c in result.controls if c.kind == "negative")
    assert negative.passed and not negative.effect_observed


def test_the_allowlist_of_the_route_field_fixes_it_and_is_proven(account_app, tmp_path):
    root, finding, engine, result = account_app
    proposal = FixEngine().propose(root, finding, result)
    assert isinstance(proposal, FixProposal), proposal
    assert proposal.operator == OPERATOR
    assert 'if name in ("username",)' in proposal.diff
    work = tmp_path / "work"
    work.mkdir()
    proof = prove_fix(root, finding, result, proposal, EngineExploitRunner(engine), TestsRunner(), work_dir=work)
    assert proof.outcome == "proven", "%s: %s" % (proof.outcome, proof.reason)
    assert [s.name for s in proof.steps] == list(PROOF_SANDWICH_STEPS) and all(s.passed for s in proof.steps)
