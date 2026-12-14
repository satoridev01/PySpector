"""End-to-end (Docker): forged JWT findings through ``VerificationEngine`` + the real Flask adapter + the Docker sandbox
(which installs the fixture's PyJWT; skips cleanly without Docker).

A bearer token decoded with ``options={"verify_signature": False}`` must be ``verified``: a token signed with a random
key decodes into the forged claims, which the probe sees the decode call return.  The same route decoding with the
app's key never verifies.  The scan passes absolute file paths, as the online pipeline does, so the regex rule JWT001
gets the request source the taint pass observes at the decode call.
"""
from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("flask")

from pyspector.verify.engine import VerificationEngine  # noqa: E402
from pyspector.verify.options import VerifyOptions  # noqa: E402
from pyspector.verify.sandbox.limits import ResourceLimits  # noqa: E402
from pyspector.verify.sandbox.network import DockerCLI, docker_available  # noqa: E402
from test_e2e_families_path import assert_verified, copy_fixture, line_of, scan_absolute  # noqa: E402


def _docker_ok() -> bool:
    try:
        return docker_available(DockerCLI())
    except Exception:  # pragma: no cover - any CLI trouble means "no docker"
        return False


pytestmark = pytest.mark.skipif(not _docker_ok(), reason="Docker daemon not available")


@pytest.fixture(scope="module")
def jwt_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "jwt_unverified")
    ds = scan_absolute(root)
    me = line_of(root, "app.py", "# sink: me")
    found = [d for d in ds if d.rule_id == "JWT001" and d.line_number == me]
    assert found and found[0].classification == "causal", [(d.rule_id, d.line_number, d.classification) for d in ds]
    options = VerifyOptions(runtime="docker", install_deps=True, oracle_wait_s=1.5, max_attempts=4,
                            limits=ResourceLimits(build_timeout_s=900, start_timeout_s=180, request_timeout_s=20))
    return root, found[0], VerificationEngine(root, options).verify([found[0]])


def test_a_bearer_token_decoded_without_its_signature_is_verified(jwt_app):
    _root, finding, results = jwt_app
    r = results[finding.finding_id]
    assert_verified(r, "jwt")
    assert r.oracle.kind == "forged-claims"
    assert r.plan.request.headers["Authorization"].startswith("Bearer ")
