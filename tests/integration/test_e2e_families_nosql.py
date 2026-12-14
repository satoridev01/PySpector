"""End-to-end (Docker): NoSQL operator injection through ``VerificationEngine`` + the real Flask adapter + the Docker
sandbox with its MongoDB service (skips cleanly without Docker).

A login that puts JSON values into a ``find_one`` filter as they are must be ``verified``: the field sent as
``{"$ne": token}`` reaches the collection call as an operator, while the same field as a plain string does not.  The
same login converting the values with ``str()`` never verifies.
"""
from __future__ import annotations

import pytest

pytest.importorskip("flask")

from pyspector.verify.engine import VerificationEngine  # noqa: E402
from pyspector.verify.options import VerifyOptions  # noqa: E402
from pyspector.verify.sandbox.limits import ResourceLimits  # noqa: E402
from pyspector.verify.sandbox.network import DockerCLI, docker_available  # noqa: E402
from test_e2e_families_path import assert_not_verified, assert_verified, copy_fixture, pick, scan  # noqa: E402


def _docker_ok() -> bool:
    try:
        return docker_available(DockerCLI())
    except Exception:  # pragma: no cover - any CLI trouble means "no docker"
        return False


pytestmark = pytest.mark.skipif(not _docker_ok(), reason="Docker daemon not available")


@pytest.fixture(scope="module")
def login_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "nosql_login")
    ds = scan(root)
    picked = {key: pick(ds, root, "# sink: " + key, "NOSQL001") for key in ("login", "safe")}
    options = VerifyOptions(runtime="docker", install_deps=True, oracle_wait_s=1.5, max_attempts=4,
                            limits=ResourceLimits(build_timeout_s=900, start_timeout_s=180, request_timeout_s=20))
    return root, picked, VerificationEngine(root, options).verify(list(picked.values()))


def test_a_json_value_reaching_find_one_as_an_operator_is_verified(login_app):
    _root, picked, results = login_app
    r = results[picked["login"].finding_id]
    assert_verified(r, "nosql")
    assert r.oracle.kind == "query-operator" and r.plan.request.json["username"] == {
        "$ne": r.plan.oracle.params["tokens"][0]} or r.plan.request.json["password"] == {
        "$ne": r.plan.oracle.params["tokens"][0]}


def test_values_converted_to_strings_never_reach_the_filter_as_operators(login_app):
    _root, picked, results = login_app
    assert_not_verified(results[picked["safe"].finding_id])
