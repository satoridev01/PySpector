"""End-to-end (Docker): command injection over a Socket.IO event through the real scanner, ``VerificationEngine`` with
the Flask adapter and the Docker sandbox (which installs the fixture's Flask-SocketIO).

The handler of the ``ping`` event runs the host it receives in a shell: the scanner reports it with the source kind
``socket-event``, the adapter resolves it to the event's route, and the oracle container emits the event over Engine.IO
long-polling.  The command family's canary file judges the effect as it does for an HTTP request.  Skips cleanly
without Docker; the scan passes absolute paths, as the online pipeline does.
"""
from __future__ import annotations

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
def socket_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "socketio_command")
    sink = line_of(root, "app.py", "# sink")
    found = [d for d in scan_absolute(root) if d.family == "command-injection" and d.line_number == sink]
    assert found and found[0].classification == "causal", found
    assert found[0].source.kind == "socket-event" and found[0].source.name == "host"
    options = VerifyOptions(runtime="docker", install_deps=True, oracle_wait_s=1.5, max_attempts=4,
                            limits=ResourceLimits(build_timeout_s=900, start_timeout_s=180, request_timeout_s=20))
    return found[0], VerificationEngine(root, options).verify([found[0]])[found[0].finding_id]


def test_a_command_injected_through_a_socketio_event_is_verified(socket_app):
    _finding, result = socket_app
    assert_verified(result, "command")
    assert result.oracle.kind == "canary-file"
    request = result.plan.request
    assert request.method == "SOCKETIO" and request.socketio["event"] == "ping" and "host" in request.json
    assert result.reproduction.curl[0].startswith("sid=$(curl")
    legit = next(c for c in result.controls if c.kind == "legitimate")
    assert legit.passed and legit.status == 200            # the handler acknowledged the benign event
