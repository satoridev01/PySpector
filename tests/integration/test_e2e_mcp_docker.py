"""End-to-end (Docker): a command injection in an MCP tool, from the real scanner through ``VerificationEngine``, the
MCP adapter and the Docker sandbox (which installs the fixture's MCP SDK; skips cleanly without Docker).

The tool's argument is the source (``mcp``), and the finding is causal with its MCP entry.  The server the project
serves over Streamable HTTP is started by its own ``__main__`` program and called as a client does: ``initialize``
(its session id carried), ``notifications/initialized``, ``tools/list`` for the schema, ``tools/call`` with the
payload; the canary file the shell wrote, with a clean negative control, is the proof.  The same server speaking only
stdio is started behind the bridge, and its finding is rated with a local attack vector (at most Medium).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pyspector.satori_format import jsspector_findings  # noqa: E402
from pyspector.verify.engine import VerificationEngine  # noqa: E402
from pyspector.verify.options import VerifyOptions  # noqa: E402
from pyspector.verify.sandbox.limits import ResourceLimits  # noqa: E402
from pyspector.verify.sandbox.network import DockerCLI, docker_available  # noqa: E402
from test_e2e_families_path import assert_verified, line_of, scan_absolute  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "mcp"


def _docker_ok() -> bool:
    try:
        return docker_available(DockerCLI())
    except Exception:  # pragma: no cover - any CLI trouble means "no docker"
        return False


pytestmark = pytest.mark.skipif(not _docker_ok(), reason="Docker daemon not available")


def verify(tmp_path_factory, name: str):
    import shutil

    root = tmp_path_factory.mktemp("e2e_" + name) / "proj"
    shutil.copytree(FIXTURES / name, root)
    line = line_of(root, "server.py", "# sink: wc")
    found = [d for d in scan_absolute(root) if d.family == "command-injection" and d.line_number == line]
    assert found and found[0].classification == "causal", [(d.rule_id, d.line_number, d.classification)
                                                           for d in scan_absolute(root)]
    finding = found[0]
    options = VerifyOptions(runtime="docker", install_deps=True, oracle_wait_s=1.5, max_attempts=4,
                            limits=ResourceLimits(build_timeout_s=900, start_timeout_s=180, request_timeout_s=20))
    return finding, VerificationEngine(root, options).verify([finding])[finding.finding_id]


def report_issue(finding, result):
    issue = {"rule_id": finding.rule_id, "family": finding.family, "file_path": finding.file_path,
             "line_number": finding.line_number, "severity": finding.severity, "description": finding.description,
             "entry": finding.entry.to_dict(), "sink": finding.sink.to_dict()}
    issue.update(result.to_report_fields("http://app:8000"))
    return issue


@pytest.fixture(scope="module")
def http_server(tmp_path_factory):
    return verify(tmp_path_factory, "cmd_http")


@pytest.fixture(scope="module")
def stdio_server(tmp_path_factory):
    return verify(tmp_path_factory, "cmd_stdio")


def test_the_argument_of_a_tool_served_over_streamable_http_is_verified(http_server):
    finding, result = http_server
    assert finding.source.kind == "mcp" and finding.source.name == "name"
    assert finding.entry.mcp.to_dict() == {"server": "mcp", "name": "notes", "tool": "count_lines", "api": "fastmcp"}
    assert_verified(result, "command")
    assert result.framework == "mcp" and result.oracle.kind == "canary-file"
    initialize, initialized = result.plan.setup
    assert json.loads(initialize.body)["method"] == "initialize"
    assert json.loads(initialized.body)["method"] == "notifications/initialized"
    call = result.plan.request.json
    assert call["method"] == "tools/call" and call["params"]["name"] == "count_lines"
    assert result.plan.request.headers.get("Mcp-Session-Id")           # the session the server issued
    assert not any(a.authenticated for a in result.attempts)          # a session id is no sign-in
    fields = result.to_report_fields("http://app:8000")
    assert fields["exploitation"]["mcp"] == {"server": "mcp", "tool": "count_lines", "transport": "streamable-http"}
    assert "tools/call" in fields["poc"]["command"] and "Mcp-Session-Id: $sid" in fields["poc"]["command"]
    (published,) = jsspector_findings({"issues": [report_issue(finding, result)]})
    assert published["title"] == "OS command injection in MCP tool `count_lines` of server `notes`"
    assert "/AV:N/" in published["cvss_vector"] and published["severity"] == "critical"


def test_the_argument_of_a_tool_of_a_stdio_server_is_verified_through_the_bridge(stdio_server):
    finding, result = stdio_server
    assert_verified(result, "command")
    fields = result.to_report_fields("http://app:8000")
    assert fields["exploitation"]["mcp"]["transport"] == "stdio"
    assert "StdioServerParameters" in fields["poc"]["command"]
    (published,) = jsspector_findings({"issues": [report_issue(finding, result)]})
    assert published["title"].endswith("(stdio)")
    assert "/AV:L/" in published["cvss_vector"] and published["severity"] == "medium"
