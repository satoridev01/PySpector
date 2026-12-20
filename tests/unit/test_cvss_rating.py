"""PySpector's own CVSS 4.0 rating of a verified finding (``pyspector.cvss_rating``): the Base vector follows from
what the verification proved, and the severity is the one CVSS derives from that vector (what Satori validates an
advisory against)."""
from __future__ import annotations

import pytest
from cvss import CVSS4

from pyspector.cvss_rating import BASE_METRICS, CLASSES, rate, score, severity_line


def verified(family, **exploitation):
    plan = {"oracle": exploitation.pop("oracle", "response-contains")}
    return {"family": family, "exploitation": {"outcome": "verified", "plan": plan, **exploitation}}


def metrics(vector):
    return dict(part.split(":") for part in vector.split("/")[1:])


def test_code_execution_reached_without_signing_in_is_critical_and_compromises_the_application():
    rating = rate(verified("command-injection"))
    assert metrics(rating.vector) == {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "H", "VI": "H",
                                      "VA": "H", "SC": "N", "SI": "N", "SA": "N"}
    assert rating.severity == "Critical" and "without signing in" in rating.rationale


def test_an_exploit_that_needed_the_signed_in_user_requires_low_privileges():
    anyone = rate(verified("command-injection"))
    signed_in = rate(verified("command-injection", authenticated=True))
    assert metrics(signed_in.vector)["PR"] == "L" and signed_in.score < anyone.score
    assert "signed-in ordinary user" in signed_in.rationale


@pytest.mark.parametrize("family", ["xss", "open-redirect"])
def test_a_payload_acting_in_the_victims_browser_needs_the_victim_and_impacts_the_victims_side(family):
    m = metrics(rate(verified(family)).vector)
    assert m["UI"] == "A" and (m["VC"], m["VI"], m["VA"]) == ("N", "N", "N") and (m["SC"], m["SI"]) == ("L", "L")


def test_what_the_proof_showed_narrows_the_impact_of_the_class():
    read = metrics(rate(verified("path-traversal", oracle="distinctive-system")).vector)      # a system file read
    write = metrics(rate(verified("path-traversal", oracle="canary-file")).vector)            # a file written
    assert (read["VC"], read["VI"]) == ("H", "N") and (write["VC"], write["VI"]) == ("N", "H")


def test_a_file_operation_proven_by_reading_a_system_file_is_rated_as_a_read():
    """A route that hands its path to ``read_bytes`` is a file operation; its proof returned ``/etc/passwd``."""
    read = rate(verified("file-operation", oracle="distinctive-system"))
    written = metrics(rate(verified("file-operation", oracle="canary-file")).vector)
    m = metrics(read.vector)
    assert (m["VC"], m["VI"], m["VA"]) == ("H", "N", "N") and "reads attacker-chosen files" in read.rationale
    assert (written["VC"], written["VI"], written["VA"]) == ("N", "H", "H")


def test_only_a_verified_finding_is_rated():
    assert rate({"family": "ssrf", "exploitation": {"outcome": "not-reproduced"}}) is None
    assert rate({"family": "ssrf"}) is None


@pytest.mark.parametrize("family", list(CLASSES) + ["a-class-without-an-impact-of-its-own"])
def test_every_class_gets_a_complete_base_vector_whose_severity_is_the_one_cvss_derives(family):
    rating = rate(verified(family))
    assert tuple(metrics(rating.vector)) == BASE_METRICS
    computed = CVSS4(rating.vector)
    assert rating.severity == computed.severity and rating.score == float(computed.base_score)


@pytest.mark.parametrize("family", list(CLASSES) + ["a-class-without-an-impact-of-its-own"])
def test_a_tool_of_a_stdio_mcp_server_is_reached_locally_and_rated_at_most_medium(family):
    rating = rate(verified(family, mcp={"server": "mcp", "tool": "ping", "transport": "stdio"}))
    m = metrics(rating.vector)
    assert (m["AV"], m["AT"], m["PR"], m["UI"]) == ("L", "P", "L", "A")
    assert rating.severity in ("Medium", "Low") and rating.severity == CVSS4(rating.vector).severity
    assert "stdio MCP server" in rating.rationale


def test_a_tool_served_over_streamable_http_is_reached_over_the_network():
    http = rate(verified("command-injection", mcp={"server": "mcp", "tool": "ping", "transport": "streamable-http"}))
    assert metrics(http.vector)["AV"] == "N" and http.severity == "Critical"


def test_an_incomplete_or_other_version_vector_has_no_score():
    assert score("CVSS:4.0/AV:N/AC:L") is None
    assert score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") is None
    assert score("") is None


def test_the_severity_line_states_the_score_the_severity_the_vector_and_why():
    rating = rate(verified("ssrf"))
    line = severity_line(rating)
    assert line.startswith("**Severity:** %.1f %s (CVSS 4.0 `%s`): " % (rating.score, rating.severity, rating.vector))
    assert rating.rationale in line
