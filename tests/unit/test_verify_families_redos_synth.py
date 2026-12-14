"""The attack strings of the ``redos`` verifier: which patterns can backtrack catastrophically, and measured inputs
whose matching time grows faster than their length, with a same-length control decided at once."""
from __future__ import annotations

import pytest

from pyspector.verify.families import _redos as R


@pytest.mark.parametrize("pattern", [
    r"^(a+)+$",                                   # nested quantifier
    r"^(\w+\s?)*$",                               # repeated group with an inner repeat
    r"^([a-zA-Z0-9_.-]+)*@example\.com$",         # the e-mail shape
    r"(\d+)+x",
    r"(.*,)*;",
    r"^(a|aa)+$",                                 # overlapping alternation under a repeat
    r"\d+\d+x",                                   # two adjacent unbounded repeats
])
def test_patterns_that_can_backtrack_catastrophically_are_suspicious(pattern):
    assert R.suspicious(pattern)


@pytest.mark.parametrize("pattern", [r"^\d+$", r"^[a-z]+@[a-z]+\.com$", r"^\w{1,8}-\d{4}$", r"[unclosed", ""])
def test_linear_and_invalid_patterns_are_not(pattern):
    assert not R.suspicious(pattern)


def test_the_literal_prefix_of_an_anchored_pattern_leads_the_candidates():
    first = R.candidates(r"^user:(\w+)*!$", 0, "match")[0]
    assert first[0] == "user:"


@pytest.mark.parametrize("pattern, method", [(r"^(a+)+$", "match"), (r"^user:(\w+)*!$", "match"),
                                             (r"(.*,)*;", "search")])
def test_a_calibrated_attack_grows_super_linearly_and_its_control_does_not(pattern, method):
    attack = R.calibrate(pattern, 0, method, target_s=0.3, budget_s=30)
    assert attack is not None
    assert attack.seconds >= 0.3 and attack.control_seconds <= 0.05
    assert len(attack.control) == len(attack.payload) and attack.growth >= 3
    assert attack.payload.startswith(attack.prefix) and len(attack.payload) < 200


def test_a_pattern_without_a_dangerous_shape_is_never_calibrated():
    assert R.calibrate(r"^[a-z]+@[a-z]+\.com$", 0, "match", target_s=0.3, budget_s=5) is None


def test_an_unknown_method_is_refused():
    assert R.calibrate(r"^(a+)+$", 0, "compile", target_s=0.3, budget_s=5) is None
