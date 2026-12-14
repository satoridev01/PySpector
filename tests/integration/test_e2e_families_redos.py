"""End-to-end: ReDoS findings through ``VerificationEngine`` + the real Flask adapter + a real ``LocalSandbox``.

A request value matched by a pattern that backtracks catastrophically (a module-level compiled e-mail check, a
nested quantifier in ``re.search``) must be ``verified`` with the delay bound to the regex call and a same-length
control answered at once; a linear pattern on the same input is refused before any app is started.
"""
from __future__ import annotations

import pytest

pytest.importorskip("flask")

from test_e2e_families_path import (  # noqa: E402
    assert_not_verified,
    assert_verified,
    copy_fixture,
    pick_any,
    scan_absolute,
    verify,
    _disposable,  # noqa: F401  (autouse fixture)
)


@pytest.fixture(scope="module")
def redos_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "redos_validate")
    ds = scan_absolute(root)
    picked = {key: pick_any(ds, root, "# sink: " + key, ("REDOS001", "REGEX870")) for key in ("check", "search", "safe")}
    return root, picked, verify(root, list(picked.values()))


def test_a_compiled_pattern_that_backtracks_on_the_query_value_is_verified(redos_app):
    _root, picked, results = redos_app
    r = results[picked["check"].finding_id]
    assert_verified(r, "redos")
    assert r.oracle.kind == "backtracking-time" and r.oracle.data["elapsed_s"] >= 1.0
    negative = next(c for c in r.controls if c.kind == "negative")
    assert negative.passed and not negative.effect_observed


def test_a_nested_quantifier_in_re_search_on_a_form_value_is_verified(redos_app):
    _root, picked, results = redos_app
    assert_verified(results[picked["search"].finding_id], "redos")


def test_a_linear_pattern_is_refused_before_the_app_starts(redos_app):
    _root, picked, results = redos_app
    r = results[picked["safe"].finding_id]
    assert_not_verified(r)
    assert "cannot backtrack" in (r.reason or "")
