"""End-to-end: archive-extraction findings through ``VerificationEngine`` + the real Flask adapter + a real
``LocalSandbox``.

An uploaded tar extracted with ``tarfile`` and no filter must be ``verified`` on Python 3.13 and earlier: its member
``../``-named into the canary directory is written there, inside the extraction call.  The same upload extracted with
``zipfile`` never verifies: ``zipfile`` drops ``..`` components.
"""
from __future__ import annotations

import sys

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
def upload_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "zipslip_upload")
    ds = scan_absolute(root)
    picked = {key: pick_any(ds, root, "# sink: " + key, ("ZIPSLIP002", "ZIPSLIP001")) for key in ("tar", "zip")}
    return root, picked, verify(root, list(picked.values()))


@pytest.mark.skipif(sys.version_info >= (3, 14), reason="tarfile's data filter refuses the member from Python 3.14")
def test_a_tar_extracted_without_a_filter_writes_outside_its_directory(upload_app):
    _root, picked, results = upload_app
    r = results[picked["tar"].finding_id]
    assert_verified_escape(r)
    assert r.plan.oracle.params["format"] == "tar"


def test_a_zip_extraction_never_writes_outside_its_directory(upload_app):
    _root, picked, results = upload_app
    assert_not_verified(results[picked["zip"].finding_id])


def assert_verified_escape(r):
    assert r.outcome == "verified", "%s: %s" % (r.outcome, r.reason)
    assert r.is_verified() and not r.proof_errors()
    assert r.oracle.kind == "archive-escape" and r.oracle.observed
    assert any(c.kind == "negative" and c.passed and not c.effect_observed for c in r.controls)
    assert r.sink_observation is not None and r.sink_observation.matched_planned_sink
