"""The release tag of our branch (``scripts/release/version.py``): PySpector's release tag for the version its code
defines, with ``-satori`` appended, never a number typed by hand."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("release_version", REPO / "scripts" / "release" / "version.py")
version = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(version)  # type: ignore[union-attr]

#: PySpector's release tags and ours, as the repositories hold them
PYSPECTOR_TAGS = ["v0.2.2-beta", "v0.2.1-beta", "v0.2.0-beta", "v0.1.9-beta"]
OUR_OLD_TAGS = ["satori-v0.1.0", "satori-v0.1.1"]


def test_the_version_is_the_one_pyspectors_code_defines():
    cargo = (REPO / "src" / "pyspector" / "_rust_core" / "Cargo.toml").read_text(encoding="utf-8")
    assert 'version = "%s"' % version.code_version(REPO) in cargo


def test_our_tag_is_pyspectors_release_tag_with_satori_appended():
    assert version.pyspector_tag("0.2.2", PYSPECTOR_TAGS) == "v0.2.2-beta"
    assert version.next_tag("0.2.2", PYSPECTOR_TAGS, OUR_OLD_TAGS) == "v0.2.2-beta-satori"
    # a later release of ours on the same PySpector version
    assert version.next_tag("0.2.2", PYSPECTOR_TAGS, OUR_OLD_TAGS + ["v0.2.2-beta-satori"]) == "v0.2.2-beta-satori.2"
    assert version.next_tag("0.2.2", PYSPECTOR_TAGS, ["v0.2.2-beta-satori", "v0.2.2-beta-satori.2"]) \
        == "v0.2.2-beta-satori.3"


def test_a_tag_is_accepted_only_for_the_version_the_code_defines():
    for tag in ("v0.2.2-beta-satori", "v0.2.2-beta-satori.2"):
        assert version.check_tag(tag, "0.2.2", PYSPECTOR_TAGS), tag
    for tag in ("v0.2.1-beta-satori", "v0.2.2-beta", "satori-v0.1.1", "v0.2.2-satori", ""):
        assert not version.check_tag(tag, "0.2.2", PYSPECTOR_TAGS), tag


def test_no_release_before_pyspector_releases_the_version():
    with pytest.raises(version.VersionError):
        version.pyspector_tag("0.2.3", PYSPECTOR_TAGS)
