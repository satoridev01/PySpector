"""The ``zipslip`` family verifier: the traversal member that lands in the canary directory, the archives it
builds, and its oracle (the canary file exists AND the audit hook saw it opened inside the extraction call)."""
from __future__ import annotations

import base64
import io
import os
import tarfile
import zipfile
from types import SimpleNamespace

import pytest

from pyspector.verify.families.base import EvalContext
from pyspector.verify.families.zipslip import VERIFIER, archive_formats, build_archive, escape_name
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.sandbox.base import HttpResult


def test_the_member_name_lands_in_the_canary_directory_from_any_extraction_directory(tmp_path):
    canary = tmp_path / "canary"
    canary.mkdir()
    name = escape_name(str(canary), "pysTOKEN")
    for dest in (tmp_path / "a", tmp_path / "a" / "b" / "c"):
        assert os.path.normpath(os.path.join(str(dest), name)) == str(canary / "pysTOKEN_zs")


@pytest.mark.parametrize("fmt", ["tar", "zip"])
def test_the_archives_hold_one_member_with_that_name(fmt):
    data = build_archive(fmt, "../../x/pysTOKEN_zs", b"pyspector pysTOKEN")
    if fmt == "tar":
        names = tarfile.open(fileobj=io.BytesIO(data)).getnames()
    else:
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
    assert names == ["../../x/pysTOKEN_zs"]


def test_the_format_follows_what_the_code_opens():
    assert archive_formats("import tarfile\nwith tarfile.open(fileobj=f) as tf:\n    tf.extractall(d)\n", 3) == ["tar"]
    assert archive_formats("from zipfile import ZipFile\nZipFile(f).extractall(d)\n", 2) == ["zip"]
    assert archive_formats("archive.extractall(d)\n", 1) == ["tar", "zip"]


def evaluate(events, exists, control=False):
    params = {"tokens": ["pysEXPLOIT", "pysCONTROL"], "target_path": "/c/pysEXPLOIT_zs", "format": "tar",
              "controls": {"negative": {"tokens": ["pysCONTROL"], "target_path": "/c/pysCONTROL_zs"}}}
    plan = ExploitPlan(plan_id="p", finding_id="f", family="zip-slip", verifier="zipslip", framework="flask",
                       sink=SinkTarget(sink_id="sink1", file="app.py", line=9, call="tf.extractall"),
                       request=RequestSpec(), oracle=OracleSpec(kind="archive-escape", params=params))
    run = SimpleNamespace(file_exists=lambda path: path in exists)
    spec = ControlSpec(name="negative", kind="negative", request=RequestSpec()) if control else None
    return VERIFIER.evaluate(EvalContext(plan=plan, responses=[HttpResult(status=200)], run=run, control=spec,
                                         events=events))


def opened(token, sink="sink1"):
    return {"kind": "audit", "event": "open", "in_sink": sink, "canaries": [token]}


def test_a_member_written_outside_inside_the_extraction_call_is_the_effect():
    assert evaluate([opened("pysEXPLOIT")], {"/c/pysEXPLOIT_zs"}).effect_observed


def test_a_file_without_the_write_inside_the_call_or_a_write_without_the_file_is_not():
    assert not evaluate([opened("pysEXPLOIT", sink=None)], {"/c/pysEXPLOIT_zs"}).effect_observed
    assert not evaluate([opened("pysEXPLOIT")], set()).effect_observed
    assert not evaluate([opened("pysCONTROL")], set(), control=True).effect_observed
    assert evaluate([opened("pysCONTROL")], {"/c/pysCONTROL_zs"}, control=True).effect_observed


def test_a_replay_rebuilds_the_archives_with_the_rebound_token_and_directory():
    plan = ExploitPlan(plan_id="p", finding_id="f", family="zip-slip", verifier="zipslip", framework="flask",
                       sink=SinkTarget(sink_id="s", file="app.py", line=1, call="tf.extractall"),
                       request=RequestSpec(), oracle=OracleSpec(kind="archive-escape", params={
                           "tokens": ["pysOLD1", "pysOLD2"], "format": "tar", "canary_dir": "/old/canary"}))
    mapping = {"pysOLD1": "pysNEW1", "pysOLD2": "pysNEW2", "/old/canary": "/new/canary"}
    pairs = VERIFIER.rebind_payloads(plan, lambda s: mapping.get(s, s))
    assert len(pairs) == 2
    names = tarfile.open(fileobj=io.BytesIO(base64.b64decode(pairs[0][1]))).getnames()
    assert names == [escape_name("/new/canary", "pysNEW1")]
