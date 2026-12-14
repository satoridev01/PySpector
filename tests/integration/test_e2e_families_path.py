"""End-to-end: path-traversal findings through ``VerificationEngine`` + the real Flask adapter + a real
``LocalSandbox`` (instrumented app on loopback, per-run canary directory).

Vulnerable fixtures must be ``verified`` with the sink bound to the request and passing controls; every safe
variant and every false-verification trap (error pages echoing the payload, handlers that never reach the
planned sink, sanitised paths that still carry the payload text, reads that never reveal the file) must NOT be.

Also home of the small harness shared by the ``fileops`` / ``dynamic_import`` end-to-end modules: fixture
copying (the scanner skips ``tests/fixtures``), the real scanner (``run_scan`` + ``descriptors_from_issues``),
an AST-based descriptor builder for sinks the scanner has no taint rule for, and engine construction.
"""
from __future__ import annotations

import ast
import json
import shutil
import urllib.parse
import warnings
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

pytest.importorskip("flask")

from pyspector.findings import enrich
from pyspector.findings.model import (
    ArgumentInfo,
    EntryContext,
    FindingDescriptor,
    InputSpec,
    Location,
    RouteContext,
    SinkInfo,
    SourceInfo,
)
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.options import VerifyOptions
from pyspector.verify.sandbox.limits import ResourceLimits

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


# --------------------------------------------------------------------------------------------
# shared harness
# --------------------------------------------------------------------------------------------

def copy_fixture(tmp_path_factory, name: str) -> Path:
    """A private copy of the fixture app (outside ``tests/fixtures``, which the scanner excludes)."""
    root = tmp_path_factory.mktemp("e2e_" + name) / "proj"
    shutil.copytree(FIXTURES / name, root)
    return root


def scan(root: Path) -> List[FindingDescriptor]:
    """Descriptors from the REAL scanner over every ``.py`` file of ``root``."""
    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules

    files = []
    for path in sorted(root.rglob("*.py")):
        code = path.read_text(encoding="utf-8")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
        files.append({"file_path": str(path.relative_to(root)), "content": code, "ast_json": ast_json})
    issues = list(run_scan(str(root), get_default_rules(), {"exclude": []}, files))
    return enrich.descriptors_from_issues(issues, str(root))


def scan_absolute(root: Path) -> List[FindingDescriptor]:
    """Descriptors from the REAL scanner given absolute file paths, as the online pipeline runs it: a rule finding and
    a taint finding of one CWE on one line then deduplicate as they do in production."""
    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules

    files = []
    for path in sorted(root.rglob("*.py")):
        code = path.read_text(encoding="utf-8")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
        files.append({"file_path": str(path.resolve()), "content": code, "ast_json": ast_json})
    issues = list(run_scan(str(root.resolve()), get_default_rules(), {"exclude": []}, files))
    return enrich.descriptors_from_issues(issues, str(root.resolve()))


def pick_any(descriptors: List[FindingDescriptor], root: Path, marker: str, rules, rel: str = "app.py"
             ) -> FindingDescriptor:
    """The causal descriptor of any of ``rules`` on the line containing ``marker`` (whichever deduplication kept)."""
    line = line_of(root, rel, marker)
    found = [d for d in descriptors if d.file_path in (rel, str((root / rel).resolve())) and d.line_number == line
             and d.rule_id in rules and d.classification == "causal"]
    assert found, "scanner produced no causal %s finding at %s:%d (%s): %s" % (
        "/".join(rules), rel, line, marker, [(d.rule_id, d.line_number, d.classification) for d in descriptors])
    return found[0]


def line_of(root: Path, rel: str, marker: str) -> int:
    for i, text in enumerate((root / rel).read_text(encoding="utf-8").split("\n"), 1):
        if marker in text:
            return i
    raise AssertionError("marker %r not found in %s" % (marker, rel))


def pick(descriptors: List[FindingDescriptor], root: Path, marker: str, rule: Optional[str] = None,
         rel: str = "app.py") -> FindingDescriptor:
    """The scanner descriptor whose line contains ``marker``."""
    line = line_of(root, rel, marker)
    found = [d for d in descriptors if d.file_path == rel and d.line_number == line
             and (rule is None or d.rule_id == rule) and d.classification == "causal"]
    assert found, "scanner produced no causal finding at %s:%d (%s)" % (rel, line, marker)
    return found[0]


def _source_expression(text: str, param: str) -> str:
    """The ``request.args...`` expression reading ``param`` exactly as written in the source."""
    import re
    m = re.search(r"request\.args(?:\.get\(|\[)\s*[\"']%s[\"'][^)\]]*[)\]]" % re.escape(param), text)
    return m.group(0) if m else "request.args.get('%s')" % param


def ast_descriptor(root: Path, marker: str, call: str, *, route: str, family: str, verifier: str, rule: str,
                   param: str = "name", index: Optional[int] = 0, receiver: bool = False,
                   keyword: Optional[str] = None, flow: str = "join", rel: str = "app.py",
                   ident: str = "0") -> FindingDescriptor:
    """A descriptor built from the AST (no scanner): the call named ``call`` on the line containing
    ``marker``; the source is the query parameter ``param``."""
    text = (root / rel).read_text(encoding="utf-8")
    line = line_of(root, rel, marker)
    last = call.rsplit(".", 1)[-1]
    node = None
    for n in ast.walk(ast.parse(text)):
        if isinstance(n, ast.Call) and n.lineno == line:
            f = n.func
            name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
            if name == last and (node is None or n.col_offset < node.col_offset):
                node = n
    assert node is not None, "call %r not found on line %d" % (call, line)
    loc = Location(file=rel, line=line, col=node.col_offset, end_line=node.end_lineno, end_col=node.end_col_offset)
    return FindingDescriptor(
        finding_id="pys1-%016x" % (abs(hash((rel, line, call, ident))) % (1 << 64)), fingerprint="f" * 40,
        rule_id=rule, family=family, sink_family="filesystem-path", classification="causal",
        sink=SinkInfo(call=call, location=loc,
                      argument=ArgumentInfo(index=None if receiver else index, keyword=keyword, receiver=receiver)),
        verifier=verifier, file_path=rel, line_number=line, code=text.split("\n")[line - 1].strip(),
        flow_shape=flow, request_encoding="query",
        source=SourceInfo(expression=_source_expression(text, param), kind="http-query", name=param),
        required_inputs=[InputSpec(name=param, location="query", role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=["GET"])),
    )


def make_engine(root: Path, **kw: Any) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, oracle_wait_s=0.7,
                            max_attempts=kw.pop("max_attempts", 6),
                            limits=ResourceLimits(build_timeout_s=60, start_timeout_s=30, request_timeout_s=10),
                            **kw)
    return VerificationEngine(root, options)


def verify(root: Path, descriptors: List[FindingDescriptor], **kw: Any) -> Dict[str, Any]:
    return make_engine(root, **kw).verify(descriptors)


def assert_verified(result, verifier: str) -> None:
    assert result.outcome == "verified", "%s: %s" % (result.outcome, result.reason)
    assert result.is_verified() and not result.proof_errors()
    so = result.sink_observation
    assert so is not None and so.matched_planned_sink and so.carries_canary
    assert any(c.kind == "negative" and c.passed and not c.effect_observed for c in result.controls)
    assert any(c.kind == "legitimate" and c.passed for c in result.controls)
    assert result.reproduction is not None and result.reproduction.requests
    assert result.plan is not None and result.plan.verifier == verifier
    assert result.oracle is not None and result.oracle.observed


def assert_not_verified(result) -> None:
    assert result.outcome != "verified", "false verification: %s" % (result.oracle and result.oracle.detail)
    assert not result.is_verified()


@pytest.fixture(autouse=True)
def _disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


# --------------------------------------------------------------------------------------------
# vulnerable fixtures
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def read_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "path_vuln_read")
    ds = scan(root)
    picked = [pick(ds, root, "# sink: join", "OPEN1149"),
              pick(ds, root, "# sink: concat", "OPEN1149")]
    return root, picked, verify(root, picked)


def test_open_join_and_concat_suffix_are_verified(read_app):
    root, picked, results = read_app
    join, concat = (results[d.finding_id] for d in picked)
    assert_verified(join, "path")
    assert join.plan.shape["payload"] == "absolute"                       # joined root: an absolute value wins
    assert_verified(concat, "path")
    assert concat.plan.shape["payload"] == "traversal"                    # concatenated prefix: ../ hops
    assert concat.plan.oracle.params["target_path"].endswith(".txt")       # the literal suffix was honoured
    assert join.oracle.kind == "response-contains"


def test_verified_reproduction_is_bounded_to_the_canary_dir(read_app):
    _root, picked, results = read_app
    r = results[picked[0].finding_id]
    curl = " ".join(r.reproduction.curl)
    assert urllib.parse.quote(r.plan.oracle.params["canary_dir"], safe="") in curl      # the value names the canary dir
    assert curl.count("http://127.0.0.1") == 3 and "http://" not in curl.replace("http://127.0.0.1", "")


@pytest.fixture(scope="module")
def filter_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "path_vuln_read")
    picked = {
        "filtered": ast_descriptor(root, "# sink: filtered", "open", route="/filtered", family="path-traversal",
                                   verifier="path", rule="OPEN1149", flow="concat", ident="f"),
        "decoded": ast_descriptor(root, "# sink: decoded", "open", route="/decoded", family="path-traversal",
                                  verifier="path", rule="OPEN1149", flow="concat", ident="d"),
    }
    return root, picked, verify(root, list(picked.values()))


def test_naive_dotdot_filter_is_defeated_by_the_nested_shape(filter_app):
    _root, picked, results = filter_app
    r = results[picked["filtered"].finding_id]
    assert_verified(r, "path")
    assert r.plan.shape["payload"] == "nested"
    assert r.attempts[0].strategy.endswith("nested")             # the filter hint put it first


def test_recursive_filter_with_a_later_decode_is_defeated_by_the_percent_shape(filter_app):
    _root, picked, results = filter_app
    r = results[picked["decoded"].finding_id]
    assert_verified(r, "path")
    assert r.plan.shape["payload"] == "percent"
    # the earlier shapes were tried and did not work: the proof is the shape that did
    assert [a.effect_observed for a in r.attempts][-1] is True
    assert not any(a.effect_observed for a in r.attempts[:-1])


@pytest.fixture(scope="module")
def pathlib_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "path_vuln_pathlib")
    ds = scan(root)
    picked = {
        "page": pick(ds, root, "# sink: pathlib", "PATH813"),
        "quiet": pick(ds, root, "# sink: quiet", "OPEN1149"),
        "download": ast_descriptor(root, "# sink: send_file", "send_file", route="/download",
                                   family="path-traversal", verifier="path", rule="OPEN1149", param="doc",
                                   flow="join"),
    }
    return root, picked, verify(root, list(picked.values()))


def test_pathlib_read_text_is_verified_through_the_fileops_verifier(pathlib_app):
    _root, picked, results = pathlib_app
    r = results[picked["page"].finding_id]
    assert_verified(r, "fileops")
    assert r.oracle.kind == "response-contains"


def test_send_file_is_verified(pathlib_app):
    _root, picked, results = pathlib_app
    assert_verified(results[picked["download"].finding_id], "path")


def test_read_that_never_reveals_the_file_is_not_verified(pathlib_app):
    """/quiet really opens the planted file but answers only "ok": a read is not provable without the
    content in the response, so nothing is claimed."""
    _root, picked, results = pathlib_app
    r = results[picked["quiet"].finding_id]
    assert_not_verified(r)
    assert any(a.sink_observed for a in r.attempts)             # the sink WAS reached, the effect was not shown


# --------------------------------------------------------------------------------------------
# safe variants and traps
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def confined_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "path_safe_confined")
    ds = scan(root)
    picked = {
        "listed": pick(ds, root, "# sink: allow-list", "OPEN1149"),
        "realpath": ast_descriptor(root, "# sink: realpath", "open", route="/read", family="path-traversal",
                                   verifier="path", rule="OPEN1149", flow="direct"),
        "serve": ast_descriptor(root, "send_from_directory(BASE, name)", "send_from_directory", route="/serve",
                                family="path-traversal", verifier="path", rule="OPEN1149", index=1, flow="direct"),
    }
    return root, picked, verify(root, list(picked.values()))


@pytest.mark.parametrize("key", ["listed", "realpath", "serve"])
def test_confined_variants_are_not_reproduced(confined_app, key):
    _root, picked, results = confined_app
    r = results[picked[key].finding_id]
    assert r.outcome == "not-reproduced", (r.outcome, r.reason)
    assert r.attempts and not any(a.effect_observed for a in r.attempts)


@pytest.fixture(scope="module")
def sanitized_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "path_safe_sanitized")
    ds = scan(root)
    picked = {
        "base": ast_descriptor(root, "# sink: basename", "open", route="/base",
                               family="path-traversal", verifier="path", rule="OPEN1149", flow="join"),
        "unreached": ast_descriptor(root, "# sink: unreached", "open", route="/unreached",
                       family="path-traversal", verifier="path", rule="OPEN1149", flow="join", ident="u"),
    }
    # /broken opens a CONSTANT path and then answers 500 echoing the requested name
    picked["broken"] = ast_descriptor(root, "# sink: constant", "open", route="/broken",
                                      family="path-traversal", verifier="path", rule="OPEN1149", flow="join",
                                      ident="b")
    return root, picked, verify(root, list(picked.values()))


def test_basename_sanitiser_carries_the_payload_text_but_is_not_verified(sanitized_app):
    """The sink argument still contains this run's path token (the file NAME survives basename()), but the
    path never resolves outside the root: no secret content, no verification."""
    _root, picked, results = sanitized_app
    r = results[picked["base"].finding_id]
    assert r.outcome == "not-reproduced"
    assert any(a.sink_observed for a in r.attempts) and not any(a.effect_observed for a in r.attempts)


def test_unreached_sink_is_not_verified(sanitized_app):
    _root, picked, results = sanitized_app
    r = results[picked["unreached"].finding_id]
    assert_not_verified(r)
    assert not any(a.sink_observed for a in r.attempts)


def test_error_page_echoing_the_payload_is_not_verified(sanitized_app):
    _root, picked, results = sanitized_app
    r = results[picked["broken"].finding_id]
    assert_not_verified(r)
    assert any(a.status == 500 for a in r.attempts)             # the app answered 500 with the payload echoed
    assert not any(a.effect_observed for a in r.attempts)
