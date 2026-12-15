"""End-to-end proof of the ``canonical-root-confinement`` operator through the real pipeline pieces:

real scanner -> ``VerificationEngine`` (instrumented Flask app in the local sandbox, canary directory, oracle,
controls) -> ``FixEngine.propose`` -> ``prove_fix`` (six-step sandwich, the engine's ``replay`` as the
``ExploitRunner``, the project's own tests through ``TestsRunner``) -> ``FixResult`` ``proven``.

Also: a project whose own check legitimately reaches outside the directory (the fix blocks the exploit AND the
legitimate use: ``regressed``), the same legitimate use expressed as an extra control (``regressed``), and a
base directory chosen by the request (``no-safe-fix``).  Loopback only; the tree under test is never modified.
"""
from __future__ import annotations

import hashlib
import shutil
import textwrap
from pathlib import Path
from typing import Dict

import pytest

pytest.importorskip("flask")

from pyspector.fix.engine import FixEngine, FixProposal
from pyspector.fix.models import PROOF_SANDWICH_STEPS
from pyspector.fix.operators.base import NoSafeFix
from pyspector.fix.proof import prove_fix
from pyspector.fix.tests_runner import TestsRunner
from pyspector.verify.models import ControlSpec, RequestSpec
from pyspector.verify.pipeline import EngineExploitRunner
from test_e2e_families_path import (  # noqa: E402
    _disposable,  # noqa: F401  (autouse fixture)
    assert_verified,
    ast_descriptor,
    copy_fixture,
    make_engine,
    pick,
    scan,
    verify,
)

OPERATOR = "canonical-root-confinement"


def digests(root: Path) -> Dict[str, str]:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts
            and ".pyspector_cache" not in p.parts}


def prove(root: Path, descriptor, verification, work: Path, controls=None, engine=None, operator: str = OPERATOR,
          params=None):
    """propose + prove; returns ``(proposal, FixResult)`` and checks the user's tree was never touched.
    (Shared by the other ``test_e2e_fix_*`` modules: ``operator`` is the operator expected to be chosen.)"""
    before = digests(root)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == operator
    work.mkdir(parents=True, exist_ok=True)
    result = prove_fix(root, descriptor, verification, proposal, EngineExploitRunner(engine or make_engine(root)),
                       TestsRunner(), controls=controls, work_dir=work)
    assert digests(root) == before, "the proof must never modify the project tree"
    assert list(work.iterdir()) == [], "every temporary tree must be removed"
    return proposal, result


def assert_proven(result, proposal, operator: str = OPERATOR, diff_marker: str = "_confine_path",
                  benign_ok: tuple = (200, 400)) -> None:
    assert result.outcome == "proven", "%s: %s" % (result.outcome, result.reason)
    assert [s.name for s in result.steps] == list(PROOF_SANDWICH_STEPS) and all(s.passed for s in result.steps)
    assert result.is_proven() and result.proof_errors() == []
    assert result.operator == operator and result.diff == proposal.diff and diff_marker in result.diff
    assert result.benign_status is not None and benign_ok[0] <= result.benign_status < benign_ok[1]


# --------------------------------------------------------------------------------------------
# read / write fixtures: verified, fixed, proven
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def read_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_path_read")
    ds = scan(root)
    picked = {"join": pick(ds, root, "# sink: join", "OPEN1149"), "pathlib": pick(ds, root, "# sink: pathlib", "PATH813")}
    return root, picked, verify(root, list(picked.values()))


@pytest.mark.parametrize("which", ["join", "pathlib"])
def test_read_traversal_is_fixed_and_proven(read_app, which, tmp_path):
    root, picked, results = read_app
    descriptor, verification = picked[which], results[picked[which].finding_id]
    assert_verified(verification, "path" if which == "join" else "fileops")
    proposal, result = prove(root, descriptor, verification, tmp_path / "work")
    assert_proven(result, proposal)
    assert [s.passed for s in result.steps] == [True] * 6
    assert "_confine_path(" in proposal.diff and proposal.files == ["app.py"]
    # the absolute path verified; the same file reached with ``../`` segments was replayed too, before and after the
    # fix, and the confinement refuses it as well
    reproduced = [v["variant"] for v in result.steps[0].data["variants"] if v["effect_observed"]]
    assert "dot-dot-path" in reproduced
    assert [v["variant"] for v in result.steps[3].data["variants"]] == reproduced
    assert not any(v["effect_observed"] for v in result.steps[3].data["variants"])
    assert result.steps[-1].data["reapplied"] is True
    # the fixed application keeps serving the legitimate documents (the proof's benign control) ...
    assert result.benign_status == 200


def load_app_module(path: Path, name: str):
    """Import ``path`` (a patched ``app.py``) as module ``name`` (shared by the other ``test_e2e_fix_*`` modules)."""
    import importlib.util
    import sys
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)                                      # type: ignore[union-attr]
    return module


def test_fixed_tree_serves_documents_and_rejects_escapes(read_app, tmp_path):
    """Apply the proven diff to a private copy and talk to the real Flask app through its test client."""
    root, picked, results = read_app
    descriptor = picked["join"]
    proposal = FixEngine().propose(root, descriptor, results[descriptor.finding_id])
    assert isinstance(proposal, FixProposal)
    copy = tmp_path / "copy"
    shutil.copytree(root, copy, ignore=shutil.ignore_patterns("__pycache__", ".pyspector_cache"))
    secret = copy / "secret-outside.txt"
    secret.write_text("OUTSIDE-SECRET")
    proposal.apply_to(copy)
    import importlib.util
    import sys
    spec = importlib.util.spec_from_file_location("fix_path_read_app", str(copy / "app.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules["fix_path_read_app"] = module
    try:
        spec.loader.exec_module(module)                                  # type: ignore[union-attr]
        client = module.app.test_client()
        ok = client.get("/read?name=sub/nested.txt")
        assert ok.status_code == 200 and b"nested file" in ok.data
        for attack in ("../secret-outside.txt", str(secret), "sub/../../secret-outside.txt"):
            bad = client.get("/read", query_string={"name": attack})
            assert bad.status_code == 500 and b"OUTSIDE-SECRET" not in bad.data, attack
        page = client.get("/page?name=intro.txt")
        assert page.status_code == 200 and b"intro text" in page.data
        # (the /page sink is a separate finding with its own fix; this proposal only touches /read)
    finally:
        sys.modules.pop("fix_path_read_app", None)


@pytest.fixture(scope="module")
def write_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_path_write")
    ds = scan(root)
    picked = pick(ds, root, "# sink: save", "PATH813")
    return root, picked, verify(root, [picked])


def test_arbitrary_file_write_is_fixed_and_proven(write_app, tmp_path):
    root, descriptor, results = write_app
    verification = results[descriptor.finding_id]
    assert_verified(verification, "fileops")
    assert verification.plan.oracle.params["mode"] == "write"
    proposal, result = prove(root, descriptor, verification, tmp_path / "work")
    assert_proven(result, proposal)
    assert "_confine_path(UPLOADS, UPLOADS / name).write_text(" in proposal.diff


# --------------------------------------------------------------------------------------------
# a legitimate use the fix would break
# --------------------------------------------------------------------------------------------

SHARED_TEST = textwrap.dedent('''
    from app import load_document


    def test_docs_are_readable():
        assert load_document("readme.txt").startswith("Shared docs")


    def test_the_shared_directory_is_reachable_on_purpose():
        assert load_document("../shared/common.txt").strip() == "shared across projects"
    ''')


@pytest.fixture(scope="module")
def shared_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_path_shared")
    # the sink lives in a helper that the route calls: the scanner does not follow that flow, so the descriptor
    # is built from the AST (the same helper the verifier tests use)
    picked = ast_descriptor(root, "# sink", "open", route="/read", family="path-traversal", verifier="path",
                            rule="OPEN1149", flow="join")
    verification = verify(root, [picked])[picked.finding_id]
    assert_verified(verification, "path")
    return root, picked, verification


def test_a_project_check_that_needs_to_leave_the_directory_makes_the_fix_regressed(shared_app, tmp_path_factory,
                                                                                    tmp_path):
    root, descriptor, verification = shared_app
    project = tmp_path_factory.mktemp("e2e_shared_tests") / "proj"
    shutil.copytree(root, project, ignore=shutil.ignore_patterns("__pycache__", ".pyspector_cache"))
    (project / "test_documents.py").write_text(SHARED_TEST, encoding="utf-8")
    proposal, result = prove(project, descriptor, verification, tmp_path / "work", engine=make_engine(project))
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert "the project's tests fail after the fix" in result.reason
    names = [s.name for s in result.steps]
    assert names == ["reproduce-original", "apply-codemod", "build-and-tests"] and not result.steps[-1].passed
    assert not result.is_proven() and result.to_report_fields()["fix"]["outcome"] == "regressed"


def test_a_legitimate_control_that_the_fix_breaks_makes_the_fix_regressed(shared_app, tmp_path):
    root, descriptor, verification = shared_app
    control = ControlSpec(name="shared-doc", kind="legitimate", expect_status=[200],
                          request=RequestSpec(path="/read", query={"name": ["../shared/common.txt"]}))
    proposal, result = prove(root, descriptor, verification, tmp_path / "work", controls=[control])
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert "controls broke after the fix" in result.reason and "shared-doc" in result.reason
    assert [s.name for s in result.steps][-1] == "controls-preserved" and not result.steps[-1].passed
    # without the extra control the very same fix is proven: the sandwich distinguishes the contracts
    clean_proposal, clean = prove(root, descriptor, verification, tmp_path / "work2")
    assert_proven(clean, clean_proposal)


# --------------------------------------------------------------------------------------------
# refusal
# --------------------------------------------------------------------------------------------

def test_a_request_chosen_base_directory_is_refused_not_guessed(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_path_refuse")
    descriptor = pick(scan(root), root, "# sink", "OPEN1149")
    before = digests(root)
    result = FixEngine().propose(root, descriptor)
    assert isinstance(result, NoSafeFix) and "no trustworthy base directory" in result.reason
    fix = FixEngine.no_safe_fix_result(descriptor, result)
    assert fix.outcome == "no-safe-fix" and fix.to_report_fields()["fix"]["outcome"] == "no-safe-fix"
    assert digests(root) == before
