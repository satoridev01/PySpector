"""``pyspector evolve repair`` (``pyspector.evolve.self_heal``): an agent's edit of the scanner is kept only when it
stays in the scanner, names nothing of the case, verifies the case, adds no finding to the safe applications and
breaks no unit test; a kept repair is committed by the bot and cherry-picked onto the checkout (real git, fake agent,
evaluation, holdout and suite)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from pyspector.evolve import self_heal as SH

CASE = {"case_id": "case-0123456789ab", "repository": "someone/shopfront-api", "revision": "c" * 40,
        "satori_issue_id": "Q" * 21, "rule_id": "PY101", "family": "sql-injection", "file": "api/db.py", "line": 7,
        "entry": "GET /orders", "code": "order_id", "function": "orders"}


def git(args, cwd):
    return subprocess.run(["git"] + list(args), cwd=str(cwd), capture_output=True, text=True)


@pytest.fixture
def source(tmp_path):
    root = tmp_path / "pyspector"
    for rel, text in (("src/pyspector/rules/built-in-rules.toml", "[[rule]]\nid = 'PY101'\n"),
                      ("src/pyspector/verify/engine.py", "VERIFY = 1\n"), ("tests/unit/test_x.py", "def test_x():\n    pass\n")):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    git(["init", "-q", "-b", "satori"], root)
    git(["-c", "user.name=t", "-c", "user.email=t@t", "add", "-A"], root)
    git(["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base"], root)
    return root


class World:
    """The fakes: what the agent writes, whether the repaired scanner verifies, the holdout and the suite."""

    def __init__(self, edits, *, verifies=True, holdout_extra=(), broken=()):
        self.edits, self.verifies, self.holdout_extra, self.broken = edits, verifies, list(holdout_extra), set(broken)
        self.prompts, self.diagnostics = [], []

    def agent(self, argv, prompt, cwd, timeout_s, transcript):
        target = Path(argv[argv.index("--add-dir") + 1])
        assert not (target / "app.py").stat().st_mode & 0o222                 # read-only while the agent runs
        self.prompts.append(prompt)
        self.diagnostics.append(json.loads(Path(prompt.split("Diagnostics (JSON): ")[1].split(". It has")[0]).read_text()))
        assert "--tools" in argv and "Bash" not in argv and Path(argv[argv.index("--add-dir") + 1]).exists()
        for rel, text in self.edits.items():
            path = Path(cwd) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return subprocess.CompletedProcess(argv, 0, "", "")

    def evaluate(self, src, case, checkout, config):
        assert Path(checkout, "app.py").stat().st_mode & 0o200                # writable when evaluated
        repaired = "worktrees" in str(src)
        return {"detected": repaired, "verified": repaired and self.verifies, "outcome": "verified" if repaired else None}

    def holdout(self, src):
        return {"safe-flask": ["PY900 app.py:3"] + (self.holdout_extra if "worktrees" in str(src) else [])}

    def suite(self, root):
        return {"tests/unit/test_old.py::test_flaky"} | (self.broken if "worktrees" in str(root) else set())

    def seams(self):
        return SH.Seams(agent=self.agent, evaluate=self.evaluate, holdout=self.holdout, suite=self.suite,
                        build=lambda worktree, cache, paths: None)


def repair(world, source, tmp_path, **options):
    checkout = tmp_path / "target"
    checkout.mkdir(exist_ok=True)
    (checkout / "app.py").write_text("x = 1\n")
    return SH.repair_case(CASE, checkout, source=source, cache=tmp_path / "cache",
                          options=SH.RepairOptions(**options), seams=world.seams())


GOOD = {"src/pyspector/rules/built-in-rules.toml": "[[rule]]\nid = 'PY101'\n\n[[taint_sink]]\nfunction_call = 'run_query'\n",
        "tests/unit/test_new_sink.py": "def test_new_sink():\n    pass\n"}


def test_a_repair_that_passes_every_gate_is_committed_by_the_bot_and_cherry_picked(source, tmp_path):
    world = World(GOOD)
    result = repair(world, source, tmp_path)
    assert result["status"] == "repaired", result
    log = git(["log", "-1", "--format=%an <%ae>|%s"], source).stdout.strip()
    assert log == "PySpector self-heal <self-heal@localhost.invalid>|self-heal case-0123456789ab"
    assert "run_query" in (source / "src/pyspector/rules/built-in-rules.toml").read_text()
    assert git(["worktree", "list"], source).stdout.count("\n") == 1          # the worktree is gone
    assert "pyspector-self-heal" not in git(["branch"], source).stdout       # and so is its branch
    assert (tmp_path / "target" / "app.py").stat().st_mode & 0o200           # the target is writable again


def test_a_checkout_without_a_git_identity_gets_the_repair_picked_by_the_bot(source, tmp_path, monkeypatch):
    # as on the release runner: no user.name/user.email anywhere, and git may not guess one
    home = tmp_path / "home"
    home.mkdir()
    for var, value in (("HOME", str(home)), ("XDG_CONFIG_HOME", str(home)), ("GIT_CONFIG_NOSYSTEM", "1"),
                       ("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "user.useConfigOnly"),
                       ("GIT_CONFIG_VALUE_0", "true")):
        monkeypatch.setenv(var, value)
    for var in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "EMAIL"):
        monkeypatch.delenv(var, raising=False)
    assert git(["config", "user.email"], source).stdout.strip() == ""
    result = repair(World(GOOD), source, tmp_path)
    assert result["status"] == "repaired", result
    assert git(["log", "-1", "--format=%cn <%ce>"], source).stdout.strip() == \
        "PySpector self-heal <self-heal@localhost.invalid>"


@pytest.mark.parametrize("edits, verifies, extra, broken, why", [
    ({"src/pyspector/verify/engine.py": "VERIFY = 2\n"}, True, (), (), "outside the scanner"),
    ({"src/pyspector/rules/built-in-rules.toml": "# shopfront-api\n"}, True, (), (), "names the case"),
    (GOOD, False, (), (), "does not verify the case"),
    (GOOD, True, ("PY101 app.py:9",), (), "precision holdout"),
    (GOOD, True, (), ("tests/unit/test_x.py::test_x",), "unit tests fail"),
    ({}, True, (), (), "changed nothing"),
])
def test_a_repair_failing_a_gate_is_dropped(source, tmp_path, edits, verifies, extra, broken, why):
    head = git(["rev-parse", "HEAD"], source).stdout
    world = World(edits, verifies=verifies, holdout_extra=extra, broken=broken)
    result = repair(world, source, tmp_path, attempts=2)
    assert result["status"] == "not-repaired" and why in result["reason"]
    assert git(["rev-parse", "HEAD"], source).stdout == head                  # nothing reached the checkout
    # the second attempt is told why the first was rejected
    assert world.diagnostics[1]["previous_rejection"] and why in world.diagnostics[1]["previous_rejection"]


def test_a_case_the_current_tree_verifies_needs_no_repair_and_a_dirty_checkout_is_refused(source, tmp_path):
    world = World(GOOD)
    world.evaluate = lambda src, case, checkout, config: {"detected": True, "verified": True}
    assert repair(world, source, tmp_path)["status"] == "already-verified" and world.prompts == []
    (source / "src/pyspector/rules/built-in-rules.toml").write_text("dirty\n")
    assert repair(World(GOOD), source, tmp_path)["status"] == "refused"


def test_the_agent_is_confined_and_told_to_generalize():
    argv = SH.agent_argv("claude-sonnet-5-5", Path("/tmp/target"))
    tools = argv[argv.index("--tools") + 1:argv.index("--allowedTools")]
    assert tools == ["Read", "Edit", "Write", "Grep", "Glob"] and "--no-session-persistence" in argv
    prompt = SH.repair_prompt(CASE, Path("/tmp/diag.json"), Path("/tmp/target"))
    assert "Hardcode nothing" in prompt and "src/pyspector/verify" in prompt
    assert SH.outside_allowed(["src/pyspector/rules/a.toml", "src/pyspector/fix/x.py"]) == ["src/pyspector/fix/x.py"]
    assert SH.leaks("+ # see someone/shopfront-api\n", CASE) == ["repository", "repository name"]


def test_a_unit_suite_that_cannot_run_lets_no_repair_through(source, tmp_path):
    world = World(GOOD)

    def no_pytest(root):
        raise RuntimeError("the unit suite did not run (exit 1): No module named pytest")

    world.suite = no_pytest
    result = repair(world, source, tmp_path, attempts=1)
    assert result["status"] == "not-repaired" and "could not run" in result["reason"]


def test_failing_tests_raises_when_pytest_does_not_run(tmp_path, monkeypatch):
    def fake_run(argv, **kw):
        return subprocess.CompletedProcess(argv, 5, "no tests ran", "")

    monkeypatch.setattr(SH.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError, match="did not run"):
        SH.failing_tests(tmp_path)
