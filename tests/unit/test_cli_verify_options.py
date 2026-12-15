"""``pyspector scan`` option parsing/validation for verification, fixing and recipes (CliRunner, no scan runs)."""
from __future__ import annotations

import pytest
from click.testing import CliRunner

import pyspector.cli as cli_module
from pyspector.cli import _MemoryType, cli
from pyspector.verify.options import VerifyOptions


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(cli_module, "get_startup_note", lambda: "note")
    for name in list(__import__("os").environ):
        if name.startswith("PYSPECTOR_VERIFY_") and name != "PYSPECTOR_VERIFY_PROGRESS":
            monkeypatch.delenv(name, raising=False)


@pytest.fixture()
def captured(monkeypatch):
    calls = []

    def fake_execute(scan_path, config_path, output_file, report_format, severity_level, ai_scan,
                     supply_chain_scan=False, syntax_warnings=False, show_stats=False, debug=False, verify_cfg=None,
                     **gate):
        calls.append({"scan_path": scan_path, "report_format": report_format, "severity": severity_level,
                      "verify_cfg": verify_cfg, **gate})
        return None

    monkeypatch.setattr(cli_module, "_execute_scan", fake_execute)
    return calls


@pytest.fixture()
def project(tmp_path_factory):
    path = tmp_path_factory.mktemp("proj")
    (path / "a.py").write_text("x = 1\n")
    return path


def run(args, **kwargs):
    return CliRunner().invoke(cli, args, **kwargs)


def cfg(captured):
    assert len(captured) == 1
    return captured[0]["verify_cfg"]


# ---- defaults / verify mode ------------------------------------------------------------------------

def test_plain_scan_has_no_verification(project, captured):
    result = run(["scan", str(project)])
    assert result.exit_code == 0, result.output
    assert not cfg(captured).enabled and cfg(captured).fix is False
    assert cfg(captured).use_recipes is True and cfg(captured).corpus_dir is None


def test_bare_verify_means_strict_and_does_not_swallow_the_path(project, captured):
    result = run(["scan", "--verify", str(project)])
    assert result.exit_code == 0, result.output
    assert cfg(captured).verify_options.mode == "strict"
    assert captured[0]["scan_path"] == project


def test_bare_verify_after_the_path(project, captured):
    result = run(["scan", str(project), "--verify"])
    assert result.exit_code == 0, result.output
    assert cfg(captured).verify_options.mode == "strict"


@pytest.mark.parametrize("args", [["--verify", "lenient"], ["--verify=lenient"], ["--verify", "LENIENT"]])
def test_verify_lenient_forms(project, captured, args):
    result = run(["scan", *args, str(project)])
    assert result.exit_code == 0, result.output
    assert cfg(captured).verify_options.mode == "lenient"


def test_verify_strict_explicit(project, captured):
    assert run(["scan", "--verify", "strict", str(project)]).exit_code == 0
    assert cfg(captured).verify_options.mode == "strict"


def test_invalid_verify_mode_is_rejected(project, captured):
    result = run(["scan", "--verify=sloppy", str(project)])
    assert result.exit_code == 2 and "sloppy" in result.output and not captured


def test_group_level_options_still_reach_scan(project, captured):
    result = run(["-f", "json", "-s", "HIGH", "scan", "--verify", str(project)])
    assert result.exit_code == 0, result.output
    assert captured[0]["report_format"] == "json" and captured[0]["severity"] == "HIGH"
    assert cfg(captured).verify_options.mode == "strict"


# ---- --fix -------------------------------------------------------------------------------------------

def test_fix_without_verify_is_a_usage_error(project, captured):
    result = run(["scan", "--fix", str(project)])
    assert result.exit_code == 2
    assert "--fix requires --verify" in result.output
    assert not captured


def test_fix_with_verify(project, captured):
    assert run(["scan", "--verify", "--fix", str(project)]).exit_code == 0
    assert cfg(captured).fix is True and cfg(captured).enabled


# ---- runtime --------------------------------------------------------------------------------------------

def test_default_runtime_is_auto(project, captured):
    run(["scan", "--verify", str(project)])
    assert cfg(captured).verify_options.runtime == "auto"


@pytest.mark.parametrize("runtime", ["auto", "docker", "local"])
def test_runtime_values(project, captured, runtime):
    assert run(["scan", "--verify", "--runtime", runtime, str(project)]).exit_code == 0
    assert cfg(captured).verify_options.runtime == runtime


def test_local_is_an_alias_for_runtime_local(project, captured):
    assert run(["scan", "--verify", "--local", str(project)]).exit_code == 0
    assert cfg(captured).verify_options.runtime == "local"


def test_local_and_runtime_local_agree(project, captured):
    assert run(["scan", "--verify", "--local", "--runtime", "local", str(project)]).exit_code == 0
    assert cfg(captured).verify_options.runtime == "local"


def test_local_conflicts_with_other_runtimes(project, captured):
    result = run(["scan", "--verify", "--local", "--runtime", "docker", str(project)])
    assert result.exit_code == 2 and "--local conflicts with --runtime docker" in result.output and not captured


def test_unknown_runtime_is_rejected(project, captured):
    result = run(["scan", "--verify", "--runtime", "podman", str(project)])
    assert result.exit_code == 2 and "podman" in result.output and not captured


# ---- numeric / limits ---------------------------------------------------------------------------------------

def test_budgets_and_limits_reach_verify_options(project, captured):
    result = run(["scan", "--verify", "--verify-timeout", "45.5", "--max-attempts", "7", "--docker-cpus", "0.5",
                  "--docker-memory", "512m", "--pids-limit", "99", "--allow-incomplete", str(project)])
    assert result.exit_code == 0, result.output
    options = cfg(captured).verify_options
    assert isinstance(options, VerifyOptions)
    assert options.exploit_timeout_s == 45.5 and options.max_attempts == 7 and options.allow_incomplete is True
    assert options.limits.cpus == 0.5 and options.limits.memory_mb == 512 and options.limits.pids == 99


def test_defaults_are_kept_when_unspecified(project, captured):
    run(["scan", "--verify", str(project)])
    options = cfg(captured).verify_options
    defaults = VerifyOptions()
    assert options.exploit_timeout_s == defaults.exploit_timeout_s and options.max_attempts == defaults.max_attempts
    assert options.limits == defaults.limits and options.allow_incomplete is False
    assert options.candidate_hard_timeout_s == defaults.candidate_hard_timeout_s == 180.0


def test_the_no_sink_signal_limit_reaches_verify_options(project, captured):
    result = run(["scan", "--verify", "--verify-candidate-hard-timeout", "75", str(project)])
    assert result.exit_code == 0, result.output
    assert cfg(captured).verify_options.candidate_hard_timeout_s == 75.0
    text = " ".join(run(["scan", "--help"]).output.split())
    assert "--verify-candidate-hard-timeout" in text and "within about a minute" in text


@pytest.mark.parametrize("args", [
    ["--verify-timeout", "0"], ["--verify-timeout", "-3"], ["--verify-timeout", "soon"],
    ["--max-attempts", "0"], ["--max-attempts", "1.5"], ["--docker-cpus", "0"], ["--docker-memory", "lots"],
    ["--docker-memory", "0"], ["--pids-limit", "0"], ["--verify-candidate-hard-timeout", "0"],
])
def test_invalid_numbers_are_rejected(project, captured, args):
    result = run(["scan", "--verify", *args, str(project)])
    assert result.exit_code == 2 and not captured


@pytest.mark.parametrize("text,expected", [("512m", 512), ("2g", 2048), ("1024", 1024), ("1GB", 1024), ("2048k", 2),
                                           ("1.5g", 1536)])
def test_memory_sizes(text, expected):
    assert _MemoryType().convert(text, None, None) == expected


def test_environment_defaults_apply_and_cli_wins(project, captured, monkeypatch):
    monkeypatch.setenv("PYSPECTOR_VERIFY_MAX_ATTEMPTS", "9")
    monkeypatch.setenv("PYSPECTOR_VERIFY_INSTALL_DEPS", "0")
    run(["scan", "--verify", str(project)])
    assert cfg(captured).verify_options.max_attempts == 9 and cfg(captured).verify_options.install_deps is False
    captured.clear()
    run(["scan", "--verify", "--max-attempts", "2", str(project)])
    assert cfg(captured).verify_options.max_attempts == 2


def test_invalid_environment_value_is_a_usage_error(project, captured, monkeypatch):
    monkeypatch.setenv("PYSPECTOR_VERIFY_MAX_ATTEMPTS", "many")
    result = run(["scan", "--verify", str(project)])
    assert result.exit_code == 2 and "Invalid verification option" in result.output and not captured


# ---- options that need --verify ------------------------------------------------------------------------------

@pytest.mark.parametrize("args", [
    ["--runtime", "docker"], ["--local"], ["--verify-timeout", "5"], ["--max-attempts", "2"], ["--allow-incomplete"],
    ["--docker-cpus", "1"], ["--docker-memory", "1g"], ["--pids-limit", "10"], ["--events-file", "events.jsonl"],
    ["--verify-candidate-hard-timeout", "60"],
])
def test_verification_only_options_require_verify(project, captured, args):
    result = run(["scan", *args, str(project)])
    assert result.exit_code == 2 and "only applies together with --verify" in result.output and not captured


# ---- recipes / corpus / events ---------------------------------------------------------------------------------

def test_no_recipes_and_corpus(project, captured, tmp_path):
    assert run(["scan", "--no-recipes", str(project)]).exit_code == 0
    assert cfg(captured).use_recipes is False
    captured.clear()
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    assert run(["scan", "--corpus", str(corpus), "--verify", str(project)]).exit_code == 0
    assert cfg(captured).corpus_dir == corpus and cfg(captured).use_recipes is True
    captured.clear()
    assert run(["scan", "--recipes", str(project)]).exit_code == 0 and cfg(captured).use_recipes is True


def test_corpus_conflicts_and_must_exist(project, captured, tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    both = run(["scan", "--no-recipes", "--corpus", str(corpus), str(project)])
    assert both.exit_code == 2 and "--corpus cannot be combined with --no-recipes" in both.output
    missing = run(["scan", "--corpus", str(tmp_path / "nope"), str(project)])
    assert missing.exit_code == 2 and not captured


def test_events_file_is_passed_through(project, captured, tmp_path):
    target = tmp_path / "events.jsonl"
    assert run(["scan", "--verify", "--events-file", str(target), str(project)]).exit_code == 0
    assert cfg(captured).events_file == target


# ---- other ----------------------------------------------------------------------------------------------------------

def test_version_flag_works_from_a_source_install():
    result = run(["--version"])
    assert result.exit_code == 0
    assert result.output.startswith("pyspector, version ") and result.output.strip().split()[-1] != ""


def test_missing_path_still_errors_like_before(captured):
    result = run(["scan", "--verify"])
    assert result.exit_code == 2 and "You must provide either a PATH or a --url" in result.output


def test_scan_help_lists_the_new_options():
    text = run(["scan", "--help"]).output
    for flag in ("--verify", "--fix", "--runtime", "--local", "--verify-timeout", "--max-attempts", "--no-recipes",
                 "--corpus", "--allow-incomplete", "--events-file", "--docker-cpus", "--docker-memory", "--pids-limit"):
        assert flag in text
