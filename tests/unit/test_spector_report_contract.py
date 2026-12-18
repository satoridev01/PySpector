"""The JSON report follows the spector report contract Satori reads: one object, the first "{" on stdout, that
names its tool (Satori identifies the findings under tool.name) and whose every finding carries a one-line title,
a class, a description and the sink's repository-relative file and 1-based line."""
from __future__ import annotations

import json
import os
import re

import pytest
from click.testing import CliRunner

from pyspector import cli as cli_module
from pyspector.cli import cli
from pyspector.online.satori import sync_report
from pyspector.satori_format import TOOL_NAME

NAME = re.compile(r"^[a-z][a-z0-9-]{1,39}$")
VULNERABLE = "import subprocess\n\n\ndef run(command):\n    return subprocess.call(command, shell=True)\n\n\nrun(input())\n"


@pytest.fixture()
def projects(tmp_path_factory):
    """A project with findings and one without (paths the scanner's default exclusions do not match)."""
    root = tmp_path_factory.mktemp("contract")
    vulnerable, clean = root / "vulnerable", root / "clean"
    vulnerable.mkdir()
    clean.mkdir()
    (vulnerable / "app.py").write_text(VULNERABLE)
    (clean / "app.py").write_text("VALUE = 1\n")
    return vulnerable, clean


def assert_contract(report, *, findings_expected):
    tool = report["tool"]
    assert tool["name"] == TOOL_NAME == "pyspector" and NAME.match(tool["name"])
    assert isinstance(tool["version"], str) and tool["version"]
    assert isinstance(report["findings"], list) and bool(report["findings"]) == findings_expected
    for finding in report["findings"]:
        title = finding["title"]
        assert isinstance(title, str) and title.strip() and "\n" not in title
        assert isinstance(finding["class"], str) and finding["class"]
        assert isinstance(finding["description"], str) and finding["description"].strip()
        sink = finding["sink"]
        assert isinstance(sink["file"], str) and sink["file"] and not os.path.isabs(sink["file"])
        assert ".." not in sink["file"].split("/")
        assert isinstance(sink["line"], int) and not isinstance(sink["line"], bool) and sink["line"] >= 1


def scan(*args):
    result = CliRunner().invoke(cli, ["scan", *[str(a) for a in args]])
    assert result.exit_code in (0, 1), result.output
    return result


def test_the_json_report_names_its_tool_and_every_finding_carries_the_required_fields(projects, tmp_path):
    vulnerable, _ = projects
    out = tmp_path / "report.json"
    scan(vulnerable, "-f", "json", "-o", out)
    assert_contract(json.loads(out.read_text()), findings_expected=True)


def test_an_empty_run_is_still_a_report(projects, tmp_path):
    _, clean = projects
    out = tmp_path / "report.json"
    scan(clean, "-f", "json", "-o", out)
    assert_contract(json.loads(out.read_text()), findings_expected=False)


@pytest.mark.parametrize("flags", [("-f", "json"), ("--json",)])
def test_the_report_is_the_first_object_on_stdout(projects, monkeypatch, capfd, flags):
    # the banner's startup note may come from anywhere: a brace in it must not come before the report's
    monkeypatch.setattr(cli_module, "get_startup_note", lambda: "a note with {braces} in it")
    vulnerable, _ = projects
    result = scan(vulnerable, *flags)
    assert "{" not in result.stdout                        # the banner and note, printed first
    # what the process prints, in order: the banner (through Click), then the report (to the process's stdout)
    stdout = result.stdout + capfd.readouterr().out
    report, end = json.JSONDecoder().raw_decode(stdout, stdout.index("{"))
    assert_contract(report, findings_expected=True)
    assert stdout[end:].strip() == ""


def test_a_report_synchronized_to_satori_names_its_tool_even_when_it_was_queued_before():
    queued = {"schema_version": 2, "scanner": {"name": "pyspector", "version": "0.2.2"}, "summary": {}, "issues": []}
    report = sync_report(queued, [], None)
    assert report["tool"] == {"name": "pyspector", "version": "0.2.2"} and report["findings"] == []
    current = dict(queued, tool={"name": "pyspector", "version": "0.3.0"})
    assert sync_report(current, [], None)["tool"] == {"name": "pyspector", "version": "0.3.0"}


def test_the_released_binary_names_its_baked_version_in_the_report(projects, monkeypatch):
    """The frozen binary has no installed metadata: the version baked at build time must reach tool.version."""
    import importlib.util
    from pathlib import Path

    from pyspector import reporting
    from pyspector.reporting import Reporter

    entry_path = Path(__file__).resolve().parents[2] / "packaging" / "pyspector_cli_entry.py"
    spec = importlib.util.spec_from_file_location("pyspector_cli_entry_under_test", entry_path)
    entry = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(entry)
    monkeypatch.setattr(reporting, "_PYSPECTOR_VERSION", "dev")
    monkeypatch.setattr(cli_module, "_get_version", cli_module._get_version)
    entry.apply_baked_version("9.9.9-test-satori.1")
    vulnerable, _ = projects
    report = json.loads(Reporter([], "json", scan_root=vulnerable).generate())
    assert report["tool"] == {"name": "pyspector", "version": "9.9.9-test-satori.1"}
    assert cli_module._get_version() == "9.9.9-test-satori.1"


def test_a_source_snapshot_names_the_release_its_build_recorded(tmp_path, monkeypatch):
    """An online pass runs a source snapshot, whose installed metadata only knows the code's version: the release the
    snapshot recorded beside the package is the report's tool.version and the banner's."""
    import subprocess
    import sys
    from pathlib import Path

    from pyspector import build_info

    assert build_info.recorded_version(tmp_path) is None
    (tmp_path / build_info.BUILD_INFO).write_text('{"version": "0.2.2-beta-satori.7-3-gabc1234"}\n')
    assert build_info.recorded_version(tmp_path) == "0.2.2-beta-satori.7-3-gabc1234"
    (tmp_path / build_info.BUILD_INFO).write_text("not json\n")
    assert build_info.recorded_version(tmp_path) is None
    monkeypatch.setattr(build_info, "recorded_version", lambda package_dir=None: "0.2.2-beta-satori.7-3-gabc1234")
    from pyspector import reporting

    assert cli_module._get_version() == reporting._get_version() == "0.2.2-beta-satori.7-3-gabc1234"
    # a fresh process of a snapshot: the report a scan prints names the recorded release
    snapshot = tmp_path / "snap"
    package = Path(build_info.__file__).resolve().parent
    (snapshot / "pyspector").mkdir(parents=True)
    for name in ("build_info.py", "__init__.py"):
        (snapshot / "pyspector" / name).write_bytes((package / name).read_bytes())
    (snapshot / "pyspector" / build_info.BUILD_INFO).write_text('{"version": "0.2.2-beta-satori.8"}\n')
    out = subprocess.run([sys.executable, "-c", "from pyspector.build_info import current_version; "
                          "print(current_version('dev'))"], capture_output=True, text=True,
                         env=dict(os.environ, PYTHONPATH=str(snapshot)), timeout=60)
    assert out.stdout.strip() == "0.2.2-beta-satori.8", out.stderr
