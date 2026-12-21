"""The AI lane's answer to where an Odoo addon lives (``verify.ai_environment``): only well-formed public GitHub
sources are kept, the prompt never carries credentials, and the engine tries an adapter's repair once the generic
remedies have none."""
from __future__ import annotations

import json
from types import SimpleNamespace

from pyspector.verify.adapters.base import AppModel
from pyspector.verify.ai_environment import AddonSource, build_prompt, public_repository, validate_sources
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.sandbox.base import LaunchSpec, StartError
from tests.unit.test_verify_depinfer import _FakeSandbox


def test_only_well_formed_public_github_sources_are_kept():
    value = {"sources": [
        {"repository": "https://github.com/example/x_base", "branch": "19.0", "path": "x_base"},
        {"repository": "https://github.com/example/x_base/", "branch": "19.0", "path": "x_base"},
        {"repository": "git@github.com:example/x_base.git"},
        {"repository": "https://example.org/example/x_base"},
        {"repository": "https://github.com/example/tools", "path": "../x_base"},
        {"repository": "https://github.com/example/tools", "path": "addons/other"},
        {"repository": "https://github.com/example/tools", "branch": "-x --upload-pack=sh"},
        {"repository": "https://github.com/example/tools", "branch": "", "path": "addons/x_base"},
        "https://github.com/example/x_base",
    ]}
    sources, notes = validate_sources(value, "x_base")
    assert sources == [AddonSource("https://github.com/example/x_base", "19.0", "x_base"),
                       AddonSource("https://github.com/example/tools", "", "addons/x_base")]
    assert len(notes) == 6
    assert validate_sources({"sources": "nope"}, "x_base") == ([], ["the answer names no list of sources"])


def test_the_prompt_names_the_repository_without_its_credentials():
    assert public_repository("https://x-access-token:secret@github.com/example/x_tools.git") == \
        "https://github.com/example/x_tools"
    assert public_repository("git@github.com:example/x_tools.git") == "https://github.com/example/x_tools"
    assert public_repository("/tmp/checkout") is None
    prompt = json.loads(build_prompt("x_base", "x_tools", "19.0", "https://github.com/example/x_tools",
                                     {"name": "Tools", "author": "Example", "depends": ["x_base"], "data": ["a.xml"]}))
    assert prompt["missing_addon"] == "x_base" and prompt["odoo_series"] == "19.0"
    assert prompt["needed_by"] == {"addon": "x_tools", "manifest": {"name": "Tools", "author": "Example",
                                                                   "depends": ["x_base"]}}


class RepairingAdapter:
    def __init__(self):
        self.calls = []

    def repair_start(self, app, launch, copy_dir, detail, advisor, events):
        self.calls.append((detail, advisor))
        return LaunchSpec(command=["serve", "--with-addon"]), "odoo: fetched x_base"


def test_the_engine_starts_what_the_adapter_repairs_once_no_generic_remedy_applies(tmp_path):
    from pyspector.telemetry import NullEventLog

    engine = VerificationEngine(tmp_path)
    app = AppModel(framework="odoo", project_root=str(tmp_path), app_dir=".", routes=[],
                   launch=LaunchSpec(command=["serve"]))
    sandbox = _FakeSandbox([StartError("start-failed", "But the latter module is not available"), "ok"])
    adapter = RepairingAdapter()
    _prepared, running = engine._prepare_and_start(sandbox, tmp_path, app, SimpleNamespace(probe_dir=tmp_path, env={}),
                                                   NullEventLog(), "run1", adapter=adapter)
    assert [l.command for l in sandbox.launches] == [["serve"], ["serve", "--with-addon"]]
    assert adapter.calls == [("But the latter module is not available", None)]
    assert "odoo: fetched x_base" in app.notes and app.launch is running.launch
