"""Structural tests for the satori CI and release workflows (offline, YAML only)."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO / ".github" / "workflows"
CI = WORKFLOWS / "satori-ci.yml"
RELEASE = WORKFLOWS / "satori-release.yml"
SHA_PIN = re.compile(r"^[0-9a-f]{40}$")


def load(path: Path) -> dict:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    # PyYAML (YAML 1.1) parses the bare key `on` as boolean True
    if "on" not in doc and True in doc:
        doc["on"] = doc.pop(True)
    return doc


def all_steps(doc: dict):
    for name, job in doc["jobs"].items():
        for step in job.get("steps", []):
            yield name, step


def uses_refs(doc: dict):
    return [(job, step["uses"]) for job, step in all_steps(doc) if "uses" in step]


@pytest.mark.parametrize("path", [CI, RELEASE])
def test_workflows_are_valid_yaml_with_jobs(path):
    doc = load(path)
    assert doc["name"].startswith("satori")
    assert doc["jobs"]
    for job in doc["jobs"].values():
        assert "runs-on" in job and "timeout-minutes" in job


@pytest.mark.parametrize("path", [CI, RELEASE])
def test_third_party_actions_are_pinned(path):
    text = path.read_text(encoding="utf-8")
    for line in text.splitlines():
        match = re.search(r"uses:\s*(\S+)(.*)$", line)
        if not match:
            continue
        ref, rest = match.group(1), match.group(2)
        assert "@" in ref, line
        version = ref.split("@", 1)[1]
        assert "# " in rest, "pinned action needs an explanatory comment: %s" % line
        if SHA_PIN.match(version):
            continue
        # a major version tag is acceptable only for first-party (actions/*) actions
        assert re.match(r"^v\d+$", version), line
        assert ref.startswith("actions/"), "third-party action must be pinned by SHA: %s" % line


@pytest.mark.parametrize("path", [CI, RELEASE])
def test_checkout_does_not_persist_credentials(path):
    for job, step in all_steps(load(path)):
        if step.get("uses", "").startswith("actions/checkout@"):
            assert step["with"]["persist-credentials"] is False, job


@pytest.mark.parametrize("path", [CI, RELEASE])
def test_run_scripts_do_not_interpolate_expressions(path):
    """Expressions go through env: (never ${{ }} inside shell) to avoid script injection."""
    for job, step in all_steps(load(path)):
        assert "${{" not in step.get("run", ""), (job, step.get("name"))


def test_ci_triggers_and_matrix():
    doc = load(CI)
    assert doc["on"]["pull_request"]["branches"] == ["satori"]
    assert doc["on"]["push"]["branches"] == ["satori"]
    assert doc["permissions"] == {"contents": "read"}
    job = doc["jobs"]["unit"]
    assert job["runs-on"].startswith("ubuntu")
    assert [str(v) for v in job["strategy"]["matrix"]["python-version"]] == ["3.9", "3.10", "3.11", "3.12", "3.13"]
    text = CI.read_text(encoding="utf-8")
    assert "rustup" in text and "tests/unit" in text
    assert "concurrency" in doc


def test_release_trigger_is_tag_only_and_never_main():
    doc = load(RELEASE)
    assert list(doc["on"]) == ["push"]
    assert list(doc["on"]["push"]) == ["tags"]
    patterns = doc["on"]["push"]["tags"]
    assert patterns and all(p.startswith("v") and "-satori" in p for p in patterns)
    assert "pull_request" not in doc["on"] and "workflow_dispatch" not in doc["on"]
    assert "branches" not in doc["on"]["push"]


def test_release_permissions_are_least_privilege():
    doc = load(RELEASE)
    assert doc["permissions"] == {}
    jobs = doc["jobs"]
    for name, job in jobs.items():
        assert "permissions" in job, name
    granted = {name: job["permissions"] for name, job in jobs.items()}
    assert [n for n, p in granted.items() if p.get("id-token") == "write"] == ["attest"]
    assert [n for n, p in granted.items() if p.get("attestations") == "write"] == ["attest"]
    assert [n for n, p in granted.items() if p.get("contents") == "write"] == ["release"]
    for name in ("guard", "gates", "build-linux-x86_64"):
        assert granted[name] == {"contents": "read"}


def test_release_job_ordering():
    jobs = load(RELEASE)["jobs"]

    def needs(name):
        value = jobs[name].get("needs", [])
        return [value] if isinstance(value, str) else list(value)

    assert "needs" not in jobs["guard"]
    assert needs("gates") == ["guard"]
    assert set(needs("build-linux-x86_64")) == {"guard", "gates"}
    assert needs("attest") == ["build-linux-x86_64"]
    assert set(needs("release")) == {"guard", "build-linux-x86_64", "attest"}


def test_guard_requires_ancestor_of_satori():
    guard = load(RELEASE)["jobs"]["guard"]
    checkout = [s for s in guard["steps"] if s.get("uses", "").startswith("actions/checkout@")][0]
    assert checkout["with"]["fetch-depth"] == 0
    script = "\n".join(s.get("run", "") for s in guard["steps"])
    assert "git merge-base --is-ancestor" in script
    assert "origin/satori" in script
    assert "exit 1" in script and "set -euo pipefail" in script
    assert "origin/main" not in script


def test_gates_are_strict():
    steps = load(RELEASE)["jobs"]["gates"]["steps"]
    run = [s["run"] for s in steps if "gates.py" in s.get("run", "")]
    assert len(run) == 1 and "--strict" in run[0]


def test_every_gate_runs_in_its_own_parallel_job():
    import importlib.util

    spec = importlib.util.spec_from_file_location("gates_order", REPO / "scripts" / "release" / "gates.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    job = load(RELEASE)["jobs"]["gates"]
    assert job["strategy"]["fail-fast"] is False
    assert sorted(job["strategy"]["matrix"]["gate"]) == sorted(module.GATE_ORDER)
    run = [s for s in job["steps"] if "gates.py" in s.get("run", "")][0]
    assert '--only "$GATE"' in run["run"] and run["env"]["GATE"] == "${{ matrix.gate }}"


def test_the_guard_takes_the_version_from_pyspector():
    """The tag must be PySpector's release tag for the version its code defines, -satori appended: checked by
    scripts/release/version.py against the fork's parent, whose address comes from GitHub, not from the workflow."""
    script = "\n".join(s.get("run", "") for s in load(RELEASE)["jobs"]["guard"]["steps"])
    assert 'version.py --upstream "$UPSTREAM" --check "$TAG"' in script and ".parent.clone_url" in script
    assert "github.com/" not in script


def test_build_job_uses_old_glibc_runner_and_release_extras():
    job = load(RELEASE)["jobs"]["build-linux-x86_64"]
    assert job["runs-on"] == "ubuntu-22.04"
    text = "\n".join(s.get("run", "") for s in job["steps"])
    assert 'pip install ".[release]"' in text
    assert "rustup" in text
    assert "build_binary.py --target x86_64-unknown-linux-gnu" in text
    uses = [s["uses"] for s in job["steps"] if "uses" in s]
    assert any(u.startswith("actions/setup-python@") for u in uses)


def test_attest_covers_archives():
    job = load(RELEASE)["jobs"]["attest"]
    step = [s for s in job["steps"] if s.get("uses", "").startswith("actions/attest-build-provenance@")][0]
    assert step["with"]["subject-path"] == "release-assets/*.tar.gz"


def test_release_uploads_all_assets_with_gh_release_create():
    job = load(RELEASE)["jobs"]["release"]
    text = "\n".join(s.get("run", "") for s in job["steps"])
    assert "gh release create" in text and "--verify-tag" in text
    for asset in (
        'pyspector-"$VERSION"-x86_64-unknown-linux-gnu.tar.gz',
        "pyspector-x86_64-unknown-linux-gnu.tar.gz",
        ".tar.gz.sha256",
        ".cdx.json",
        "manifest.json",
    ):
        assert asset in text
    assert "sha256sum -c" in text
    env = [s["env"] for s in job["steps"] if "env" in s and "GH_TOKEN" in s["env"]]
    assert env and env[0]["GH_TOKEN"] == "${{ github.token }}"


def test_release_never_echoes_secrets():
    text = RELEASE.read_text(encoding="utf-8")
    assert "secrets." not in text
    assert not re.search(r"echo[^\n]*(GH_TOKEN|github\.token)", text)


def test_release_serialised_not_cancelled():
    conc = load(RELEASE)["concurrency"]
    assert conc["group"] == "satori-release"
    assert conc["cancel-in-progress"] is False


def test_asset_names_match_build_script():
    import importlib.util

    spec = importlib.util.spec_from_file_location("build_binary_wf", REPO / "scripts" / "release" / "build_binary.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    names = mod.asset_names("1.2.3", "x86_64-unknown-linux-gnu")
    text = RELEASE.read_text(encoding="utf-8")
    assert names["alias"] in text
    assert names["versioned"].replace("1.2.3", '"$VERSION"') in text
    assert names["sbom"].replace("1.2.3", '"$VERSION"') in text


def test_gitignore_negations_track_release_files():
    paths = ["packaging/pyspector.spec", "packaging/hooks/hook-pyspector.py", "scripts/release/build_binary.py",
             "scripts/release/gates.py", "scripts/release/sbom.py", "scripts/release/simulate_release_server.py"]
    for path in paths:
        proc = subprocess.run(["git", "check-ignore", "-q", path], cwd=str(REPO))
        assert proc.returncode == 1, "%s must not be ignored" % path
    for path in ("src/pyspector/x.so", "dist/x", "build/x", "other/thing.spec"):
        proc = subprocess.run(["git", "check-ignore", "-q", path], cwd=str(REPO))
        assert proc.returncode == 0, "%s should stay ignored" % path
