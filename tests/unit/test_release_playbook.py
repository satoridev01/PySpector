"""Playbook tests: YAML structure plus REAL execution of its install/test shell against a simulated
GitHub release server (success, tampered checksum, missing asset, unsupported architecture)."""
from __future__ import annotations

import importlib.util
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

REPO = Path(__file__).resolve().parents[2]
PLAYBOOK = Path(os.environ.get(
    "PYSPECTOR_PLAYBOOK",
    REPO.parent / "satori" / "playbooks" / "code" / "python" / "pyspector.yml",
))
RELEASE_DIR = REPO / "scripts" / "release"
LATEST = "https://github.com/satoridev01/PySpector/releases/latest/download"
TARGET = "x86_64-unknown-linux-gnu"
ARCHIVE = "pyspector-%s.tar.gz" % TARGET

pytestmark = pytest.mark.skipif(shutil.which("bash") is None or shutil.which("curl") is None,
                                reason="needs bash and curl")


def _load(name):
    sys.path.insert(0, str(RELEASE_DIR))
    try:
        spec = importlib.util.spec_from_file_location("%s_pb" % name, RELEASE_DIR / ("%s.py" % name))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path.remove(str(RELEASE_DIR))


bb = _load("build_binary")
sim = _load("simulate_release_server")
PLAY = yaml.safe_load(PLAYBOOK.read_text(encoding="utf-8"))
INSTALL = PLAY["install"]["run"][1]
TEST = PLAY["test"]["run"][0]


def test_playbook_structure():
    s = PLAY["settings"]
    assert s["cpu"] == 8192 and s["memory"] == 16384 and s["timeout"] == 3600
    assert s["image"].startswith("python:")
    assert PLAY["install"]["setShell"] is True and PLAY["test"]["assertReturnCode"] == 0
    text = PLAYBOOK.read_text(encoding="utf-8")
    assert "# python + curl + tar + git" in text  # image choice is justified in the file
    assert PLAYBOOK.as_posix().endswith("playbooks/code/python/pyspector.yml")


def test_install_is_hardened_and_has_no_jq_or_api():
    assert "--proto '=https' --tlsv1.2" in INSTALL
    assert LATEST in INSTALL
    assert "sed -n '1p'" in INSTALL and "sha256sum -c -" in INSTALL
    assert "$HOME/.pyspector/bin" in INSTALL
    assert "jq" not in INSTALL and "api.github.com" not in INSTALL
    assert INSTALL.count("curl ") == 2 and "-fsSL" in INSTALL
    assert "x86_64-unknown-linux-gnu" in INSTALL


def test_test_step_contract():
    for needle in ("pyspector --version", "docker info", "/.dockerenv", "SATORI_CONTAINER", "PYSPECTOR_DISPOSABLE=1",
                   "PYSPECTOR_VERIFY_PROGRESS=1", "--verify strict", "--fix", "--allow-incomplete", "--json",
                   "scan ."):
        assert needle in TEST, needle
    # the report reaches Satori's verification-aware parser (the name and --json PySpector's online sync uses);
    # "-f json" would select the parser that keeps only rule, file and line
    assert "pyspector-jsspector-compat scan . --json" in TEST and "-f json" not in TEST
    assert "--runtime" in TEST and "exit 2" in TEST
    for forbidden in ("corpus", "git push", "evolve"):
        assert forbidden not in TEST.replace("# Reads the stable corpus bundled in the binary; Satori jobs never write to it.", "")


# --------------------------------------------------------------------------------------- execution
def _shim(path: Path, body: str) -> None:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.fixture()
def env(tmp_path):
    shims = tmp_path / "shims"
    shims.mkdir()
    real_uname = shutil.which("uname")
    _shim(shims / "uname", 'if [ "$1" = "-m" ]; then echo "${FAKE_UNAME_M:-x86_64}"; else exec %s "$@"; fi\n' % real_uname)
    if shutil.which("sha256sum") is None:
        _shim(shims / "sha256sum", 'exec shasum -a 256 "$@"\n')
    home = tmp_path / "home"
    home.mkdir()
    e = dict(os.environ)
    e.update(HOME=str(home), PATH="%s:%s" % (shims, os.environ["PATH"]), TMPDIR=str(tmp_path))
    e.pop("SATORI_CONTAINER", None)
    return e


@pytest.fixture()
def release_dir(tmp_path):
    rel = tmp_path / "release"
    rel.mkdir()
    fake = tmp_path / "pyspector-fake"
    fake.write_text("#!/bin/sh\necho 'pyspector 0.0.0'\n")
    lic = tmp_path / "LICENSE"
    lic.write_text("x")
    root = "pyspector-0.0.0-%s" % TARGET
    bb.create_archive(rel / ARCHIVE, root, {"pyspector": fake, "LICENSE": lic}, executables=["pyspector"])
    bb.write_sha256_file(rel / ARCHIVE)
    return rel


def run_install(env, base_url, tmp_path):
    script = INSTALL
    assert LATEST in script
    script = script.replace(LATEST, base_url)
    assert "--proto '=https' --tlsv1.2" in script
    script = script.replace("--proto '=https' --tlsv1.2", "--proto '=http'")  # local server is plain http
    return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=120, cwd=str(tmp_path))


def installed(env):
    return Path(env["HOME"]) / ".pyspector" / "bin" / "pyspector"


def test_install_succeeds_against_simulated_release(env, release_dir, tmp_path):
    with sim.ReleaseServer(release_dir, tag="v0.0.0-satori") as srv:
        proc = run_install(env, srv.latest_url, tmp_path)
        assert proc.returncode == 0, proc.stderr
        requested = srv.requests
    assert any(r.endswith("/releases/latest/download/" + ARCHIVE) for r in requested)
    assert any(r.endswith("/releases/latest/download/" + ARCHIVE + ".sha256") for r in requested)
    binary = installed(env)
    assert binary.is_file() and os.access(binary, os.X_OK)
    out = subprocess.run([str(binary), "--version"], capture_output=True, text=True)
    assert out.stdout.strip() == "pyspector 0.0.0"
    alias = binary.parent / "pyspector-jsspector-compat"          # the name the test step runs the scan under
    assert alias.resolve() == binary.resolve()
    leftovers = [p for p in tmp_path.iterdir() if p.name.startswith("tmp.")]
    assert leftovers == []  # the install temp dir is cleaned up


def test_install_fails_on_tampered_checksum(env, release_dir, tmp_path):
    with sim.ReleaseServer(release_dir, tag="v0.0.0-satori", tamper_checksums=True) as srv:
        proc = run_install(env, srv.latest_url, tmp_path)
    assert proc.returncode != 0
    assert "FAILED" in (proc.stdout + proc.stderr) or "did NOT match" in (proc.stdout + proc.stderr)
    assert not installed(env).exists()


def test_install_fails_on_corrupted_archive(env, release_dir, tmp_path):
    (release_dir / ARCHIVE).write_bytes(b"not the archive that was checksummed")
    with sim.ReleaseServer(release_dir, tag="v0.0.0-satori") as srv:
        proc = run_install(env, srv.latest_url, tmp_path)
    assert proc.returncode != 0
    assert not installed(env).exists()


@pytest.mark.parametrize("missing", [ARCHIVE, ARCHIVE + ".sha256"])
def test_install_fails_on_missing_asset(env, release_dir, tmp_path, missing):
    with sim.ReleaseServer(release_dir, tag="v0.0.0-satori", missing=[missing]) as srv:
        proc = run_install(env, srv.latest_url, tmp_path)
    assert proc.returncode != 0
    assert not installed(env).exists()


@pytest.mark.parametrize("arch", ["aarch64", "arm64", "riscv64"])
def test_install_refuses_unsupported_architecture(env, release_dir, tmp_path, arch):
    env["FAKE_UNAME_M"] = arch
    with sim.ReleaseServer(release_dir, tag="v0.0.0-satori") as srv:
        proc = run_install(env, srv.latest_url, tmp_path)
        assert srv.requests == []  # refused before any network access
    assert proc.returncode == 2
    assert "unsupported PySpector architecture" in proc.stderr
    assert not installed(env).exists()


def test_simulator_serves_versioned_path_and_rejects_traversal(release_dir):
    import urllib.error
    import urllib.request

    with sim.ReleaseServer(release_dir, tag="v0.0.0-satori") as srv:
        url = "%s/satoridev01/PySpector/releases/download/v0.0.0-satori/%s" % (srv.base_url, ARCHIVE)
        assert urllib.request.urlopen(url).status == 200
        for bad in ("%s/satoridev01/PySpector/releases/download/v9.9.9-satori/%s" % (srv.base_url, ARCHIVE),
                    "%s/_objects/v0.0.0-satori/..%%2Fsecret" % srv.base_url):
            with pytest.raises(urllib.error.HTTPError) as err:
                urllib.request.urlopen(bad)
            assert err.value.code == 404


# ------------------------------------------------------------------------------ test-step runtime
def run_test_step(env, tmp_path, docker_ok, satori_container):
    bindir = Path(env["HOME"]) / ".pyspector" / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    _shim(bindir / "pyspector",
          'echo "ARGS: $*"; echo "DISPOSABLE=${PYSPECTOR_DISPOSABLE:-unset} PROGRESS=${PYSPECTOR_VERIFY_PROGRESS:-unset}"\n')
    (bindir / "pyspector-jsspector-compat").symlink_to(bindir / "pyspector")     # as the install step leaves it
    shims = Path(env["PATH"].split(":")[0])
    _shim(shims / "docker", "exit %d\n" % (0 if docker_ok else 1))
    if satori_container:
        env["SATORI_CONTAINER"] = "True"
    return subprocess.run(["bash", "-c", TEST], env=env, capture_output=True, text=True, timeout=60, cwd=str(tmp_path))


def test_step_prefers_docker_runtime(env, tmp_path):
    proc = run_test_step(env, tmp_path, docker_ok=True, satori_container=False)
    assert proc.returncode == 0, proc.stderr
    assert "ARGS: scan . --json --verify strict --fix --allow-incomplete --runtime docker" in proc.stdout
    assert "DISPOSABLE=unset PROGRESS=1" in proc.stdout


def test_step_uses_disposable_local_in_satori_container(env, tmp_path):
    proc = run_test_step(env, tmp_path, docker_ok=False, satori_container=True)
    assert proc.returncode == 0, proc.stderr
    assert "--runtime local" in proc.stdout and "DISPOSABLE=1" in proc.stdout


def test_step_refuses_without_docker_or_disposable_container(env, tmp_path):
    if Path("/.dockerenv").exists():
        pytest.skip("running inside a container: /.dockerenv makes local mode legitimate")
    proc = run_test_step(env, tmp_path, docker_ok=False, satori_container=False)
    assert proc.returncode == 2
    assert "refuses to run untrusted repository code on the host" in proc.stderr
    assert "ARGS: scan" not in proc.stdout
