"""Tests for scripts/release/build_binary.py and sbom.py (archive layout, determinism, checksums)."""
from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO / "scripts" / "release"
TARGET = "x86_64-unknown-linux-gnu"


def _load(name: str):
    sys.path.insert(0, str(RELEASE_DIR))
    try:
        spec = importlib.util.spec_from_file_location("%s_under_test" % name, RELEASE_DIR / ("%s.py" % name))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path.remove(str(RELEASE_DIR))


bb = _load("build_binary")
sbom = _load("sbom")

CARGO_LOCK = """\
version = 3

[[package]]
name = "pyspector"
version = "0.2.2"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "%s"
""" % ("a" * 64)


@pytest.fixture()
def inputs(tmp_path):
    binary = tmp_path / "pyspector.bin"
    binary.write_bytes(b"#!/bin/sh\necho pyspector 1.2.3\n")
    lic = tmp_path / "LICENSE"
    lic.write_text("license text\n")
    notice = tmp_path / "NOTICE.md"
    notice.write_text("notice text\n")
    lock = tmp_path / "Cargo.lock"
    lock.write_text(CARGO_LOCK)
    corpus = tmp_path / "corpus"
    (corpus / "a").mkdir(parents=True)
    (corpus / "a" / "r.json").write_text("{}")
    return dict(binary=binary, license_path=lic, notice_path=notice, cargo_lock=lock, corpus_dir=corpus)


def package(tmp_path, inputs, name="out", **kw):
    out = tmp_path / name
    manifest = bb.package_release(
        inputs["binary"], "1.2.3", TARGET, out, license_path=inputs["license_path"],
        notice_path=inputs["notice_path"], cargo_lock=inputs["cargo_lock"], corpus_dir=inputs["corpus_dir"],
        sha="b" * 40, prefer_cyclonedx=False, **kw)
    return out, manifest


def sha_tool():
    for cmd in (["sha256sum", "-c", "-"], ["shasum", "-a", "256", "-c", "-"]):
        if shutil.which(cmd[0]):
            return cmd
    pytest.skip("no sha256sum/shasum")


def test_asset_names():
    names = bb.asset_names("1.2.3", TARGET)
    assert names["versioned"] == "pyspector-1.2.3-%s.tar.gz" % TARGET
    assert names["alias"] == "pyspector-%s.tar.gz" % TARGET
    assert names["versioned_sha256"] == names["versioned"] + ".sha256"
    assert names["sbom"] == names["versioned"] + ".cdx.json"


def test_archive_layout(tmp_path, inputs):
    out, _ = package(tmp_path, inputs)
    names = bb.asset_names("1.2.3", TARGET)
    with tarfile.open(out / names["versioned"]) as tar:
        members = tar.getmembers()
    root = "pyspector-1.2.3-%s" % TARGET
    assert [m.name for m in members] == [root, root + "/LICENSE", root + "/NOTICE.md", root + "/pyspector"]
    by_name = {m.name: m for m in members}
    assert by_name[root + "/pyspector"].mode == 0o755
    assert by_name[root + "/LICENSE"].mode == 0o644
    assert by_name[root].isdir()
    for member in members:
        assert member.uid == 0 and member.gid == 0 and member.uname == "" and member.gname == ""
        assert member.mtime == bb.DEFAULT_EPOCH


def test_archive_is_deterministic_and_alias_identical(tmp_path, inputs):
    out1, _ = package(tmp_path, inputs, "o1")
    os.utime(inputs["binary"], (12345, 12345))  # file metadata must not leak into the archive
    out2, _ = package(tmp_path, inputs, "o2")
    names = bb.asset_names("1.2.3", TARGET)
    assert (out1 / names["versioned"]).read_bytes() == (out2 / names["versioned"]).read_bytes()
    assert (out1 / names["alias"]).read_bytes() == (out1 / names["versioned"]).read_bytes()
    raw = (out1 / names["versioned"]).read_bytes()
    assert raw[:2] == b"\x1f\x8b" and raw[4:8] == b"\x00\x00\x00\x00"  # gzip mtime 0
    assert gzip.decompress(raw)  # valid stream


def test_sha256_file_format_and_verification(tmp_path, inputs):
    out, _ = package(tmp_path, inputs)
    names = bb.asset_names("1.2.3", TARGET)
    for asset, sidecar in ((names["versioned"], names["versioned_sha256"]), (names["alias"], names["alias_sha256"])):
        text = (out / sidecar).read_text()
        first = text.splitlines()[0]
        digest = hashlib.sha256((out / asset).read_bytes()).hexdigest()
        assert first == "%s  %s" % (digest, asset)
        proc = subprocess.run(sha_tool(), input=first + "\n", cwd=str(out), capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr
    # tampering is detected
    (out / names["alias"]).write_bytes(b"tampered")
    first = (out / names["alias_sha256"]).read_text().splitlines()[0]
    proc = subprocess.run(sha_tool(), input=first + "\n", cwd=str(out), capture_output=True, text=True)
    assert proc.returncode != 0


def test_manifest_contents(tmp_path, inputs):
    out, manifest = package(tmp_path, inputs)
    on_disk = json.loads((out / "manifest.json").read_text())
    assert on_disk == manifest
    names = bb.asset_names("1.2.3", TARGET)
    assert manifest["version"] == "1.2.3" and manifest["target"] == TARGET
    assert manifest["git_sha"] == "b" * 40
    assert manifest["assets"][names["versioned"]]["sha256"] == manifest["assets"][names["alias"]]["sha256"]
    assert manifest["assets"][names["sbom"]]["generator"] == "in-repo"
    assert manifest["binary_sha256"] == hashlib.sha256(inputs["binary"].read_bytes()).hexdigest()
    assert len(manifest["corpus_manifest_hash"]) == 64


def test_corpus_hash_changes_with_content(tmp_path, inputs):
    before = bb.corpus_manifest_hash(inputs["corpus_dir"])
    assert before == bb.corpus_manifest_hash(inputs["corpus_dir"])
    (inputs["corpus_dir"] / "a" / "r.json").write_text('{"x": 1}')
    assert bb.corpus_manifest_hash(inputs["corpus_dir"]) != before
    assert bb.corpus_manifest_hash(None) == bb.corpus_manifest_hash(tmp_path / "missing")


def test_sbom_shape_and_content(tmp_path, inputs):
    out, _ = package(tmp_path, inputs)
    doc = json.loads((out / bb.asset_names("1.2.3", TARGET)["sbom"]).read_text())
    sbom.validate_sbom_shape(doc)
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["metadata"]["component"]["version"] == "1.2.3"
    purls = [c["purl"] for c in doc["components"]]
    assert purls == sorted(purls)
    assert "pkg:cargo/serde@1.0.200" in purls
    assert not any(p.startswith("pkg:cargo/pyspector@") for p in purls)  # workspace crate skipped
    assert any(p.startswith("pkg:pypi/click@") for p in purls)


def test_sbom_is_deterministic():
    a = sbom.build_inrepo_sbom("1.2.3", TARGET, epoch=0)
    b = sbom.build_inrepo_sbom("1.2.3", TARGET, epoch=0)
    assert a == b
    assert a["serialNumber"].startswith("urn:uuid:")


@pytest.mark.parametrize("doc", [
    [],
    {"bomFormat": "SPDX", "specVersion": "1.5", "components": []},
    {"bomFormat": "CycloneDX", "specVersion": "five", "components": []},
    {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": "x"},
    {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library"}]},
    {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "nope", "components": []},
    {"bomFormat": "CycloneDX", "specVersion": "1.5",
     "components": [{"type": "library", "name": "a", "bom-ref": "r"}, {"type": "library", "name": "b", "bom-ref": "r"}]},
])
def test_sbom_validator_rejects_bad_documents(doc):
    with pytest.raises(ValueError):
        sbom.validate_sbom_shape(doc)


def test_version_and_tag_policy():
    assert bb.validate_version("1.2.3") == "1.2.3"
    assert bb.validate_version("1.2.3-rc.1") == "1.2.3-rc.1"
    for bad in ("1.2", "v1.2.3", "1.2.3.4", "", "1.2.3; rm -rf /"):
        with pytest.raises(bb.BuildError):
            bb.validate_version(bad)
    # PySpector's version with our branch appended, as the release tag v0.2.2-beta-satori gives it
    assert bb.validate_version("0.2.2-beta-satori") == "0.2.2-beta-satori"
    assert bb.validate_version("0.2.2-beta-satori.2") == "0.2.2-beta-satori.2"


def test_resolve_target(monkeypatch):
    monkeypatch.setattr(bb, "host_target", lambda: "aarch64-apple-darwin")
    assert bb.resolve_target("host") == "aarch64-apple-darwin"
    with pytest.raises(bb.BuildError, match="cross-compile"):
        bb.resolve_target(TARGET)
    monkeypatch.setattr(bb, "host_target", lambda: TARGET)
    assert bb.resolve_target(TARGET) == TARGET


def test_package_rejects_missing_inputs_and_bad_version(tmp_path, inputs):
    with pytest.raises(bb.BuildError):
        bb.package_release(tmp_path / "nope", "1.2.3", TARGET, tmp_path / "o", license_path=inputs["license_path"],
                           notice_path=inputs["notice_path"], prefer_cyclonedx=False)
    with pytest.raises(bb.BuildError):
        bb.package_release(inputs["binary"], "banana", TARGET, tmp_path / "o", license_path=inputs["license_path"],
                           notice_path=inputs["notice_path"], prefer_cyclonedx=False)


def test_main_with_prebuilt_binary(tmp_path, inputs, monkeypatch):
    out = tmp_path / "cli-out"
    monkeypatch.setattr(bb, "host_target", lambda: TARGET)
    rc = bb.main(["--version", "1.2.3", "--out", str(out), "--binary", str(inputs["binary"]), "--skip-verify"])
    assert rc == 0
    assert (out / ("pyspector-%s.tar.gz" % TARGET)).is_file()
    assert bb.main(["--version", "nope", "--out", str(out)]) == 1
    monkeypatch.setattr(bb, "host_target", lambda: "aarch64-apple-darwin")
    assert bb.main(["--version", "1.2.3", "--out", str(out), "--target", TARGET]) == 1


def test_verify_binary_detects_wrong_version(tmp_path):
    fake = tmp_path / "pyspector"
    fake.write_text("#!/bin/sh\necho pyspector 9.9.9\n")
    fake.chmod(0o755)
    with pytest.raises(bb.BuildError, match="mismatch"):
        bb.verify_binary(fake, "1.2.3")


@pytest.mark.skipif(os.environ.get("PYSPECTOR_TEST_BUILD_BINARY") != "1",
                    reason="heavy PyInstaller build; set PYSPECTOR_TEST_BUILD_BINARY=1")
def test_real_binary_build_runs_standalone(tmp_path):
    out = tmp_path / "real"
    host = bb.host_target()
    proc = subprocess.run([sys.executable, str(RELEASE_DIR / "build_binary.py"), "--version", "0.0.1",
                           "--out", str(out)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr[-3000:]
    extract = tmp_path / "x"
    extract.mkdir()
    with tarfile.open(out / ("pyspector-%s.tar.gz" % host)) as tar:
        tar.extractall(str(extract))
    binary = next(extract.glob("*/pyspector"))
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    assert subprocess.run([str(binary), "--version"], capture_output=True, text=True, env=env).stdout.strip() == "pyspector 0.0.1"
    # not under tmp_path: pytest's test_* directory names match the scanner's default **/test_*.py exclusion
    with tempfile.TemporaryDirectory(prefix="pyspector-proj-") as project:
        Path(project, "app.py").write_text("def f(x):\n    eval(x)\n")
        scan = subprocess.run([str(binary), "scan", project, "-f", "json", "--msg=False"],
                              capture_output=True, text=True, env=env)
    report = json.loads(scan.stdout[scan.stdout.index("{"):])
    assert any(i["rule_id"] == "PY001" for i in report["issues"])
