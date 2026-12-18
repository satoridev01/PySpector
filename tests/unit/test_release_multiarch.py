"""The release of both architectures: the manifest of a multi-target release, the glibc check of a binary and the
smoke test of an archive on its own architecture (scripts/release/merge_manifests.py, glibc_check.py,
smoke_archive.py)."""
from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
RELEASE_DIR = REPO / "scripts" / "release"
X86, ARM = "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"
VERSION = "1.2.3-beta-satori.4"


def _load(name: str):
    sys.path.insert(0, str(RELEASE_DIR))
    try:
        spec = importlib.util.spec_from_file_location("%s_multiarch" % name, RELEASE_DIR / ("%s.py" % name))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path.remove(str(RELEASE_DIR))


bb = _load("build_binary")
merge = _load("merge_manifests")
glibc = _load("glibc_check")
smoke = _load("smoke_archive")


def _executable(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def package(tmp_path: Path, target: str, binary_body: str = "echo pyspector %s\n" % VERSION,
            sha: str = "c" * 40) -> Path:
    """The assets one architecture's build writes (build_binary.package_release), in release-assets-<target>."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    binary = _executable(tmp_path / ("bin-" + target), binary_body)
    lic, notice = tmp_path / "LICENSE", tmp_path / "NOTICE.md"
    lic.write_text("license\n")
    notice.write_text("notice\n")
    out = tmp_path / ("release-assets-" + target)
    bb.package_release(binary, VERSION, target, out, license_path=lic, notice_path=notice, sha=sha,
                       prefer_cyclonedx=False)
    return out


def test_both_architectures_are_supported_targets_with_the_same_asset_names():
    assert bb.SUPPORTED_TARGETS == (X86, ARM)
    names = bb.asset_names(VERSION, ARM)
    assert names["versioned"] == "pyspector-%s-%s.tar.gz" % (VERSION, ARM)
    assert names["alias"] == "pyspector-%s.tar.gz" % ARM


# -- one manifest for both architectures ------------------------------------------------------------------------

def test_the_release_manifest_lists_both_targets_and_every_asset(tmp_path):
    x86, arm = package(tmp_path, X86), package(tmp_path, ARM)
    merged = merge.merge([x86 / "manifest.json", arm / "manifest.json"])
    assert merged["version"] == VERSION and merged["git_sha"] == "c" * 40
    assert sorted(merged["targets"]) == [ARM, X86]
    for target, out in ((X86, x86), (ARM, arm)):
        own = json.loads((out / "manifest.json").read_text())
        assert merged["targets"][target] == {"binary_sha256": own["binary_sha256"], "assets": own["assets"]}
        for name in own["assets"]:
            assert merged["assets"][name]["sha256"] == bb.sha256_file(out / name)
    assert len(merged["assets"]) == 6 and "target" not in merged


def test_merge_main_writes_the_manifest(tmp_path):
    x86, arm = package(tmp_path, X86), package(tmp_path, ARM)
    out = tmp_path / "manifest.json"
    assert merge.main(["--out", str(out), str(x86 / "manifest.json"), str(arm / "manifest.json")]) == 0
    assert sorted(json.loads(out.read_text())["targets"]) == [ARM, X86]


def test_builds_that_disagree_or_repeat_a_target_are_not_merged(tmp_path):
    x86 = package(tmp_path, X86)
    other = package(tmp_path / "other", ARM, sha="d" * 40)
    with pytest.raises(merge.MergeError, match="disagree on git_sha"):
        merge.merge([x86 / "manifest.json", other / "manifest.json"])
    with pytest.raises(merge.MergeError, match="two builds"):
        merge.merge([x86 / "manifest.json", x86 / "manifest.json"])
    with pytest.raises(merge.MergeError, match="at least two"):
        merge.merge([x86 / "manifest.json"])


def test_an_asset_that_no_longer_matches_its_manifest_is_not_merged(tmp_path):
    x86, arm = package(tmp_path, X86), package(tmp_path, ARM)
    (arm / bb.asset_names(VERSION, ARM)["alias"]).write_bytes(b"something else")
    with pytest.raises(merge.MergeError, match="does not match its manifest"):
        merge.merge([x86 / "manifest.json", arm / "manifest.json"])


# -- the glibc a binary requires --------------------------------------------------------------------------------

OBJDUMP_P = """
pyspector:     file format elf64-littleaarch64

Dynamic Section:
  NEEDED               libc.so.6

Version definitions:
1 0x01 0x0a2a4b5c  libfoo.so
2 0x00 0x0d696918  GLIBC_2.99

Version References:
  required from libdl.so.2:
    0x0d696917 0x00 05 GLIBC_2.17
  required from libc.so.6:
    0x06969194 0x00 04 GLIBC_2.34
    0x0d696914 0x00 03 GLIBC_2.17
    0x09691a75 0x00 02 GLIBC_PRIVATE
"""


def test_the_versions_a_file_requires_come_from_its_version_references_only():
    assert glibc.version_references(OBJDUMP_P) == {(2, 17), (2, 34)}       # not 2.99, which it defines
    assert glibc.version_references("no sections\n") == set()


def fake_objdump(tmp_path: Path, newest: str) -> Path:
    return _executable(tmp_path / "objdump", 'printf "Version References:\\n  required from libc.so.6:\\n'
                                             '    0x1 0x00 02 GLIBC_2.17\\n    0x2 0x00 03 GLIBC_%s\\n"\n' % newest)


def test_a_requirement_newer_than_the_limit_fails_the_check(tmp_path, monkeypatch):
    binary = tmp_path / "pyspector"
    binary.write_bytes(b"\x7fELF fake")
    monkeypatch.setattr(glibc, "bundled_elf_files", lambda b, dest: [])
    ok, newest = glibc.check(binary, (2, 36), objdump=str(fake_objdump(tmp_path, "2.34")))
    assert ok and newest == {"pyspector (bootloader)": (2, 34)}
    ok, newest = glibc.check(binary, (2, 36), objdump=str(fake_objdump(tmp_path, "2.38")))
    assert not ok and newest["pyspector (bootloader)"] == (2, 38)


def test_the_check_reads_the_binary_of_a_release_archive_and_every_file_it_bundles(tmp_path, monkeypatch, capsys):
    out = package(tmp_path, ARM)
    archive = out / bb.asset_names(VERSION, ARM)["versioned"]
    seen = []

    def bundled(binary, dest):
        seen.append(binary.read_text())
        lib = dest / "libpython3.12.so.1.0"
        lib.write_bytes(b"\x7fELF lib")
        return [("libpython3.12.so.1.0", lib)]

    monkeypatch.setattr(glibc, "bundled_elf_files", bundled)
    objdump = str(fake_objdump(tmp_path, "2.36"))
    assert glibc.main(["--max-glibc", "2.36", "--objdump", objdump, str(archive)]) == 0
    assert seen == ["#!/bin/sh\necho pyspector %s\n" % VERSION]
    report = capsys.readouterr().out
    assert "libpython3.12.so.1.0" in report and "2 files require glibc, the newest 2.36 (limit 2.36): ok" in report
    assert glibc.main(["--max-glibc", "2.35", "--objdump", objdump, str(archive)]) == 1
    assert "TOO NEW" in capsys.readouterr().out


def test_without_pyinstaller_the_bundled_files_cannot_be_read(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "PyInstaller.archive.readers", None)
    with pytest.raises(glibc.CheckError, match="needs PyInstaller"):
        glibc.bundled_elf_files(tmp_path / "pyspector", tmp_path)


# -- the smoke test of an archive -------------------------------------------------------------------------------

#: What the release binary does for the smoke test: its version, and a scan report naming itself and the fixture's
#: command injection.
FAKE_PYSPECTOR = """
if [ "$1" = "--version" ]; then echo "pyspector %(version)s"; exit 0; fi
if [ "$1" = "scan" ]; then
  out="$6"
  printf '{"tool": {"name": "pyspector", "version": "%(version)s"}, "issues": [{"rule_id": "PY102", "file_path": "%%s/app.py", "line_number": %(line)d, "severity": "Critical"}]}' "$2" > "$out"
  exit 1
fi
exit 2
"""


def assets(tmp_path: Path, target: str, version: str = VERSION, line: int = 11, reported: str = VERSION) -> Path:
    body = FAKE_PYSPECTOR % {"version": reported, "line": line}
    body = body.replace('echo "pyspector %s"' % reported, 'echo "pyspector %s"' % version)
    return package(tmp_path, target, binary_body=body)


@pytest.mark.skipif(os.name == "nt", reason="runs a shell script as the binary")
def test_an_archive_passes_its_smoke_test_on_its_own_architecture(tmp_path, monkeypatch):
    out = assets(tmp_path, ARM)
    monkeypatch.setattr(smoke.bb, "host_target", lambda: ARM)
    done = smoke.smoke(out, VERSION, ARM)
    assert done[1] == "pyspector %s" % VERSION and done[2] == "scan found PY102 at app.py:11 (Critical)"
    monkeypatch.setattr(smoke.bb, "host_target", lambda: X86)
    with pytest.raises(smoke.SmokeError, match="its own architecture"):
        smoke.smoke(out, VERSION, ARM)


@pytest.mark.skipif(os.name == "nt", reason="runs a shell script as the binary")
def test_the_smoke_test_fails_on_a_tampered_alias_a_missed_finding_or_another_release(tmp_path, monkeypatch):
    monkeypatch.setattr(smoke.bb, "host_target", lambda: X86)
    tampered = assets(tmp_path / "a", X86)
    alias = tampered / bb.asset_names(VERSION, X86)["alias"]
    alias.write_bytes(alias.read_bytes() + b"x")
    with pytest.raises(smoke.SmokeError, match="does not match"):
        smoke.smoke(tampered, VERSION, X86)
    with pytest.raises(smoke.SmokeError, match="missed the command injection"):
        smoke.smoke(assets(tmp_path / "b", X86, line=3), VERSION, X86)
    with pytest.raises(smoke.SmokeError, match="the report names"):
        smoke.smoke(assets(tmp_path / "c", X86, reported="0.0.1"), VERSION, X86)
