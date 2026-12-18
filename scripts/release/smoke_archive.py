#!/usr/bin/env python3
"""Smoke test of a release archive on the architecture it was built for, before it is released.

Run in the release workflow on each architecture's own runner, in the playbook's image (``python:3.12-bookworm``):

* the host is the archive's architecture (an archive is never smoke-tested under emulation or on another one);
* the versioned archive and its unversioned alias are byte-identical and match their ``.sha256`` files;
* the extracted binary reports the version (``pyspector --version``);
* it scans a small project, reports itself by name and release, and finds the project's command injection.

Usage::

    smoke_archive.py --dir release-assets --version <v> --target <t>
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import List, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_binary as bb  # noqa: E402

#: A Flask view that runs a request argument through a shell: the command injection the scan must find.
FIXTURE = (
    "import subprocess\n"
    "\n"
    "from flask import Flask, request\n"
    "\n"
    "app = Flask(__name__)\n"
    "\n"
    "\n"
    "@app.route(\"/ping\")\n"
    "def ping():\n"
    "    host = request.args.get(\"host\", \"\")\n"
    "    subprocess.call(\"ping -c 1 \" + host, shell=True)\n"
    "    return \"done\"\n"
)
FIXTURE_SINK_LINE = 11


class SmokeError(RuntimeError):
    """The archive failed its smoke test; the message is user-facing."""


def check_checksums(assets: Path, version: str, target: str) -> Path:
    names = bb.asset_names(version, target)
    versioned, alias = assets / names["versioned"], assets / names["alias"]
    for archive in (versioned, alias):
        sidecar = archive.with_name(archive.name + ".sha256")
        if not archive.is_file() or not sidecar.is_file():
            raise SmokeError("missing %s or its .sha256" % archive.name)
        expected = sidecar.read_text(encoding="utf-8").splitlines()[0].split()
        if expected != [bb.sha256_file(archive), archive.name]:
            raise SmokeError("%s does not match %s" % (archive.name, sidecar.name))
    if versioned.read_bytes() != alias.read_bytes():
        raise SmokeError("%s is not a copy of %s" % (alias.name, versioned.name))
    return versioned


def extract_binary(archive: Path, dest: Path, version: str, target: str) -> Path:
    root = "pyspector-%s-%s" % (version, target)
    with tarfile.open(archive, "r:gz") as tar:
        names = sorted(member.name for member in tar.getmembers())
        expected = sorted([root, root + "/pyspector", root + "/LICENSE", root + "/NOTICE.md"])
        if names != expected:
            raise SmokeError("%s holds %s, expected %s" % (archive.name, names, expected))
        try:
            tar.extractall(dest, filter="data")
        except TypeError:  # a Python without extraction filters (before 3.9.17); the members were checked above
            tar.extractall(dest)
    binary = dest / root / "pyspector"
    if not binary.stat().st_mode & 0o111:
        raise SmokeError("the extracted pyspector is not executable")
    return binary


def run(args: List[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess:
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(cwd), "LANG": "C.UTF-8"}
    return subprocess.run(args, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout)


def smoke(assets: Path, version: str, target: str) -> List[str]:
    """Run every check; returns what passed, one line each."""
    host = bb.host_target()
    if host != target:
        raise SmokeError("this host is %s: %s is smoke-tested on its own architecture only" % (host, target))
    done = []
    archive = check_checksums(assets, version, target)
    done.append("%s and its alias match their .sha256 files" % archive.name)
    with tempfile.TemporaryDirectory(prefix="pyspector-smoke-") as tmp:
        work = Path(tmp)
        binary = extract_binary(archive, work / "extracted", version, target)
        ver = run([str(binary), "--version"], work, 120)
        if ver.returncode != 0 or ver.stdout.strip() != "pyspector %s" % version:
            raise SmokeError("--version: rc=%s out=%r err=%r" % (ver.returncode, ver.stdout, ver.stderr[-500:]))
        done.append(ver.stdout.strip())
        project = work / "project"
        project.mkdir()
        (project / "app.py").write_text(FIXTURE, encoding="utf-8")
        report_path = work / "report.json"
        scan = run([str(binary), "scan", str(project), "-f", "json", "-o", str(report_path)], work, 600)
        if scan.returncode not in (0, 1) or not report_path.is_file():
            raise SmokeError("scan: rc=%s err=%s" % (scan.returncode, (scan.stdout + scan.stderr)[-1500:]))
        report = json.loads(report_path.read_text(encoding="utf-8"))
        tool = report.get("tool") or {}
        if tool != {"name": "pyspector", "version": version}:
            raise SmokeError("the report names %r, expected pyspector %s" % (tool, version))
        found = [issue for issue in report.get("issues") or []
                 if str(issue.get("file_path", "")).endswith("app.py")
                 and issue.get("line_number") == FIXTURE_SINK_LINE]
        if not found:
            raise SmokeError("the scan missed the command injection at app.py:%d: %s"
                             % (FIXTURE_SINK_LINE, json.dumps(report.get("issues"))[:1500]))
        done.append("scan found %s at app.py:%d (%s)" % (found[0].get("rule_id"), FIXTURE_SINK_LINE,
                                                          found[0].get("severity")))
    return done


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Smoke-test a release archive on its own architecture.")
    parser.add_argument("--dir", required=True, type=Path, help="directory holding the target's release assets")
    parser.add_argument("--version", required=True)
    parser.add_argument("--target", required=True, choices=bb.SUPPORTED_TARGETS)
    args = parser.parse_args(argv)
    try:
        for line in smoke(args.dir, bb.validate_version(args.version), args.target):
            print("ok: %s" % line)
    except (SmokeError, bb.BuildError, OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
        print("smoke_archive: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
