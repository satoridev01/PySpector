#!/usr/bin/env python3
"""Build the standalone ``pyspector`` binary and its release assets.

Outputs in ``--out`` (``<v>`` = version, ``<t>`` = target triple)::

    pyspector-<v>-<t>.tar.gz            pyspector-<v>-<t>/{pyspector,LICENSE,NOTICE.md}
    pyspector-<t>.tar.gz                UNVERSIONED alias, identical bytes (``releases/latest/download``)
    pyspector-<v>-<t>.tar.gz.sha256     first line exactly ``<hex>  <filename>`` (sha256sum -c format)
    pyspector-<t>.tar.gz.sha256         same for the alias filename
    pyspector-<v>-<t>.tar.gz.cdx.json   CycloneDX SBOM
    manifest.json                       version, git sha, target, sha256s, corpus manifest hash (a release of
                                        several targets publishes them merged: merge_manifests.py)

Invariants: archives are deterministic (sorted entries, fixed mtime/uid/gid/uname/gname, gzip
mtime 0), so the same binary always yields the same sha256; the alias is a byte copy of the
versioned archive; PyInstaller cannot cross-compile, so a target other than the host fails
loudly instead of producing a mislabelled binary; the built binary must report ``--version`` equal
to the requested version and pass ``--self-test`` before anything is packaged.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))
import sbom  # noqa: E402

#: The release builds each target on its own architecture (PyInstaller does not cross-compile).
SUPPORTED_TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")
DEFAULT_EPOCH = 315532800  # 1980-01-01: archive/zip-safe, fixed
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?$")


class BuildError(RuntimeError):
    """A release build step failed; the message is user-facing."""


def host_target() -> str:
    """Rust-style target triple of the machine running this script."""
    system = platform.system()
    machine = platform.machine().lower()
    arch = {"x86_64": "x86_64", "amd64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}.get(machine)
    if arch is None:
        raise BuildError("unsupported host architecture: %s" % machine)
    if system == "Linux":
        return "%s-unknown-linux-gnu" % arch
    if system == "Darwin":
        return "%s-apple-darwin" % arch
    if system == "Windows":
        return "%s-pc-windows-msvc" % arch
    raise BuildError("unsupported host OS: %s" % system)


def resolve_target(requested: str) -> str:
    """Map ``host`` to the host triple; reject targets that cannot be built on this machine."""
    target = host_target() if requested == "host" else requested
    if requested != "host" and target != host_target():
        raise BuildError(
            "cannot build target %s on host %s (PyInstaller does not cross-compile)"
            % (target, host_target())
        )
    return target


def validate_version(version: str) -> str:
    if not VERSION_RE.match(version):
        raise BuildError("version must be MAJOR.MINOR.PATCH (optionally -prerelease), got %r" % version)
    return version


def asset_names(version: str, target: str) -> Dict[str, str]:
    versioned = "pyspector-%s-%s.tar.gz" % (version, target)
    alias = "pyspector-%s.tar.gz" % target
    return {
        "versioned": versioned,
        "alias": alias,
        "versioned_sha256": versioned + ".sha256",
        "alias_sha256": alias + ".sha256",
        "sbom": versioned + ".cdx.json",
        "manifest": "manifest.json",
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_sha256_file(asset: Path) -> Path:
    """Write ``<asset>.sha256`` as ``<hex>  <basename>\\n`` (the format ``sha256sum -c`` reads)."""
    sidecar = asset.with_name(asset.name + ".sha256")
    sidecar.write_text("%s  %s\n" % (sha256_file(asset), asset.name), encoding="utf-8")
    return sidecar


def _tarinfo(name: str, size: int, mode: int, epoch: int, kind: bytes = tarfile.REGTYPE) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = mode
    info.mtime = epoch
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.type = kind
    return info


def create_archive(
    dest: Path,
    root_dir: str,
    files: Dict[str, Path],
    *,
    executables: Optional[List[str]] = None,
    epoch: int = DEFAULT_EPOCH,
) -> None:
    """Write a deterministic ``.tar.gz``: *files* maps member name (under *root_dir*) -> source path."""
    executables = executables or []
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        directory = _tarinfo(root_dir, 0, 0o755, epoch, tarfile.DIRTYPE)
        tar.addfile(directory)
        for name in sorted(files):
            data = Path(files[name]).read_bytes()
            mode = 0o755 if name in executables else 0o644
            tar.addfile(_tarinfo("%s/%s" % (root_dir, name), len(data), mode, epoch), io.BytesIO(data))
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(dest, "wb") as out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=9) as gz:
            gz.write(raw.getvalue())


def corpus_manifest_hash(corpus_dir: Optional[Path]) -> str:
    """sha256 over sorted ``relpath NUL file-sha256`` lines of every file under *corpus_dir*."""
    digest = hashlib.sha256()
    if corpus_dir is not None and Path(corpus_dir).is_dir():
        base = Path(corpus_dir)
        for path in sorted(p for p in base.rglob("*") if p.is_file() and "__pycache__" not in p.parts):
            digest.update(("%s\0%s\n" % (path.relative_to(base).as_posix(), sha256_file(path))).encode())
    return digest.hexdigest()


def locate_package_dir() -> Optional[Path]:
    """Directory of the importable ``pyspector`` package (source tree or site-packages)."""
    import importlib.util

    spec = importlib.util.find_spec("pyspector")
    if spec and spec.submodule_search_locations:
        return Path(list(spec.submodule_search_locations)[0])
    return None


def git_sha(repo: Path = REPO) -> str:
    env_sha = os.environ.get("GITHUB_SHA")
    if env_sha and re.match(r"^[0-9a-f]{40}$", env_sha):
        return env_sha
    try:
        out = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                             text=True, timeout=30)
        sha = out.stdout.strip()
        return sha if out.returncode == 0 and re.match(r"^[0-9a-f]{40}$", sha) else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def build_with_pyinstaller(python: str, version: str, workdir: Path) -> Path:
    """Run PyInstaller on packaging/pyspector.spec and return the produced binary path."""
    info = workdir / "_build_info.json"
    info.write_text(json.dumps({"version": version}) + "\n", encoding="utf-8")
    env = dict(os.environ, PYSPECTOR_BUILD_INFO=str(info), PYSPECTOR_BUILD_VERSION=version,
               SOURCE_DATE_EPOCH=os.environ.get("SOURCE_DATE_EPOCH", str(DEFAULT_EPOCH)))
    cmd = [python, "-m", "PyInstaller", "--noconfirm", "--clean", "--distpath", str(workdir / "dist"),
           "--workpath", str(workdir / "work"), str(REPO / "packaging" / "pyspector.spec")]
    proc = subprocess.run(cmd, env=env, cwd=str(workdir), capture_output=True, text=True)
    if proc.returncode != 0:
        raise BuildError("PyInstaller failed (%d):\n%s" % (proc.returncode, (proc.stdout + proc.stderr)[-4000:]))
    binary = workdir / "dist" / ("pyspector.exe" if os.name == "nt" else "pyspector")
    if not binary.is_file():
        raise BuildError("PyInstaller did not produce %s" % binary)
    return binary


def verify_binary(binary: Path, version: str) -> None:
    """The binary must run standalone, report *version* and pass its bundle self-test."""
    env = {"PATH": "/usr/bin:/bin", "HOME": str(binary.parent)}
    ver = subprocess.run([str(binary), "--version"], capture_output=True, text=True, env=env, timeout=120)
    if ver.returncode != 0 or ver.stdout.strip() != "pyspector %s" % version:
        raise BuildError("binary --version mismatch: rc=%s out=%r err=%r" % (ver.returncode, ver.stdout, ver.stderr[-500:]))
    selftest = subprocess.run([str(binary), "--self-test"], capture_output=True, text=True, env=env, timeout=300)
    if selftest.returncode != 0:
        raise BuildError("binary --self-test failed: %s" % (selftest.stdout + selftest.stderr)[-1500:])


def package_release(
    binary: Path,
    version: str,
    target: str,
    out_dir: Path,
    *,
    license_path: Path = REPO / "LICENSE",
    notice_path: Path = REPO / "NOTICE.md",
    corpus_dir: Optional[Path] = None,
    cargo_lock: Optional[Path] = None,
    python: Optional[str] = None,
    sha: Optional[str] = None,
    epoch: Optional[int] = None,
    prefer_cyclonedx: bool = True,
) -> Dict[str, Any]:
    """Create every release asset from an already built *binary*; returns the manifest dict."""
    validate_version(version)
    epoch = DEFAULT_EPOCH if epoch is None else epoch
    names = asset_names(version, target)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for needed in (binary, license_path, notice_path):
        if not Path(needed).is_file():
            raise BuildError("missing input file: %s" % needed)

    versioned = out_dir / names["versioned"]
    create_archive(
        versioned,
        "pyspector-%s-%s" % (version, target),
        {"pyspector": Path(binary), "LICENSE": Path(license_path), "NOTICE.md": Path(notice_path)},
        executables=["pyspector"],
        epoch=epoch,
    )
    alias = out_dir / names["alias"]
    shutil.copyfile(versioned, alias)
    write_sha256_file(versioned)
    write_sha256_file(alias)
    sbom_path = out_dir / names["sbom"]
    generator = sbom.write_sbom(sbom_path, version, target, cargo_lock=cargo_lock, python=python,
                                prefer_cyclonedx=prefer_cyclonedx, epoch=epoch)
    manifest: Dict[str, Any] = {
        "name": "pyspector",
        "version": version,
        "git_sha": sha if sha is not None else git_sha(),
        "target": target,
        "source_date_epoch": epoch,
        "assets": {
            names["versioned"]: {"sha256": sha256_file(versioned)},
            names["alias"]: {"sha256": sha256_file(alias)},
            names["sbom"]: {"sha256": sha256_file(sbom_path), "generator": generator},
        },
        "binary_sha256": sha256_file(Path(binary)),
        "corpus_manifest_hash": corpus_manifest_hash(corpus_dir),
    }
    (out_dir / names["manifest"]).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def _find_cargo_lock() -> Optional[Path]:
    for candidate in (REPO / "src" / "pyspector" / "_rust_core" / "Cargo.lock", REPO / "Cargo.lock"):
        if candidate.is_file():
            return candidate
    return None


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Build the standalone pyspector binary release assets.")
    parser.add_argument("--target", default="host",
                        help="host (default) or the host's own target, e.g. %s" % " or ".join(SUPPORTED_TARGETS))
    parser.add_argument("--version", required=True, help="MAJOR.MINOR.PATCH")
    parser.add_argument("--out", required=True, type=Path, help="output directory for the assets")
    parser.add_argument("--python", default=sys.executable, help="interpreter that has pyspector + pyinstaller")
    parser.add_argument("--binary", type=Path, default=None,
                        help="package this prebuilt binary instead of running PyInstaller")
    parser.add_argument("--skip-verify", action="store_true", help="do not run the binary (only with --binary)")
    args = parser.parse_args(argv)
    try:
        version = validate_version(args.version)
        target = resolve_target(args.target)
        pkg_dir = locate_package_dir()
        corpus = pkg_dir / "corpus" if pkg_dir else None
        with tempfile.TemporaryDirectory(prefix="pyspector-build-") as tmp:
            workdir = Path(tmp)
            if args.binary is not None:
                binary = args.binary
            else:
                binary = build_with_pyinstaller(args.python, version, workdir)
            if not args.skip_verify or args.binary is None:
                verify_binary(binary, version)
            manifest = package_release(binary, version, target, args.out, corpus_dir=corpus,
                                       cargo_lock=_find_cargo_lock(), python=args.python)
    except BuildError as exc:
        print("build_binary: %s" % exc, file=sys.stderr)
        return 1
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
