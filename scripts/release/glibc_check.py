#!/usr/bin/env python3
"""The newest glibc a release binary requires, checked against the oldest glibc it must run on.

Satori runs the binary in the playbook's image, ``python:3.12-bookworm`` (glibc 2.36).  A binary that requires a
newer symbol version does not start there, or fails later, when it loads the bundled library that requires it.  This
checks the PyInstaller bootloader and every ELF file the one-file binary bundles (the interpreter, the extension
modules and the shared libraries it extracts at run time) with ``objdump -p``: the version references the dynamic
loader checks.  It exits 1 when any of them requires a ``GLIBC_`` version newer than ``--max-glibc``.

Usage::

    glibc_check.py --max-glibc 2.36 pyspector-<v>-<t>.tar.gz     (or the binary itself)

Reading the bundled files needs PyInstaller (the release build environment has it); ``objdump`` comes from binutils.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

Version = Tuple[int, ...]

GLIBC_RE = re.compile(r"\bGLIBC_(\d+(?:\.\d+)+)\b")
#: PyInstaller's CArchive entries that hold files written to disk at run time: binaries and data files.
FILE_ENTRY_TYPES = ("b", "x")
ELF_MAGIC = b"\x7fELF"


class CheckError(RuntimeError):
    """The check could not be made; the message is user-facing."""


def parse_version(text: str) -> Version:
    if not re.fullmatch(r"\d+(?:\.\d+)+", text):
        raise CheckError("not a glibc version: %r" % text)
    return tuple(int(part) for part in text.split("."))


def show(version: Optional[Version]) -> str:
    return ".".join(str(part) for part in version) if version else "none"


def version_references(objdump_output: str) -> Set[Version]:
    """The ``GLIBC_`` versions in the "Version References" section of ``objdump -p`` (what the file requires, not
    what it defines)."""
    found: Set[Version] = set()
    inside = False
    for line in objdump_output.splitlines():
        if line.strip() == "Version References:":
            inside = True
            continue
        if inside:
            if line and not line[0].isspace():
                break
            found.update(parse_version(match) for match in GLIBC_RE.findall(line))
    return found


def glibc_needs(path: Path, objdump: str = "objdump") -> Set[Version]:
    try:
        proc = subprocess.run([objdump, "-p", str(path)], capture_output=True, text=True, timeout=120)
    except OSError as exc:
        raise CheckError("cannot run %s: %s" % (objdump, exc))
    if proc.returncode != 0:
        raise CheckError("%s -p %s failed: %s" % (objdump, path.name, proc.stderr.strip()[-500:]))
    return version_references(proc.stdout)


def binary_from_archive(archive: Path, dest: Path) -> Path:
    """Extract the archive's ``pyspector`` (``<root>/pyspector``) into *dest*."""
    with tarfile.open(archive, "r:gz") as tar:
        members = [m for m in tar.getmembers() if m.isfile() and m.name.count("/") == 1
                   and m.name.endswith("/pyspector")]
        if len(members) != 1:
            raise CheckError("%s holds %d pyspector binaries, expected 1" % (archive.name, len(members)))
        source = tar.extractfile(members[0])
        if source is None:
            raise CheckError("cannot read %s from %s" % (members[0].name, archive.name))
        binary = dest / "pyspector"
        binary.write_bytes(source.read())
    return binary


def bundled_elf_files(binary: Path, dest: Path) -> List[Tuple[str, Path]]:
    """Every ELF file the one-file *binary* bundles, written under *dest*: ``(name in the bundle, path)``."""
    try:
        from PyInstaller.archive.readers import CArchiveReader
    except ImportError:
        raise CheckError("reading the bundled files needs PyInstaller (pip install pyinstaller)")
    reader = CArchiveReader(str(binary))
    found: List[Tuple[str, Path]] = []
    for index, (name, entry) in enumerate(sorted(reader.toc.items())):
        if entry[-1] not in FILE_ENTRY_TYPES:
            continue
        data = reader.extract(name)
        if not data or not data.startswith(ELF_MAGIC):
            continue
        path = dest / ("%04d-%s" % (index, Path(name).name))
        path.write_bytes(data)
        found.append((name, path))
    return found


def check(target: Path, max_glibc: Version, *, objdump: str = "objdump") -> Tuple[bool, Dict[str, Version]]:
    """``(ok, newest version required per file)`` for an archive or a binary; files that require none are omitted."""
    newest: Dict[str, Version] = {}
    with tempfile.TemporaryDirectory(prefix="pyspector-glibc-") as tmp:
        work = Path(tmp)
        binary = binary_from_archive(target, work) if target.name.endswith(".tar.gz") else target
        files: Iterable[Tuple[str, Path]] = [("pyspector (bootloader)", binary)]
        files = list(files) + bundled_elf_files(binary, work)
        for name, path in files:
            needs = glibc_needs(path, objdump)
            if needs:
                newest[name] = max(needs)
    ok = all(version <= max_glibc for version in newest.values())
    return ok, newest


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Check the newest glibc a release binary requires.")
    parser.add_argument("--max-glibc", required=True, help="newest glibc the binary may require, e.g. 2.36")
    parser.add_argument("--objdump", default="objdump", help="objdump executable (binutils)")
    parser.add_argument("target", type=Path, help="release archive (.tar.gz) or binary")
    args = parser.parse_args(argv)
    try:
        max_glibc = parse_version(args.max_glibc)
        ok, newest = check(args.target, max_glibc, objdump=args.objdump)
    except (CheckError, OSError, tarfile.TarError) as exc:
        print("glibc_check: %s" % exc, file=sys.stderr)
        return 1
    if not newest:
        print("glibc_check: %s requires no GLIBC_ version; nothing was checked" % args.target.name, file=sys.stderr)
        return 1
    for name, version in sorted(newest.items(), key=lambda item: (item[1], item[0]), reverse=True):
        flag = "  TOO NEW" if version > max_glibc else ""
        print("%-8s %s%s" % (show(version), name, flag))
    overall = max(newest.values())
    print("%s: %d files require glibc, the newest %s (limit %s): %s"
          % (args.target.name, len(newest), show(overall), show(max_glibc), "ok" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
