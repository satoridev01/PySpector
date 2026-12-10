#!/usr/bin/env python3
"""The release tag of our branch, taken from PySpector itself: its release tag for the version its code defines
(``src/pyspector/_rust_core/Cargo.toml``, the version ``setup.py`` packages), with our branch appended
(``-satori``), and ``.N`` for a later release of ours on the same PySpector version.

    version.py --upstream URL                 print the tag the next release gets
    version.py --upstream URL --check TAG     exit 0 when TAG is a release tag of the version the code defines

``URL`` is PySpector's repository (the fork's parent); its tags are read with ``git ls-remote``.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable, List, Optional

ROOT = Path(__file__).resolve().parents[2]
CARGO = Path("src/pyspector/_rust_core/Cargo.toml")
SUFFIX = "-satori"
_OURS = re.compile(r"^(?P<base>v.+)-satori(?:\.(?P<n>[1-9][0-9]*))?$")


class VersionError(RuntimeError):
    """The release tag cannot be determined; the message is user-facing."""


def code_version(repo: Path = ROOT) -> str:
    """The version PySpector's code defines (``version = "0.2.2"`` of its Rust crate's ``[package]``)."""
    text = (Path(repo) / CARGO).read_text(encoding="utf-8")
    package = re.search(r"^\[package\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    found = re.search(r'^version\s*=\s*"([^"]+)"\s*$', package.group(1) if package else "", re.M)
    if not found:
        raise VersionError("no [package] version in %s" % CARGO)
    return found.group(1)


def pyspector_tag(version: str, tags: Iterable[str]) -> str:
    """PySpector's release tag for ``version``: ``v<version>`` or ``v<version>-<label>`` (``v0.2.2-beta``)."""
    names = [t for t in tags if not _OURS.match(t)]
    if "v" + version in names:
        return "v" + version
    labelled = sorted(t for t in names if t.startswith("v%s-" % version))
    if len(labelled) != 1:
        raise VersionError("PySpector has %s release tag for %s (%s)" % (
            "no" if not labelled else "more than one", version, ", ".join(labelled) or "none"))
    return labelled[0]


def next_tag(version: str, upstream_tags: Iterable[str], our_tags: Iterable[str]) -> str:
    """The tag of our next release: PySpector's tag with ``-satori``, then ``-satori.2``, ``.3``..."""
    base = pyspector_tag(version, upstream_tags) + SUFFIX
    taken = set(our_tags)
    if base not in taken:
        return base
    n = 2
    while "%s.%d" % (base, n) in taken:
        n += 1
    return "%s.%d" % (base, n)


def check_tag(tag: str, version: str, upstream_tags: Iterable[str]) -> bool:
    """Whether ``tag`` is one of our release tags of the version the code defines."""
    ours = _OURS.match(tag or "")
    return bool(ours) and ours.group("base") == pyspector_tag(version, upstream_tags)


def remote_tags(url: str) -> List[str]:
    out = subprocess.run(["git", "ls-remote", "--tags", "--refs", url], capture_output=True, text=True,
                         check=True, timeout=120).stdout
    return [line.split("refs/tags/", 1)[1] for line in out.splitlines() if "refs/tags/" in line]


def local_tags(repo: Path = ROOT) -> List[str]:
    out = subprocess.run(["git", "-C", str(repo), "tag", "--list"], capture_output=True, text=True, check=True).stdout
    return [t.strip() for t in out.splitlines() if t.strip()]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--upstream", required=True, help="PySpector's repository URL (the fork's parent)")
    parser.add_argument("--check", metavar="TAG", help="exit 0 when TAG is a release tag of the code's version")
    parser.add_argument("--repo", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    try:
        version = code_version(args.repo)
        upstream = remote_tags(args.upstream)
        if args.check is not None:
            if check_tag(args.check, version, upstream):
                return 0
            print("tag %r is not %s with -satori appended" % (args.check, pyspector_tag(version, upstream)),
                  file=sys.stderr)
            return 1
        print(next_tag(version, upstream, local_tags(args.repo)))
        return 0
    except (VersionError, OSError, subprocess.SubprocessError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
