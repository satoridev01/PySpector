"""Which PySpector this is: the release its build recorded, else the installed package's version.

The JSON report names it (``tool.version``, the spector report contract) and so does the banner.  A release bundle
records it in ``_build_info.json`` (``scripts/release/build_binary.py``; the frozen entry point applies it), and a
source snapshot an online pass runs records it beside this package, written when the snapshot is made: the release
tag of its commit, or the one it descends from as ``git describe`` names it.  The installed metadata only knows the
code's version (``0.2.2``), never the release.

Python 3.9 compatible.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional, Union

#: The file a build records its release in (the frozen bundle's name too).
BUILD_INFO = "_build_info.json"


def recorded_version(package_dir: Optional[Union[str, Path]] = None) -> Optional[str]:
    """The release recorded beside the package (``pyspector/_build_info.json``), if any."""
    directory = Path(package_dir) if package_dir is not None else Path(__file__).resolve().parent
    try:
        value = json.loads((directory / BUILD_INFO).read_text(encoding="utf-8")).get("version")
    except (OSError, ValueError, AttributeError):
        return None
    return value.strip() if isinstance(value, str) and value.strip() else None


def current_version(default: str) -> str:
    """The recorded release, else the installed package's version, else ``default``."""
    found = recorded_version()
    if found:
        return found
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version("pyspector")
    except PackageNotFoundError:
        return default


__all__ = ["BUILD_INFO", "current_version", "recorded_version"]
