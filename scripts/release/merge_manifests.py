#!/usr/bin/env python3
"""One ``manifest.json`` for a release built on several architectures.

Each architecture's build writes its own ``manifest.json`` (``build_binary.py``) next to its assets.  The release
publishes one, which keeps the fields every build shares and lists each target::

    {"name", "version", "git_sha", "source_date_epoch", "corpus_manifest_hash",
     "targets": {"<target>": {"binary_sha256", "assets": {...}}},
     "assets": {...every target's assets...}}

The builds must agree on the shared fields (one source, one corpus, one version), name different targets and
different asset files, and every asset a manifest lists must lie next to it with that sha256.

Usage::

    merge_manifests.py --out manifest.json release-assets-<t1>/manifest.json release-assets-<t2>/manifest.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_binary as bb  # noqa: E402

SHARED = ("name", "version", "git_sha", "source_date_epoch", "corpus_manifest_hash")


class MergeError(RuntimeError):
    """The manifests cannot be merged; the message is user-facing."""


def merge(paths: List[Path]) -> Dict[str, Any]:
    if len(paths) < 2:
        raise MergeError("a multi-architecture release merges at least two manifests, got %d" % len(paths))
    merged: Dict[str, Any] = {}
    targets: Dict[str, Any] = {}
    assets: Dict[str, Any] = {}
    for path in paths:
        manifest = json.loads(Path(path).read_text(encoding="utf-8"))
        for key in SHARED:
            if key not in manifest:
                raise MergeError("%s has no %s" % (path, key))
            if key in merged and merged[key] != manifest[key]:
                raise MergeError("the builds disagree on %s: %r and %r" % (key, merged[key], manifest[key]))
            merged[key] = manifest[key]
        target = manifest.get("target")
        if target not in bb.SUPPORTED_TARGETS:
            raise MergeError("%s names an unsupported target: %r" % (path, target))
        if target in targets:
            raise MergeError("two builds of %s" % target)
        own = manifest.get("assets") or {}
        for name, entry in own.items():
            if name in assets:
                raise MergeError("two builds publish %s" % name)
            asset = Path(path).parent / name
            if not asset.is_file() or bb.sha256_file(asset) != entry.get("sha256"):
                raise MergeError("%s does not match its manifest (%s)" % (asset, path))
            assets[name] = entry
        targets[target] = {"binary_sha256": manifest.get("binary_sha256"), "assets": own}
    merged["targets"] = {target: targets[target] for target in sorted(targets)}
    merged["assets"] = {name: assets[name] for name in sorted(assets)}
    return merged


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Merge per-architecture release manifests into one.")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("manifests", nargs="+", type=Path)
    args = parser.parse_args(argv)
    try:
        merged = merge(args.manifests)
    except (MergeError, OSError, ValueError) as exc:
        print("merge_manifests: %s" % exc, file=sys.stderr)
        return 1
    args.out.write_text(json.dumps(merged, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(merged, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
