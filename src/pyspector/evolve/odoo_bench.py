"""Private benchmark cases from completed Odoo Apps online runs.

The ZIP bytes, listing URL, publisher identity and finding details stay below the
git-ignored benchmark directory.  A case pins the exact archive, and hydration
uses the online source validator rather than trusting paths in the ZIP.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Set

from pyspector.evolve import satori_bench as SB
from pyspector.evolve.regressions import partition_of
from pyspector.online.odoo_apps import materialize_archive, parse_listing_url

_DIGEST = re.compile(r"^sha256:([0-9a-f]{64})$")
_POSITIVE = frozenset({"publish_fixed", "publish_unfixed"})
_NEGATIVE = "delete_false_positive"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _private_archive(source: Path, target: Path, digest: str) -> None:
    if source.is_symlink() or not source.is_file() or _sha256(source) != digest:
        raise ValueError("marketplace artifact is missing or differs from its pinned revision")
    target.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(target.parent, 0o700)
    if target.exists():
        if target.is_symlink() or _sha256(target) != digest:
            raise ValueError("private benchmark archive differs from its pinned revision")
        return
    fd, temporary = tempfile.mkstemp(prefix=".artifact-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as output, source.open("rb") as input_stream:
            shutil.copyfileobj(input_stream, output)
        os.chmod(temporary, 0o600)
        if _sha256(Path(temporary)) != digest:
            raise ValueError("marketplace artifact changed while being copied")
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _settled_refutation(exploitation: Mapping[str, Any]) -> bool:
    """A negative for this finding after completed, sink-reaching real attempts.

    A timeout, budget cut, no-sink request or application startup failure says
    nothing about the finding's truth and never becomes a negative fixture.
    """
    if exploitation.get("outcome") != "not-reproduced":
        return False
    timing = exploitation.get("timing") or {}
    if isinstance(timing, Mapping) and "cut_s" in timing:
        return False
    attempts = exploitation.get("attempts") or []
    if not isinstance(attempts, list) or not attempts or int(exploitation.get("tried") or 0) != len(attempts):
        return False
    if not all(isinstance(a, Mapping) and not a.get("error") and isinstance(a.get("status"), int)
               and 200 <= a["status"] < 500 for a in attempts):
        return False
    return any(isinstance(a, Mapping) and a.get("sink_reached") is True
               and a.get("canary_at_sink") is True and a.get("effect") is False for a in attempts)


def _case(result: Mapping[str, Any], issue: Mapping[str, Any], *, seed: str,
          holdout_percent: int) -> Dict[str, Any]:
    listing = parse_listing_url(str(result["source_url"]))
    digest = _DIGEST.fullmatch(str(result["revision"]))
    if digest is None:
        raise ValueError("marketplace result has no pinned ZIP SHA-256")
    publisher = str(result.get("publisher_id") or "").strip()
    if not publisher:
        raise ValueError("marketplace publisher identity is unavailable")
    finding_id = str(issue.get("finding_id") or "")
    rule = str(issue.get("rule_id") or "").upper()
    file = str(issue.get("file_path") or "")
    if not finding_id or not rule or not file or file.startswith("/") or ".." in file.split("/"):
        raise ValueError("marketplace finding has no stable id, rule or relative file")
    review = issue.get("peer_review") or {}
    decision = review.get("decision") if isinstance(review, Mapping) else None
    exploitation = issue.get("exploitation") or {}
    if not isinstance(exploitation, Mapping):
        raise ValueError("marketplace finding has no verification result")
    reviewed = exploitation.get("outcome") == "verified" and (decision in _POSITIVE or decision == _NEGATIVE)
    refuted = _settled_refutation(exploitation)
    if not (reviewed or refuted):
        raise ValueError("marketplace finding has no peer-approved proof or settled refutation")
    fix = issue.get("fix") or {}
    sha = digest.group(1)
    positive = reviewed and decision in _POSITIVE
    case = {
        "case_id": SB.case_id(listing.url, "sha256:" + sha, finding_id),
        "source_kind": "odoo_apps", "source_url": listing.url,
        "repository": str(result.get("repo") or listing.full_name),
        "publisher_id": publisher, "technical_name": listing.technical_name,
        "revision": "sha256:" + sha,
        "archive": "artifacts/sha256/%s.zip" % sha,
        "rule_id": rule, "file": file, "code": issue.get("code"),
        "function": (issue.get("sink") or {}).get("function") if isinstance(issue.get("sink"), Mapping) else None,
        "line": int(issue.get("line_number") or 0),
        "family": issue.get("family"),
        "label": "positive" if positive else "negative",
        "expected_outcome": "verified" if positive else (
            "not-reproduced" if refuted else "false_positive"),
        "expected_fix": bool(decision == "publish_fixed" and isinstance(fix, Mapping)
                             and fix.get("outcome") == "proven"),
        "partition": partition_of(publisher, seed, holdout_percent),
        "source": "odoo-apps-refutation" if refuted else "odoo-apps-peer-review",
    }
    if not positive:
        # A negative is the exact refuted/rejected finding.  A positive can be
        # reidentified by rule and location if a detection recipe changes its
        # static finding id while discovering the same flow.
        case["finding_id"] = finding_id
    return case


def _repartition(cases: Dict[str, Dict[str, Any]], seed: str, holdout_percent: int) -> None:
    """Keep all of a seller's modules and all series of a module on one side.

    A listing name may connect two publisher identities (for example, ownership
    changed between Odoo 19 and 20), so the split uses connected components of
    publisher and technical-name identities.  A changed component invalidates
    the prior gate through the manifest digest.
    """
    parent: Dict[str, str] = {}

    def root(key: str) -> str:
        parent.setdefault(key, key)
        if parent[key] != key:
            parent[key] = root(parent[key])
        return parent[key]

    def union(left: str, right: str) -> None:
        a, b = root(left), root(right)
        parent[max(a, b)] = min(a, b)

    artifact_cases = [c for c in cases.values() if c.get("source_kind") == "odoo_apps"]
    for case in artifact_cases:
        publisher = "publisher:" + str(case["publisher_id"])
        module = "module:" + str(case.get("technical_name") or parse_listing_url(case["source_url"]).technical_name)
        union(publisher, module)
    components: Dict[str, List[str]] = {}
    for node in parent:
        components.setdefault(root(node), []).append(node)
    keys = {component: sorted(n for n in nodes if n.startswith("publisher:"))[0]
            for component, nodes in components.items()}
    for case in artifact_cases:
        group = root("publisher:" + str(case["publisher_id"]))
        case["partition"] = partition_of(keys[group], seed, holdout_percent)


def import_run(state_dir: Path, bench_dir: Path, *, seed: str = SB.DEFAULT_SEED,
               holdout_percent: int = SB.DEFAULT_HOLDOUT_PERCENT) -> Dict[str, Any]:
    """Copy reviewed cases and pinned ZIPs from one finished online run.

    Inconclusive and unproven findings are counted as skipped.  Reimporting is
    idempotent.  The manifest can also contain the existing Satori Git cases.
    """
    state_dir, bench_dir = Path(state_dir).resolve(), Path(bench_dir).resolve()
    state = SB.read_json(state_dir / "state.json")
    if not isinstance(state, dict) or state.get("status") != "finished":
        raise ValueError("online run has not finished")
    manifest_path = bench_dir / SB.MANIFEST_NAME
    if manifest_path.is_file():
        manifest = SB.load_manifest(manifest_path)
        if str(manifest.get("seed")) != seed or int(manifest.get("holdout_percent") or 0) != holdout_percent:
            raise ValueError("benchmark split differs from the requested seed or holdout percentage")
    else:
        manifest = {"schema_version": SB.SCHEMA_VERSION, "kind": SB.MANIFEST_KIND,
                    "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "source": "private online runs", "seed": seed, "holdout_percent": holdout_percent,
                    "advisories": 0, "repositories": 0, "left_out": {}, "cases": []}
    cases = {c["case_id"]: c for c in manifest["cases"]}
    summary = {"imported": 0, "existing": 0, "skipped": 0, "artifacts": 0}
    pinned: Set[str] = set()
    runs = state_dir / "runs"
    if not runs.is_dir():
        raise ValueError("finished online run has no per-app results")
    for repo_dir in sorted(runs.iterdir()):
        if not repo_dir.is_dir():
            continue
        try:
            result = SB.read_json(repo_dir / "result.json")
            if not isinstance(result, dict) or result.get("source_kind") != "odoo_apps" or result.get("outcome") != "done":
                continue
            report_path = repo_dir / "report.json"
            # A completed scan with no reportable findings has no evidence
            # report.  The result records that explicitly; any other missing
            # report must fail instead of silently losing benchmark cases.
            if (not report_path.exists() and type(result.get("findings")) is int
                    and result["findings"] == 0 and not result.get("result_path")):
                summary["skipped"] += 1
                continue
            report = SB.read_json(report_path)
            issues = report.get("issues") if isinstance(report, dict) else None
            if not isinstance(issues, list):
                summary["skipped"] += 1
                continue
            source = Path(str(result.get("artifact_path") or ""))
            if not source.is_absolute():
                source = state_dir / source
            if source.is_symlink():
                raise ValueError("marketplace artifact is a symlink")
            source = source.resolve(strict=True)
            source.relative_to(state_dir / "artifacts")
            for issue in issues:
                if not isinstance(issue, dict):
                    summary["skipped"] += 1
                    continue
                try:
                    case = _case(result, issue, seed=seed, holdout_percent=holdout_percent)
                except (KeyError, TypeError, ValueError):
                    summary["skipped"] += 1
                    continue
                cid = case["case_id"]
                if cid in cases:
                    if {k: v for k, v in cases[cid].items() if k != "partition"} != {
                            k: v for k, v in case.items() if k != "partition"}:
                        raise ValueError("benchmark case id conflicts with another finding")
                    summary["existing"] += 1
                    continue
                sha = case["revision"].split(":", 1)[1]
                target = bench_dir / case["archive"]
                was_present = target.exists()
                _private_archive(source, target, sha)
                if not was_present and sha not in pinned:
                    summary["artifacts"] += 1
                    pinned.add(sha)
                cases[cid] = case
                summary["imported"] += 1
        except (OSError, ValueError) as exc:
            raise ValueError("cannot import marketplace result in %s: %s" % (repo_dir.name, exc)) from exc
    _repartition(cases, seed, holdout_percent)
    manifest["cases"] = [cases[cid] for cid in sorted(cases)]
    manifest["repositories"] = len({str(c.get("repository") or "").casefold() for c in manifest["cases"]})
    SB.write_private(manifest_path, manifest)
    return summary


def hydrate(case: Mapping[str, Any], cache: Path) -> Path:
    """Materialize one pinned private ZIP into a reusable scan checkout."""
    match = _DIGEST.fullmatch(str(case.get("revision") or ""))
    if match is None:
        raise ValueError("benchmark case has no pinned ZIP SHA-256")
    sha = match.group(1)
    expected = "artifacts/sha256/%s.zip" % sha
    if case.get("archive") != expected:
        raise ValueError("benchmark case archive path is not canonical")
    archive = Path(cache).parent / expected
    if archive.is_symlink() or not archive.is_file() or _sha256(archive) != sha:
        raise ValueError("private benchmark ZIP is missing or differs from its pinned revision")
    dest = Path(cache) / "odoo-apps" / sha
    marker = dest / ".pyspector-hydrated"
    if dest.is_symlink():
        raise ValueError("benchmark checkout is a symlink")
    if marker.is_file() and marker.read_text(encoding="utf-8").strip() == sha:
        return dest
    shutil.rmtree(dest, ignore_errors=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    actual = materialize_archive(archive, str(case["source_url"]), dest)
    if actual != sha:
        shutil.rmtree(dest, ignore_errors=True)
        raise ValueError("hydrated ZIP differs from its pinned revision")
    marker.write_text(sha + "\n", encoding="utf-8")
    return dest
