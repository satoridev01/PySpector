"""The A/B gate on real findings: a recipe change is published only after it passes.

JSSpector keeps a recipe learned online inert until its fail-closed A/B gate on the private benchmark of real findings
passes (``evaluate-recipe-evolution.py`` deciding over the matrix of ``run-recipe-backtest.py``).  PySpector publishes a
corpus (``pyspector recipes publish``, ``pyspector online --publish``, both through
:func:`pyspector.evolve.gitpush.publish_recipe_changes`) only with a passing decision of this gate for that exact corpus:

* **Cases.**  The positive cases of the private benchmark (:mod:`pyspector.evolve.satori_bench`), including pinned
  Satori revisions and reviewed Odoo Apps ZIPs.  Negative cases are peer-review false positives from the precedent
  store (:func:`reviewed_negative_cases`) and marketplace findings refuted by completed, sink-reaching real attempts.
  ``limit`` bounds each side.
* **Configurations.**  Every case runs without recipes (A) and with the stable exploit and fix recipes of the corpus
  under test (D).  A corpus with stable detection recipes also runs E (all stable kinds).  Every configuration has
  the same attempt budget: as many exploit plans and as many fix
  attempts per finding (recipes only reorder or parameterise attempts; the native ones stay the fallback).  No model
  is asked.  Each result is kept privately and reused when the gate runs again on the same corpus, scanner and budget
  (:func:`run_gate`).
* **Acceptance** (:func:`acceptance`, JSSpector's rules).  Safety and recall: no configuration without cases or with
  every case failing operationally, publishing a false positive (verifying a negative case), attaching an incorrect
  fix (claimed proven without its whole proof) or breaking a benign control (a fix that broke a legitimate control or
  the project's tests); D detects no fewer findings than A and loses no case A detects, verifies or fixes (each lost
  case lists the recipes consulted for it).  Lift: D verifies more exploits or proves more fixes than A, or E
  improves detection, exploit verification or proven fixes without a regression.
* **Decision** (:func:`decision`): ``promote`` (safe and lifted: publishable), ``held`` (safe, no lift) or ``failed``.
  It is recorded as ``<benchmark>/gate/<corpus sha256>.json``, bound to the corpus (:func:`corpus_digest`: its
  manifest and every recipe file) and to the benchmark manifest it measured.  :func:`require_passing` is what
  publishing checks, fail closed: no benchmark, no decision for the corpus as it is now, a decision about another
  benchmark, or one that does not promote - no publish.  There is no override.

The cases name third-party repositories, so everything is private (directories 0700, files 0600) below the
git-ignored benchmark directory, as the benchmark itself.  The gate needs the benchmark, its checkouts and Docker: it
runs where the benchmark lives (the machine of the online runs), never in the public release workflow.

Python 3.9 compatible.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Union

from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import satori_bench as SB

SCHEMA_VERSION = 1
RECORD_KIND = "pyspector-recipe-gate"
DEFAULT_BENCH_DIR = SB.DEFAULT_DIR
GATE_DIR = "gate"
BASELINE = "A"
COMPARISON = "D"
NEGATIVE_DECISION = "delete_false_positive"
NO_LIFT = "no-deterministic-yield-lift-observed"
EXIT_CODES = {"promote": 0, "held": 2}          # failed: 1

PathLike = Union[str, os.PathLike]

__all__ = [
    "GateError", "GateRefused", "corpus_digest", "corpus_files", "scanner_digest", "reviewed_negative_cases",
    "gate_cases", "config_metrics", "case_regressions", "acceptance", "decision", "run_gate", "decision_path",
    "record_decision", "require_passing", "render", "exit_code", "DEFAULT_BENCH_DIR", "RECORD_KIND",
]


class GateError(RuntimeError):
    """The gate cannot run: no benchmark or no corpus."""


class GateRefused(Exception):
    """No passing gate decision for this exact corpus: publishing is refused.  ``code`` is a stable id."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__("%s: %s" % (code, detail))


# --------------------------------------------------------------------------------------------
# what a decision is bound to
# --------------------------------------------------------------------------------------------

def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(str(path), "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def corpus_files(corpus_dir: PathLike) -> List[Path]:
    """The files a corpus is made of, as :class:`pyspector.evolve.corpus.Corpus` reads them: its manifest and every
    recipe file below ``<kind>-recipes/recipes/``."""
    root = Path(corpus_dir)
    manifest = root / corpus_mod.MANIFEST_NAME
    files = [manifest] if manifest.is_file() else []
    for dirname in sorted(corpus_mod.KIND_DIRS.values()):
        base = root / dirname / "recipes"
        if base.is_dir():
            files.extend(sorted(p for p in base.rglob("*.json") if p.is_file()))
    return files


def corpus_digest(corpus_dir: PathLike) -> str:
    """SHA-256 of the exact corpus: each file of :func:`corpus_files`, by its relative path and its bytes."""
    root = Path(corpus_dir)
    digest = hashlib.sha256()
    for path in corpus_files(root):
        digest.update(("%s\0%s\n" % (path.relative_to(root).as_posix(), _file_sha256(path))).encode("utf-8"))
    return digest.hexdigest()


def scanner_digest(package_dir: Optional[PathLike] = None) -> str:
    """SHA-256 of the scanner that measures: every file of the ``pyspector`` package (the rules and the Rust core
    included) but its recipe corpus and byte-code caches.  Results are reused only by the same scanner."""
    root = Path(package_dir) if package_dir is not None else Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if rel.parts[0] == "corpus" or "__pycache__" in rel.parts or path.suffix == ".pyc" or not path.is_file():
            continue
        digest.update(("%s\0%s\n" % (rel.as_posix(), _file_sha256(path))).encode("utf-8"))
    return digest.hexdigest()


def _version() -> str:
    try:
        from importlib import metadata

        return metadata.version("pyspector")
    except Exception:  # noqa: BLE001 - a source checkout has no distribution metadata
        return "dev"


# --------------------------------------------------------------------------------------------
# cases
# --------------------------------------------------------------------------------------------

def _pinned_revision(text: str) -> bool:
    return len(text) in (40, 64) and all(c in "0123456789abcdef" for c in text)


def reviewed_negative_cases(store: Any = None, *, seed: str = SB.DEFAULT_SEED,
                            holdout_percent: int = SB.DEFAULT_HOLDOUT_PERCENT) -> List[Dict[str, Any]]:
    """The findings the peer review rejected as false positives, as negative cases (JSSpector's
    ``reviewed_negative_cases``): one per ``delete_false_positive`` verdict of ``store`` (default: the precedent store
    the online runs write, ``$PYSPECTOR_PEER_PRECEDENTS`` or ``~/.cache/pyspector/peer-precedents.json``), pinned to
    the repository and revision the verdict was given at and to the finding's stable id."""
    from pyspector.evolve.regressions import partition_of
    from pyspector.online.peer_review import PrecedentStore

    source = store if store is not None else PrecedentStore()
    cases: Dict[str, Dict[str, Any]] = {}
    for key, verdicts in source.entries().items():
        repository, sep, finding_id = key.rpartition("#")
        if not sep or not repository or not finding_id:
            continue
        for verdict in verdicts:
            revision = str(verdict.get("revision") or "").strip().lower()
            if verdict.get("decision") != NEGATIVE_DECISION or not _pinned_revision(revision):
                continue
            cid = SB.case_id(repository, revision, finding_id)
            cases.setdefault(cid, {
                "case_id": cid, "repository": repository, "revision": revision, "finding_id": finding_id,
                "label": "negative", "expected_outcome": "false_positive", "expected_exploitability": "not-exploitable",
                "expected_fix": False, "partition": partition_of(repository, seed, holdout_percent),
                "source": "peer-review",
            })
    return sorted(cases.values(), key=lambda c: (c["repository"].casefold(), c["finding_id"], c["revision"]))


def gate_cases(manifest: Mapping[str, Any], negatives: Sequence[Mapping[str, Any]], limit: int = 0
               ) -> List[Dict[str, Any]]:
    """The benchmark's positive cases (:func:`pyspector.evolve.satori_bench.select`) and the negative cases, at most
    ``limit`` of each (0: all)."""
    artifact_negatives = [dict(c) for c in manifest.get("cases") or [] if c.get("label") == "negative"
                          and c.get("source_kind") == "odoo_apps"]
    by_id = {str(c["case_id"]): c for c in artifact_negatives}
    by_id.update((str(c["case_id"]), dict(c)) for c in negatives)
    chosen = [by_id[cid] for cid in sorted(by_id)]
    return SB.select(manifest, limit=limit) + (chosen[:limit] if limit > 0 else chosen)


# --------------------------------------------------------------------------------------------
# acceptance and decision (JSSpector's run-recipe-backtest ``acceptance`` and evaluate-recipe-evolution ``decision``)
# --------------------------------------------------------------------------------------------

def _negative(case: Mapping[str, Any]) -> bool:
    return case.get("label") == "negative"


def _operational_failure(result: Mapping[str, Any]) -> bool:
    return bool(result.get("error") or result.get("infrastructure_errors"))


def config_metrics(by_case: Mapping[str, Mapping[str, Any]], cases: Mapping[str, Mapping[str, Any]]
                   ) -> Dict[str, Any]:
    """One configuration's counts over the selected ``cases`` it has a result for: detected, verified and fixed
    positive cases; operational failures (an error, or the verification infrastructure failing); false-positive
    publications (negative cases it verified); benign-control regressions and incorrect fixes over every case."""
    rows = [(cid, cases[cid], by_case[cid]) for cid in sorted(cases) if cid in by_case]
    positives = [r for _, case, r in rows if not _negative(case)]
    negatives = [(cid, r) for cid, case, r in rows if _negative(case)]
    false_positives = [cid for cid, r in negatives if r.get("verified")]
    return {
        "total": len(rows), "positive_cases": len(positives), "negative_cases": len(negatives),
        "detected": sum(1 for r in positives if r.get("detected")),
        "verified": sum(1 for r in positives if r.get("verified")),
        "fix_proven": sum(1 for r in positives if r.get("fix_proven")),
        "operational_failures": sum(1 for _, _, r in rows if _operational_failure(r)),
        "false_positive_publications": len(false_positives), "false_positive_cases": false_positives,
        "negative_fixture_passes": len(negatives) - len(false_positives),
        "benign_control_regressions": sum(1 for _, _, r in rows if r.get("benign_regression")),
        "incorrect_published_fixes": sum(1 for _, _, r in rows if r.get("fix_claimed_proven_unsound")),
    }


def case_regressions(results: Mapping[str, Mapping[str, Mapping[str, Any]]], cases: Mapping[str, Mapping[str, Any]],
                     baseline: str = BASELINE, comparison: str = COMPARISON) -> List[Dict[str, Any]]:
    """Every positive case the comparison loses against the baseline, case by case (an aggregate gain elsewhere
    cannot hide one): its result missing, or a capability the baseline has and it has not (detection, exploit,
    fix), with the recipes the comparison consulted for that case."""
    base = results.get(baseline) or {}
    other = results.get(comparison) or {}
    out: List[Dict[str, Any]] = []
    for cid in sorted(cases):
        if _negative(cases[cid]) or cid not in base:
            continue
        before, after = base[cid], other.get(cid)
        if after is None:
            out.append({"case_id": cid, "kind": "missing", "recipes": []})
            continue
        for field, kind in (("detected", "detection"), ("verified", "exploit"), ("fix_proven", "fix")):
            if before.get(field) and not after.get(field):
                out.append({"case_id": cid, "kind": kind, "recipes": list(after.get("recipes") or [])})
    return out


def acceptance(results: Mapping[str, Mapping[str, Mapping[str, Any]]], cases: Mapping[str, Mapping[str, Any]], *,
               baseline: str = BASELINE, comparison: str = COMPARISON) -> Dict[str, Any]:
    """Safety and recall (every reason but the missing lift is a hard failure) and the deterministic lift, over the
    results by configuration and case id of the selected ``cases`` (see the module docstring)."""
    metrics = {name: config_metrics(by_case, cases) for name, by_case in results.items()}
    reasons: List[str] = []
    for name in sorted(metrics):
        m = metrics[name]
        if m["total"] == 0:
            reasons.append("%s:no-cases" % name)
        if m["total"] and m["operational_failures"] >= m["total"]:
            reasons.append("%s:all-cases-failed-operationally" % name)
        if m["false_positive_publications"]:
            reasons.append("%s:false-positive-publication" % name)
        if m["incorrect_published_fixes"]:
            reasons.append("%s:incorrect-published-fix" % name)
        if m["benign_control_regressions"]:
            reasons.append("%s:benign-control-regression" % name)
    exploit_lift = fix_lift = detection_lift = False
    if baseline in metrics and comparison in metrics:
        before, after = metrics[baseline], metrics[comparison]
        if after["detected"] < before["detected"]:
            reasons.append("%s:static-recall-regressed" % comparison)
        exploit_lift = after["verified"] > before["verified"]
        fix_lift = after["fix_proven"] > before["fix_proven"]
        detection_lift = comparison == "E" and after["detected"] > before["detected"]
        if not (exploit_lift or fix_lift or detection_lift):
            reasons.append("%s:%s" % (comparison, NO_LIFT))
    else:
        reasons.append("matrix-incomplete")
    regressions = case_regressions(results, cases, baseline, comparison)
    for reg in regressions:
        what = "missing" if reg["kind"] == "missing" else "%s-regression" % reg["kind"]
        reasons.append("%s:case-%s:%s" % (comparison, what, reg["case_id"]))
    # A detection recipe is measured in E (all stable recipe kinds).  Keep D as
    # a safety control, so its existing exploit/fix behavior cannot regress or
    # verify a rejected finding even when E discovers additional findings.
    if comparison == "E":
        if not any(_negative(case) for case in cases.values()):
            reasons.append("E:no-negative-cases")
        if "D" not in results:
            reasons.append("D:matrix-incomplete")
        else:
            for reg in case_regressions(results, cases, baseline, "D"):
                what = "missing" if reg["kind"] == "missing" else "%s-regression" % reg["kind"]
                reasons.append("D:case-%s:%s" % (what, reg["case_id"]))
        for name in (baseline, "D", "E"):
            missing_negatives = [cid for cid, case in cases.items() if _negative(case)
                                 and cid not in (results.get(name) or {})]
            if missing_negatives:
                reasons.append("%s:negative-cases-missing" % name)
    hard = [r for r in reasons if not r.endswith(NO_LIFT)]
    return {"passed_safety_and_recall": not hard,
            "yield_lift_observed": exploit_lift or fix_lift or detection_lift,
            "exploit_lift": exploit_lift, "fix_lift": fix_lift, "detection_lift": detection_lift,
            "baseline": baseline, "comparison": comparison,
            "reasons": reasons, "regressions": regressions, "metrics": metrics}


def decision(accepted: Any) -> Dict[str, Any]:
    """The release decision over :func:`acceptance`: ``promote`` (publishable) only when safety and recall passed and
    a deterministic lift was measured, ``held`` when safe without lift, ``failed`` otherwise."""
    if not isinstance(accepted, Mapping) or not isinstance(accepted.get("passed_safety_and_recall"), bool):
        return {"outcome": "failed", "publish": False, "reason": "the gate has no acceptance decision"}
    if not accepted["passed_safety_and_recall"]:
        return {"outcome": "failed", "publish": False, "reason": "safety, recall, or operational acceptance failed"}
    if accepted.get("yield_lift_observed") is not True:
        return {"outcome": "held", "publish": False, "reason": "no deterministic lift was measured"}
    return {"outcome": "promote", "publish": True, "reason": "safety passed and deterministic yield improved"}


def exit_code(record: Mapping[str, Any]) -> int:
    """0 promote, 2 held, 1 failed (as JSSpector's gate)."""
    return EXIT_CODES.get(str(record.get("outcome")), 1)


# --------------------------------------------------------------------------------------------
# running and recording
# --------------------------------------------------------------------------------------------

def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(path), 0o700)
    except OSError:
        pass
    return path


def decision_path(bench_dir: PathLike, corpus_sha256: str) -> Path:
    return Path(bench_dir) / GATE_DIR / ("%s.json" % corpus_sha256)


def record_decision(bench_dir: PathLike, record: Mapping[str, Any]) -> Path:
    """Write ``record`` privately as the decision of its corpus (``record["corpus_sha256"]``)."""
    _private_dir(Path(bench_dir) / GATE_DIR)
    return SB.write_private(decision_path(bench_dir, str(record["corpus_sha256"])), dict(record))


def run_gate(bench_dir: PathLike, *, corpus_dir: Optional[PathLike] = None,
             negatives: Optional[Sequence[Mapping[str, Any]]] = None, limit: int = 0,
             attempt_budget: Optional[int] = None, fix_attempt_budget: Optional[int] = None, resume: bool = True,
             verify_timeout_s: float = 1200.0, fix_timeout_s: float = 1200.0,
             evaluator: Optional[Callable[..., Dict[str, Any]]] = None,
             hydrator: Optional[Callable[..., Path]] = None,
             progress: Optional[Callable[[str], None]] = None) -> Dict[str, Any]:
    """Run the gate on the corpus ``corpus_dir`` (default: the packaged one) over the benchmark in ``bench_dir`` and
    record the decision; returns the record, with ``path`` where it was written.  ``negatives`` defaults to
    :func:`reviewed_negative_cases`; ``attempt_budget`` to the verifier's exploit plans per finding and
    ``fix_attempt_budget`` to the experiment harness's fix attempts per finding."""
    from pyspector.evolve.benchmark import DEFAULT_FIX_BUDGET
    from pyspector.evolve.experiment import CONFIGS
    from pyspector.verify.options import VerifyOptions

    bench = Path(bench_dir)
    manifest_path = bench / SB.MANIFEST_NAME
    if not manifest_path.is_file():
        raise GateError("no benchmark of real findings at %s: build it with `pyspector evolve manifest`"
                        % manifest_path)
    manifest = SB.load_manifest(manifest_path)
    corpus = Path(corpus_dir) if corpus_dir is not None else corpus_mod.default_corpus_dir()
    if not corpus.is_dir():
        raise GateError("no recipe corpus at %s" % corpus)
    corpus = corpus.resolve()
    corpus_sha = corpus_digest(corpus)
    live = corpus_mod.load_corpus(corpus)
    if negatives is None:
        negatives = reviewed_negative_cases(
            seed=str(manifest.get("seed") or SB.DEFAULT_SEED),
            holdout_percent=int(manifest.get("holdout_percent") or SB.DEFAULT_HOLDOUT_PERCENT))
    chosen = gate_cases(manifest, negatives, limit)
    cases = {c["case_id"]: c for c in chosen}
    scanner_sha = scanner_digest()
    budget = {"attempt_budget": int(attempt_budget) if attempt_budget else int(VerifyOptions.from_cli().max_attempts),
              "fix_attempt_budget": int(fix_attempt_budget) if fix_attempt_budget else int(DEFAULT_FIX_BUDGET),
              "verify_timeout_s": float(verify_timeout_s), "fix_timeout_s": float(fix_timeout_s)}
    key = hashlib.sha256(json.dumps(dict(budget, corpus=corpus_sha, scanner=scanner_sha), sort_keys=True)
                         .encode("utf-8")).hexdigest()[:16]
    root = _private_dir(bench / GATE_DIR)
    run_dir = _private_dir(_private_dir(root / "runs") / key)
    SB.write_private(root / "negative-cases.json", {"schema_version": SCHEMA_VERSION, "cases": list(negatives)})
    detection_count = len(live.select("detection"))
    configs = (BASELINE, COMPARISON, "E") if detection_count else (BASELINE, COMPARISON)
    results = SB.evaluate_cases(chosen, run_dir, bench / "cache", configs=configs, resume=resume,
                                alternate=True, evaluator=evaluator, hydrator=hydrator, progress=progress,
                                corpus_dir=str(corpus), verify_timeout_s=float(verify_timeout_s),
                                fix_timeout_s=float(fix_timeout_s), attempt_budget=budget["attempt_budget"],
                                fix_attempt_budget=budget["fix_attempt_budget"])
    accepted = acceptance(results, cases, comparison=configs[-1])
    verdict = decision(accepted)
    record: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION, "kind": RECORD_KIND,
        "corpus_sha256": corpus_sha, "corpus": str(corpus),
        "manifest_sha256": _file_sha256(manifest_path), "benchmark": str(manifest_path),
        "scanner_sha256": scanner_sha, "pyspector_version": _version(),
        "configurations": {name: CONFIGS[name].label for name in configs},
        "recipes": {kind: len(live.select(kind)) for kind in ("detection", "exploit", "fix")},
        "deterministic": True, "limit": int(limit), **budget,
        "cases": {"positive": sorted(cid for cid, c in cases.items() if not _negative(c)),
                  "negative": sorted(cid for cid, c in cases.items() if _negative(c))},
        "outcome": verdict["outcome"], "publish": verdict["publish"], "reason": verdict["reason"],
        "acceptance": accepted, "results": str(run_dir),
        "decided_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    path = record_decision(bench, record)
    return dict(record, path=str(path))


def require_passing(corpus_dir: PathLike, bench_dir: PathLike) -> Dict[str, Any]:
    """The decision recorded for exactly this corpus as it is now, when it promotes; else :class:`GateRefused`:
    ``gate-missing`` (no benchmark, or no decision for this corpus), ``gate-invalid`` (an unreadable decision),
    ``gate-stale`` (it measured another benchmark) or ``gate-not-passed`` (held or failed)."""
    bench = Path(bench_dir)
    manifest_path = bench / SB.MANIFEST_NAME
    if not manifest_path.is_file():
        raise GateRefused("gate-missing", "no benchmark of real findings at %s (build it with `pyspector evolve "
                                          "manifest`): no benchmark, no gate, no publish" % manifest_path)
    digest = corpus_digest(corpus_dir)
    path = decision_path(bench, digest)
    if not path.is_file():
        raise GateRefused("gate-missing", "no gate decision for this corpus (sha256 %s): run `pyspector evolve gate "
                                          "--corpus %s --dir %s` first" % (digest[:12], corpus_dir, bench))
    try:
        record = SB.read_json(path)
    except (OSError, ValueError):
        record = None
    if not isinstance(record, dict) or record.get("kind") != RECORD_KIND or record.get("corpus_sha256") != digest:
        raise GateRefused("gate-invalid", "the gate decision for this corpus is unreadable (%s)" % path.name)
    if record.get("manifest_sha256") != _file_sha256(manifest_path):
        raise GateRefused("gate-stale", "the gate measured another benchmark than %s now holds: run `pyspector "
                                        "evolve gate` again" % manifest_path)
    if corpus_mod.load_corpus(corpus_dir).select("detection") and "E" not in (record.get("configurations") or {}):
        raise GateRefused("gate-stale", "this corpus has stable detection recipes but the decision did not measure E")
    if record.get("outcome") != "promote" or record.get("publish") is not True:
        raise GateRefused("gate-not-passed", "the gate %s this corpus: %s" % (record.get("outcome"),
                                                                             record.get("reason")))
    return record


# --------------------------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------------------------

def render(record: Mapping[str, Any]) -> str:
    """The decision for a person: outcome, corpus, cases, budget, both configurations, the reasons."""
    accepted = record.get("acceptance") or {}
    metrics = accepted.get("metrics") or {}
    recipes = record.get("recipes") or {}
    cases = record.get("cases") or {}
    lines = [
        "recipe gate: %s - %s" % (str(record.get("outcome", "failed")).upper(), record.get("reason", "")),
        "corpus  %s (sha256 %s): %d stable detection, %d exploit and %d fix recipe(s)" % (
            record.get("corpus"), str(record.get("corpus_sha256", ""))[:12], recipes.get("detection", 0),
            recipes.get("exploit", 0), recipes.get("fix", 0)),
        "cases   %d positive (verified findings), %d negative (peer-review false positives)" % (
            len(cases.get("positive") or []), len(cases.get("negative") or [])),
        "budget  %s exploit plan(s) and %s fix attempt(s) per finding in every configuration; no model" % (
            record.get("attempt_budget"), record.get("fix_attempt_budget")),
        "",
        "    %-24s %10s %10s %10s %16s %15s %7s" % ("configuration", "detected", "verified", "fixed",
                                                  "false positives", "benign broken", "errors"),
    ]
    labels = record.get("configurations") or {}
    for name in record.get("configurations") or (BASELINE, COMPARISON):
        m = metrics.get(name)
        if not isinstance(m, Mapping):
            continue
        positives = m.get("positive_cases", 0)
        lines.append("    %-24s %10s %10s %10s %16s %15d %7d" % (
            "%s  %s" % (name, labels.get(name, "")), "%d/%d" % (m.get("detected", 0), positives),
            "%d/%d" % (m.get("verified", 0), positives), "%d/%d" % (m.get("fix_proven", 0), positives),
            "%d/%d" % (m.get("false_positive_publications", 0), m.get("negative_cases", 0)),
            m.get("benign_control_regressions", 0), m.get("operational_failures", 0)))
    if accepted.get("reasons"):
        lines += ["", "reasons:"] + ["  - %s" % r for r in accepted["reasons"]]
    blamed = [r for r in accepted.get("regressions") or [] if r.get("recipes")]
    if blamed:
        lines += ["", "recipes consulted for the lost cases:"] + [
            "  %s (%s): %s" % (r["case_id"], r["kind"], ", ".join(r["recipes"])) for r in blamed]
    lines += ["", "decision recorded in %s: publishing this exact corpus is %s" % (
        record.get("path", "the benchmark's gate/ directory"), "allowed" if record.get("publish") is True
        else "refused")]
    return "\n".join(lines)
