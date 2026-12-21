"""Real findings for evolution: the benchmark of the findings Satori holds advisories for.

As JSSpector's ``build-regression-manifest`` and recipe backtest, on PySpector's own findings:

* :func:`build_manifest` lists the advisories Satori reported (``satori-v2 --json advisories --reported``: sent to the
  maintainers or published), reads each advisory's finding (``satori-v2 --json issue <id>``) and keeps those of
  PySpector (its rule id is a PySpector rule) with a pinned revision: one *case* per finding, with its repository,
  revision, file, line, rule, entry point, whether its exploit was verified and whether a fix was proven.  The split
  into ``train`` and ``holdout`` is a salted hash of the repository (:func:`pyspector.evolve.regressions.partition_of`),
  so every case of a repository is on the same side.
* :func:`hydrate` checks a case's repository out at its revision (cached).
* :func:`evaluate` scans the case's checkout, finds the pinned finding among the findings and runs only it through
  verification and fixing under one recipe configuration (A: no recipes ... E: every kind, as
  :mod:`pyspector.evolve.experiment`): detected, verified, fix proven.
* :func:`audit` evaluates the cases under the configurations (resumable, :func:`evaluate_cases`) and compares each
  with A: any case a configuration loses (detection, exploit or fix) is a regression, and a configuration is accepted
  only without one.  The recipe gate (:mod:`pyspector.evolve.gate`) runs the same evaluation on the same cases.
* :func:`backfill` replays the cases whose Satori finding has no proven fix and, for a fix proven again and approved by
  the peer review, attaches it to the existing finding (``satori-v2 issue <id> import-fix``), as JSSpector's
  ``--missing-fixes --sync-fixes``.  An approved model-written fix is kept in the backfill's private replay store
  (``<out>/fix-examples``, :mod:`pyspector.fix.examples`): a later backfill of the same finding on the same file bytes
  tries it first, under the same proof and review.

The manifest can also hold pinned Odoo Apps ZIP cases imported from completed online runs via
:mod:`pyspector.evolve.odoo_bench`.  The manifest and every result name third-party sources and findings: they are
private (directories 0700, files 0600) and live under a git-ignored directory (``corpus/regressions/satori``), never
published.

Python 3.9 compatible.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

SCHEMA_VERSION = 1
MANIFEST_KIND = "satori-regressions"
DEFAULT_DIR = Path("corpus") / "regressions" / "satori"
MANIFEST_NAME = "cases.json"
DEFAULT_SEED = "pyspector-satori-v1"
DEFAULT_HOLDOUT_PERCENT = 25
PAGE = 200

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


# --------------------------------------------------------------------------------------------
# private files
# --------------------------------------------------------------------------------------------

def write_private(path: Path, data: Any) -> Path:
    """``data`` as JSON at ``path``: the directory 0700, the file 0600, written atomically."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(path.parent), 0o700)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, str(path))
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return path


def read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------------------------
# the manifest
# --------------------------------------------------------------------------------------------

def pyspector_rule_ids() -> Set[str]:
    from pyspector.explain import rule_ids

    return set(rule_ids())


def _paged(client: Any, args: Sequence[str]) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for page in range(1, 500):
        payload = client.query(list(args) + ["--page", str(page), "--quantity", str(PAGE)])
        chunk = payload.get("items")
        if not isinstance(chunk, list):
            from pyspector.online.satori import SatoriError

            raise SatoriError("satori %s returned no items array" % args[0])
        items.extend(i for i in chunk if isinstance(i, dict))
        total = payload.get("total")
        if len(chunk) < PAGE or (isinstance(total, int) and len(items) >= total):
            break
    return items


def issue_json(client: Any, issue_id: str, cache: Optional[Path] = None) -> Dict[str, Any]:
    """``satori-v2 --json issue <id>`` (cached under ``cache/issues``): the finding with its ``snapshot``."""
    if cache is not None:
        cached = Path(cache) / "issues" / ("%s.json" % issue_id)
        if cached.is_file():
            return read_json(cached)
    data = client.query(["issue", issue_id])
    if not isinstance(data.get("snapshot"), dict):
        from pyspector.online.satori import SatoriError

        raise SatoriError("satori issue %s has no snapshot" % issue_id)
    if cache is not None:
        write_private(Path(cache) / "issues" / ("%s.json" % issue_id), data)
    return data


def case_id(repository: str, revision: str, issue_id: str) -> str:
    blob = "\0".join((repository.casefold(), revision, issue_id))
    return "case-" + hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]


def case_from(advisory: Mapping[str, Any], issue: Mapping[str, Any], rules: Set[str], *, seed: str,
              holdout_percent: int) -> Tuple[Optional[Dict[str, Any]], str]:
    """The case of one advisory's finding, or ``(None, why it is left out)``."""
    from pyspector.evolve.regressions import partition_of
    from pyspector.findings.catalog import get_entry

    snapshot = issue.get("snapshot") or {}
    rule = str(snapshot.get("ruleId") or "").strip()
    if rule.upper() not in rules:
        return None, "not a PySpector finding"
    repository = str(advisory.get("repository") or "").strip()
    revision = str(snapshot.get("revision") or "").strip().lower()
    if not repository or len(revision) not in (40, 64) or any(c not in "0123456789abcdef" for c in revision):
        return None, "no pinned revision"
    file = str(snapshot.get("filePath") or "").strip()
    try:
        line = int(str(snapshot.get("lineNumber") or "0"))
    except ValueError:
        line = 0
    if not file or file.startswith("/") or ".." in file.split("/"):
        return None, "no file"
    verification = snapshot.get("verification") if isinstance(snapshot.get("verification"), dict) else {}
    fix = snapshot.get("fix") if isinstance(snapshot.get("fix"), dict) else {}
    verified = verification.get("outcome") == "verified" or str(issue.get("exploitability", "")).upper() == "EXPLOITABLE"
    entry = get_entry(rule)
    issue_id = str(issue.get("id") or advisory.get("finding_id"))
    return {
        "case_id": case_id(repository, revision, issue_id),
        "repository": repository, "revision": revision, "file": file, "line": line, "rule_id": rule.upper(),
        "family": entry.family if entry is not None else None,
        "entry": snapshot.get("entry"), "code": snapshot.get("code"), "function": snapshot.get("function"),
        "satori_issue_id": issue_id, "advisory_id": advisory.get("id"), "advisory_kind": advisory.get("kind"),
        "expected_outcome": "verified" if verified else "unknown",
        "expected_fix": bool(fix.get("outcome") == "proven" and str(fix.get("diff") or "").strip()),
        "label": "positive" if verified else "unknown",
        "partition": partition_of(repository, seed, holdout_percent),
        "source": "satori-advisory",
    }, ""


def build_manifest(client: Any, *, cache: Optional[Path] = None, seed: str = DEFAULT_SEED,
                   holdout_percent: int = DEFAULT_HOLDOUT_PERCENT, reported_only: bool = True,
                   include_verified_issues: bool = True,
                   progress: Optional[Callable[[str], None]] = None) -> Dict[str, Any]:
    """The manifest of the cases Satori's advisories pin (see the module docstring), plus - with
    ``include_verified_issues``, the default - PySpector's findings Satori holds as true positives with a verified
    exploit but no advisory yet (as JSSpector's ``--include-verified-research``; their status was set by the
    synchronization after the peer review, not by a person reporting them)."""
    rules = pyspector_rule_ids()
    advisories = _paged(client, ["advisories"] + (["--reported"] if reported_only else []))
    cases: Dict[str, Dict[str, Any]] = {}
    left_out: Dict[str, int] = {}
    for index, advisory in enumerate(advisories):
        issue_id = str(advisory.get("finding_id") or "").strip()
        if not issue_id:
            left_out["no finding"] = left_out.get("no finding", 0) + 1
            continue
        if progress is not None and index % 20 == 0:
            progress("advisory %d/%d" % (index + 1, len(advisories)))
        try:
            issue = issue_json(client, issue_id, cache)
        except Exception as exc:  # noqa: BLE001 - one unreadable finding never stops the manifest
            key = "unreadable finding (%s)" % type(exc).__name__
            left_out[key] = left_out.get(key, 0) + 1
            continue
        case, why = case_from(advisory, issue, rules, seed=seed, holdout_percent=holdout_percent)
        if case is None:
            left_out[why] = left_out.get(why, 0) + 1
            continue
        cases.setdefault(case["case_id"], case)
    if include_verified_issues:
        known = {c["satori_issue_id"] for c in cases.values()}
        for item in _paged(client, ["issues"]):
            snapshot = item.get("snapshot") if isinstance(item.get("snapshot"), dict) else {}
            verification = snapshot.get("verification") if isinstance(snapshot.get("verification"), dict) else {}
            if str(item.get("id")) in known or item.get("status") != "TP" or \
                    str(item.get("exploitability", "")).upper() != "EXPLOITABLE" or verification.get("outcome") != "verified":
                continue
            case, why = case_from({"repository": item.get("repository"), "finding_id": item.get("id")}, item, rules,
                                  seed=seed, holdout_percent=holdout_percent)
            if case is None:
                if why != "not a PySpector finding":
                    left_out["issue: " + why] = left_out.get("issue: " + why, 0) + 1
                continue
            case["source"] = "satori-verified-issue"
            cases.setdefault(case["case_id"], case)
    ordered = [cases[k] for k in sorted(cases)]
    return {"schema_version": SCHEMA_VERSION, "kind": MANIFEST_KIND,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "source": "satori advisories" + (" (reported)" if reported_only else "") + (
                " and verified issues" if include_verified_issues else ""),
            "seed": seed, "holdout_percent": holdout_percent, "advisories": len(advisories),
            "repositories": len({c["repository"].casefold() for c in ordered}),
            "left_out": dict(sorted(left_out.items())), "cases": ordered}


def load_manifest(path: Path) -> Dict[str, Any]:
    data = read_json(path)
    if not isinstance(data, dict) or data.get("kind") != MANIFEST_KIND or not isinstance(data.get("cases"), list):
        raise ValueError("%s is not a Satori regression manifest" % path)
    return data


def select(manifest: Mapping[str, Any], *, partition: str = "all", case: Optional[str] = None,
           repository: Optional[str] = None, limit: int = 0, missing_fixes: bool = False) -> List[Dict[str, Any]]:
    """The cases to run: positive ones of ``partition``, optionally one case, one ``owner/repo[@rev]``, only those
    without a proven fix, at most ``limit`` (0: all)."""
    out = []
    repo, _, rev = (repository or "").partition("@")
    for c in manifest.get("cases") or []:
        if c.get("label") != "positive":
            continue
        if partition != "all" and c.get("partition") != partition:
            continue
        if case and c.get("case_id") != case and c.get("satori_issue_id") != case:
            continue
        if repo and c.get("repository", "").casefold() != repo.casefold():
            continue
        if rev and not c.get("revision", "").startswith(rev.lower()):
            continue
        if missing_fixes and c.get("expected_fix"):
            continue
        out.append(c)
    out.sort(key=lambda c: (c.get("family") or "", str(c.get("repository") or "").casefold(), c["case_id"]))
    return out[:limit] if limit > 0 else out


# --------------------------------------------------------------------------------------------
# checkouts
# --------------------------------------------------------------------------------------------

def _git(args: Sequence[str], cwd: Optional[Path] = None, timeout: float = 600.0,
         runner: Optional[Runner] = None) -> "subprocess.CompletedProcess[str]":
    run = runner or subprocess.run
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    return run(["git"] + list(args), cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout,
               env=env)


def hydrate(case: Mapping[str, Any], cache: Path, runner: Optional[Runner] = None) -> Path:
    """The case's repository checked out at its revision under ``cache/repos`` (reused when already there): a
    partial clone without blobs, the one revision fetched, a detached checkout."""
    if case.get("source_kind") == "odoo_apps":
        from pyspector.evolve.odoo_bench import hydrate as hydrate_archive

        return hydrate_archive(case, cache)
    name = case["repository"].replace("/", "__")
    dest = Path(cache) / "repos" / ("%s@%s" % (name, case["revision"][:12]))
    done = dest / ".pyspector-hydrated"
    if done.is_file():
        return dest
    shutil.rmtree(str(dest), ignore_errors=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = "https://github.com/%s.git" % case["repository"]
    for args, cwd in ((["clone", "-q", "--filter=blob:none", "--no-checkout", url, str(dest)], None),
                      (["fetch", "-q", "--depth", "1", "origin", case["revision"]], dest),
                      (["checkout", "-q", "--force", "--detach", "FETCH_HEAD"], dest)):
        done_git = _git(args, cwd=cwd, runner=runner)
        if done_git.returncode:
            shutil.rmtree(str(dest), ignore_errors=True)
            raise RuntimeError("git %s failed: %s" % (args[0], (done_git.stderr or "").strip()[-300:]))
    done.write_text(case["revision"] + "\n", encoding="utf-8")
    return dest


# --------------------------------------------------------------------------------------------
# evaluation
# --------------------------------------------------------------------------------------------

def match(case: Mapping[str, Any], findings: Sequence[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """The finding of a scan that is the case's: the same rule in the same file, the best by line, source and
    function (as JSSpector's matching: a unique best score, else the nearest line)."""
    candidates = [f for f in findings
                  if str(f.get("rule_id", "")).upper() == case["rule_id"] and f.get("file") == case["file"]]
    if not candidates:
        return None

    def score(f: Mapping[str, Any]) -> Tuple[int, int]:
        points = 10 if case.get("line") and f.get("line") == case["line"] else 0
        if case.get("code") and case["code"] in str(f.get("source") or ""):
            points += 5
        if case.get("function") and case["function"] == f.get("function"):
            points += 3
        return points, -abs(int(f.get("line") or 0) - int(case.get("line") or 0))

    return dict(max(candidates, key=score))


def pinned(case: Mapping[str, Any], issues: Sequence[Any], descriptors: Sequence[Any]) -> Optional[int]:
    """The index of the case's finding among a static scan's (see :func:`match`), or ``None``: only that finding is
    verified and fixed, as JSSpector's ``--verify-fingerprint`` (the repository's other findings would spend the
    verification budget first).  A case that carries the finding's stable id (a negative case from a peer-review
    verdict) is that finding only."""
    if case.get("finding_id"):
        return next((i for i, d in enumerate(descriptors) if d.finding_id == case["finding_id"]), None)
    flat = [{"index": i, "finding_id": d.finding_id, "rule_id": d.rule_id, "file": d.file_path, "line": d.line_number,
             "source": d.source.expression if d.source is not None else None, "function": getattr(d.sink, "function", None)}
            for i, d in enumerate(descriptors)]
    found = match(case, flat)
    return None if found is None else int(found["index"])


def _findings(result: Any) -> List[Dict[str, Any]]:
    """Each descriptor of a pipeline result with its verification and fix, flattened for :func:`match`.  A fix that
    broke a benign control (``regressed``, or a failed ``controls-preserved`` step) and a fix claimed ``proven``
    whose proof is incomplete are counted as the experiment harness counts them; ``recipes`` are the recipes the
    engines consulted (the ones responsible for a regression)."""
    out = []
    for d in result.descriptors:
        v = result.verification.get(d.finding_id)
        f = result.fixes.get(d.finding_id)
        recipes = {a.id for a in v.recipes} if v is not None else set()
        if f is not None and f.recipe is not None:
            recipes.add(f.recipe.id)
        out.append({
            "finding_id": d.finding_id, "rule_id": d.rule_id, "file": d.file_path, "line": d.line_number,
            "source": d.source.expression if d.source is not None else None,
            "function": getattr(d.sink, "function", None),
            "outcome": v.outcome if v is not None else d.classification,
            "reason": (v.reason if v is not None else "")[:500],
            "verified": bool(v is not None and v.outcome == "verified" and v.is_verified()),
            "fix_outcome": f.outcome if f is not None else None,
            "fix_proven": bool(f is not None and f.is_proven()),
            "benign_regression": bool(f is not None and (f.outcome == "regressed" or any(
                s.name == "controls-preserved" and not s.passed for s in f.steps))),
            "fix_claimed_proven_unsound": bool(f is not None and f.outcome == "proven" and f.proof_errors()),
            "recipes": sorted(recipes),
        })
    return out


def evaluate(case: Mapping[str, Any], checkout: Path, config: str = "A", *, corpus_dir: Optional[str] = None,
             work_root: Optional[Path] = None, verify_timeout_s: float = 1200.0, fix_timeout_s: float = 1200.0,
             runtime: str = "docker", fix: bool = True, include_candidates: bool = False,
             attempt_budget: Optional[int] = None, fix_attempt_budget: Optional[int] = None) -> Dict[str, Any]:
    """The case under recipe configuration ``config`` (deterministic: no model is asked).  The checkout is copied,
    never modified.  ``attempt_budget`` (exploit plans per finding) and ``fix_attempt_budget`` (fix attempts per
    finding, the first native operator kept as the fallback) bound every configuration alike, as the experiment
    harness does, so recipes can only reorder or parameterise attempts; ``None`` leaves the verifier's default and
    an unbounded fix engine."""
    from pyspector.evolve import corpus as corpus_mod
    from pyspector.evolve.experiment import CONFIGS, BoundedFixEngine, EngineRecipeBook
    from pyspector.findings.enrich import descriptors_from_issues
    from pyspector.online.pipeline import scan_repository
    from pyspector.telemetry import EventLog
    from pyspector.verify.options import VerifyOptions
    from pyspector.verify.pipeline import PipelineOptions, run_pipeline

    spec = CONFIGS[config]
    started = time.monotonic()
    out: Dict[str, Any] = {"case_id": case["case_id"], "config": config, "detected": False, "verified": False,
                           "fix_proven": False}
    work = Path(tempfile.mkdtemp(prefix="pyspector-satori-", dir=str(work_root) if work_root else None)).resolve()
    try:
        repo = work / "repo"
        shutil.copytree(str(checkout), str(repo), symlinks=True, ignore=shutil.ignore_patterns(".git"))
        corpus_arg = corpus_dir if spec.detection else None
        scanned = scan_repository(repo, severity="LOW", use_recipes=spec.detection, corpus_dir=corpus_arg)
        issues = list(scanned.issues)
        descriptors = descriptors_from_issues(issues, str(repo))
        index = pinned(case, issues, descriptors)
        if index is None:
            return out
        issues, descriptors = [issues[index]], [descriptors[index]]
        book = None
        if spec.exploit or spec.fix:
            inner = corpus_mod.RecipeBook(corpus_mod.load_corpus(corpus_dir) if corpus_dir else corpus_mod.load_corpus(),
                                          include_candidates=include_candidates)
            book = EngineRecipeBook(inner, exploit=spec.exploit, fix=spec.fix)
        events = EventLog(component="pyspector.satori-bench")
        vopts = VerifyOptions.from_cli(mode="strict", runtime=runtime, work_root=str(work),
                                       use_candidate_recipes=include_candidates, max_attempts=attempt_budget)
        engine = BoundedFixEngine(fix_attempt_budget, events=events) if fix and fix_attempt_budget else None
        popts = PipelineOptions(verify=True, fix=fix, verify_options=vopts, use_recipes=False, recipes=book,
                                events=events, verify_budget_s=verify_timeout_s, fix_budget_s=fix_timeout_s,
                                tests_timeout_s=float(min(300.0, fix_timeout_s)), fix_engine=engine)
        result = run_pipeline(repo, issues, popts, descriptors=descriptors)
        found = next(iter(_findings(result)), None)
        if found is not None:
            out.update(detected=True, finding_id=found["finding_id"], outcome=found["outcome"],
                       reason=found["reason"], verified=found["verified"], fix_outcome=found["fix_outcome"],
                       fix_proven=found["fix_proven"], benign_regression=found["benign_regression"],
                       fix_claimed_proven_unsound=found["fix_claimed_proven_unsound"], recipes=found["recipes"])
        out["infrastructure_errors"] = list(result.infrastructure_errors)[:5]
    except Exception as exc:  # noqa: BLE001 - one case's failure is a measurement, never a crash of the audit
        out["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:300])
    finally:
        out["duration_s"] = round(time.monotonic() - started, 3)
        shutil.rmtree(str(work), ignore_errors=True)
    return out


# --------------------------------------------------------------------------------------------
# the audit
# --------------------------------------------------------------------------------------------

def compare(results: Mapping[str, Mapping[str, Mapping[str, Any]]], baseline: str = "A") -> Dict[str, Any]:
    """Per configuration: counts, rates over the cases, and each case it loses against ``baseline``."""
    out: Dict[str, Any] = {}
    base = results.get(baseline) or {}
    for config, by_case in sorted(results.items()):
        n = len(by_case)
        counts = {k: sum(1 for r in by_case.values() if r.get(k)) for k in ("detected", "verified", "fix_proven")}
        counts["errors"] = sum(1 for r in by_case.values() if r.get("error"))
        regressions = []
        if config != baseline:
            for cid, r in sorted(by_case.items()):
                b = base.get(cid)
                if b is None:
                    continue
                for key in ("detected", "verified", "fix_proven"):
                    if b.get(key) and not r.get(key):
                        regressions.append("%s:%s" % (key, cid))
        lift = {k: counts[k] - sum(1 for cid, r in base.items() if cid in by_case and r.get(k))
                for k in ("detected", "verified", "fix_proven")} if config != baseline else {}
        out[config] = {"cases": n, **counts,
                       "rates": {k: round(counts[k] / n, 4) if n else None for k in ("detected", "verified", "fix_proven")},
                       "regressions": regressions, "lift": lift,
                       "accepted": (not regressions) if config != baseline else None}
    return out


def evaluate_cases(chosen: Sequence[Mapping[str, Any]], out_dir: Path, cache: Path, *,
                   configs: Sequence[str] = ("A",), resume: bool = True, alternate: bool = False,
                   evaluator: Optional[Callable[..., Dict[str, Any]]] = None,
                   hydrator: Optional[Callable[..., Path]] = None, progress: Optional[Callable[[str], None]] = None,
                   **options: Any) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Each case of ``chosen`` under each of ``configs``: the results by configuration and case id.  A result is kept
    in ``out_dir/<config>/<case>.json`` and reused with ``resume`` (a case whose results are all there is not checked
    out again); ``alternate`` reverses the order of the configurations on every other case, so cache effects fall on
    each of them alike (as the experiment harness); ``options`` go to the evaluator."""
    evaluate_one = evaluator or evaluate
    check_out = hydrator or hydrate
    results: Dict[str, Dict[str, Dict[str, Any]]] = {c: {} for c in configs}
    for index, c in enumerate(chosen):
        order = list(configs)
        if alternate and index % 2:
            order.reverse()
        todo = []
        for config in order:
            path = Path(out_dir) / config / ("%s.json" % c["case_id"])
            if resume and path.is_file():
                results[config][c["case_id"]] = read_json(path)
            else:
                todo.append((config, path))
        if not todo:
            continue
        try:
            checkout = check_out(c, cache)
        except Exception as exc:  # noqa: BLE001
            for config, _ in todo:
                results[config][c["case_id"]] = {"case_id": c["case_id"], "config": config,
                                                 "error": "checkout: %s" % str(exc)[:300]}
            continue
        for config, path in todo:
            if progress is not None:
                progress("case %d/%d %s config %s" % (index + 1, len(chosen), c["case_id"], config))
            result = evaluate_one(c, checkout, config, **options)
            write_private(path, result)
            results[config][c["case_id"]] = result
    return results


def audit(manifest: Mapping[str, Any], out_dir: Path, cache: Path, *, configs: Sequence[str] = ("A",),
          partition: str = "all", case: Optional[str] = None, repository: Optional[str] = None, limit: int = 0,
          missing_fixes: bool = False, resume: bool = True, corpus_dir: Optional[str] = None,
          verify_timeout_s: float = 1200.0, fix_timeout_s: float = 1200.0,
          evaluator: Optional[Callable[..., Dict[str, Any]]] = None, hydrator: Optional[Callable[..., Path]] = None,
          progress: Optional[Callable[[str], None]] = None) -> Dict[str, Any]:
    """Evaluate the selected cases under ``configs`` (each result kept in ``out_dir/<config>/<case>.json``, reused with
    ``resume``) and write ``out_dir/summary.json``."""
    chosen = select(manifest, partition=partition, case=case, repository=repository, limit=limit,
                    missing_fixes=missing_fixes)
    results = evaluate_cases(chosen, out_dir, cache, configs=configs, resume=resume, evaluator=evaluator,
                             hydrator=hydrator, progress=progress, corpus_dir=corpus_dir,
                             verify_timeout_s=verify_timeout_s, fix_timeout_s=fix_timeout_s)
    summary = {"schema_version": SCHEMA_VERSION, "cases": len(chosen), "partition": partition,
               "configs": compare(results)}
    write_private(Path(out_dir) / "summary.json", summary)
    return summary


# --------------------------------------------------------------------------------------------
# proven-fix backfill
# --------------------------------------------------------------------------------------------

def _report_document(repo: Path, issues: Sequence[Any], descriptors: Sequence[Any], result: Any) -> Dict[str, Any]:
    from pyspector.reporting import Reporter

    return json.loads(Reporter(list(issues), "json", scan_root=repo, descriptors=list(descriptors),
                               verification=result.verification, fixes=result.fixes, meta=result.meta).generate())


class Replay:
    """A replayed case kept for fix retries: its copy of the checkout, the static scan of its finding, the pipeline
    result and the pipeline options; :meth:`close` removes the copy."""

    def __init__(self, work: Path, repo: Path, issues: List[Any], descriptors: List[Any], result: Any,
                 options: Any) -> None:
        self.work, self.repo, self.issues, self.descriptors = work, repo, issues, descriptors
        self.result, self.options = result, options

    def document(self) -> Dict[str, Any]:
        return _report_document(self.repo, self.issues, self.descriptors, self.result)

    def retry(self, feedback: Mapping[str, Mapping[str, Any]]) -> bool:
        """Search another model fix for each rejected proven fix, with the reviewer's objections (each candidate
        proved again): whether a fix changed."""
        from pyspector.verify.pipeline import retry_peer_rejected_fixes

        return retry_peer_rejected_fixes(self.repo, self.result, self.options, dict(feedback)) > 0

    def close(self) -> None:
        shutil.rmtree(str(self.work), ignore_errors=True)


def replay(case: Mapping[str, Any], checkout: Path, *, fix_ai: Any = None, corpus_dir: Optional[str] = None,
           work_root: Optional[Path] = None, verify_timeout_s: float = 1200.0, fix_timeout_s: float = 1200.0,
           runtime: str = "docker", fix_examples: Any = None) -> Tuple[Optional[Replay], str]:
    """Scan the case's checkout and verify and fix its finding (stable recipes; ``fix_ai`` adds model fix candidates,
    each still proved; ``fix_examples`` replays a fix approved before for the same bytes first): the :class:`Replay`,
    or ``(None, why there is none)``."""
    from pyspector.findings.enrich import descriptors_from_issues
    from pyspector.online.pipeline import scan_repository
    from pyspector.telemetry import EventLog
    from pyspector.verify.options import VerifyOptions
    from pyspector.verify.pipeline import PipelineOptions, run_pipeline

    work = Path(tempfile.mkdtemp(prefix="pyspector-backfill-", dir=str(work_root) if work_root else None)).resolve()
    try:
        repo = work / "repo"
        shutil.copytree(str(checkout), str(repo), symlinks=True, ignore=shutil.ignore_patterns(".git"))
        issues = list(scan_repository(repo, severity="LOW", corpus_dir=corpus_dir).issues)
        descriptors = descriptors_from_issues(issues, str(repo))
        index = pinned(case, issues, descriptors)
        if index is None:
            shutil.rmtree(str(work), ignore_errors=True)
            return None, "the scan no longer reports the finding"
        issues, descriptors = [issues[index]], [descriptors[index]]
        vopts = VerifyOptions.from_cli(mode="strict", runtime=runtime, work_root=str(work))
        popts = PipelineOptions(verify=True, fix=True, verify_options=vopts, use_recipes=True, corpus_dir=corpus_dir,
                                events=EventLog(component="pyspector.satori-backfill"),
                                verify_budget_s=verify_timeout_s, fix_budget_s=fix_timeout_s,
                                tests_timeout_s=float(min(300.0, fix_timeout_s)), fix_ai=fix_ai,
                                fix_examples=fix_examples)
        result = run_pipeline(repo, issues, popts, descriptors=descriptors)
    except BaseException:
        shutil.rmtree(str(work), ignore_errors=True)
        raise
    return Replay(work, repo, issues, descriptors, result, popts), ""


def _checkout_file(checkout: Path, rel: str) -> bytes:
    root = Path(checkout).resolve()
    path = (root / rel).resolve()
    path.relative_to(root)                    # ValueError outside the checkout
    return path.read_bytes()


def _fix_example(store: Any, issue: Mapping[str, Any], fix: Mapping[str, Any], verdict: Mapping[str, Any],
                 checkout: Path) -> bool:
    """Keep the replay store current with a reviewed fix: an approved model-written fix (its exact approved diff) is
    recorded, a replayed one the reviewer did not approve is forgotten.  Whether the store changed; never raises."""
    from pyspector.findings.model import FRAMEWORK_ALIASES
    from pyspector.fix.examples import MODEL_LANES, STRATEGY_REPLAY, sha256_hex
    from pyspector.online.peer_review import text_sha256

    lane, rel, diff = fix.get("strategy") or fix.get("operator"), str(fix.get("file") or ""), str(fix.get("diff") or "")
    approved = verdict.get("fix") if isinstance(verdict.get("fix"), Mapping) else {}
    finding_id, family = str(issue.get("finding_id") or ""), str(issue.get("family") or "")
    if store is None or not rel or lane not in MODEL_LANES + (STRATEGY_REPLAY,):
        return False
    try:
        original = _checkout_file(checkout, rel)
        if lane == STRATEGY_REPLAY:
            return verdict.get("decision") != "publish_fixed" and store.forget(family, finding_id, sha256_hex(original))
        if verdict.get("decision") != "publish_fixed" or approved.get("diff_sha256") != text_sha256(diff):
            return False
        framework = str((issue.get("entry") or {}).get("framework") or "").lower() or None
        return store.record(finding_id=finding_id, family=family, sink_family=str(issue.get("sink_family") or ""),
                            flow_shape=str(issue.get("flow_shape") or "unknown"),
                            framework=FRAMEWORK_ALIASES.get(framework, framework) if framework else None, file=rel,
                            original=original, diff=diff, lane=str(lane), reviewed=True) is not None
    except Exception:  # noqa: BLE001 - the replay store is an accelerator, never a reason to lose a case
        return False


def backfill_case(case: Mapping[str, Any], checkout: Path, out_dir: Path, *, client: Any = None,
                  sync: bool = False, fix_ai: Any = None, reviewer: Any = None, review_config: Any = None,
                  replayer: Optional[Callable[..., Tuple[Any, str]]] = None, corpus_dir: Optional[str] = None,
                  verify_timeout_s: float = 1200.0, fix_timeout_s: float = 1200.0,
                  fix_examples: Any = None) -> Dict[str, Any]:
    """Replay one case whose Satori finding has no proven fix.  A fix proven again is peer-reviewed; a ``retry_fix``
    verdict makes the model search another fix with every objection so far (as the online run, at most
    ``MAX_PEER_FIX_RETRIES`` times), each proved and reviewed again.  An approved fix (``publish_fixed`` for its
    exact diff) is imported into the existing finding with ``satori-v2 issue <id> import-fix REPORT
    --fingerprint F --attestation VERDICT`` when ``sync`` (else it is only staged).  The report, the verdicts and the
    result stay in ``out_dir/<case>``.  With a private replay store (``fix_examples``) the fix approved before for
    the same bytes is tried first, an approved model-written fix is kept and a replayed fix the reviewer rejects is
    forgotten."""
    from pyspector.online.peer_review import PeerReviewConfig, review_report
    from pyspector.online.pipeline import MAX_PEER_FIX_RETRIES, _accumulate_retry_feedback
    from pyspector.satori_format import satori_findings

    case_dir = Path(out_dir) / case["case_id"]
    shutil.rmtree(str(case_dir / "review"), ignore_errors=True)       # a bundle is never staged over another
    out: Dict[str, Any] = {"case_id": case["case_id"], "satori_issue_id": case["satori_issue_id"], "imported": False,
                           "retries": 0}
    started = time.monotonic()
    session = None
    try:
        session, why = (replayer or replay)(case, checkout, fix_ai=fix_ai, corpus_dir=corpus_dir,
                                            verify_timeout_s=verify_timeout_s, fix_timeout_s=fix_timeout_s,
                                            fix_examples=fix_examples)
        history: Dict[str, Mapping[str, Any]] = {}
        for round_number in range(MAX_PEER_FIX_RETRIES + 1):
            document = session.document() if session is not None else {"issues": []}
            issue = next((i for i in document.get("issues") or [] if isinstance(i, dict)), None)
            exploitation = (issue or {}).get("exploitation") or {}
            fix = (issue or {}).get("fix") or {}
            if issue is None:
                out.update(status="not-detected", reason=why or "the report lost the finding")
            elif exploitation.get("outcome") != "verified":
                out.update(status="not-verified",
                           reason=str(exploitation.get("reason") or exploitation.get("outcome") or "")[:300])
            elif fix.get("outcome") != "proven" or not str(fix.get("diff") or "").strip():
                out.update(status="no-proven-fix",
                           reason=str(fix.get("reason") or fix.get("outcome") or "no fix was proven")[:300])
            elif reviewer is None:
                out.update(status="unreviewed",
                           reason="a proven fix needs the peer review (the claude CLI) before it reaches Satori")
            else:
                single = dict(document, issues=[issue])
                review_report(single, subject=Path(checkout), repository=case["repository"],
                              revision=case["revision"], config=review_config or PeerReviewConfig(),
                              reviewer=reviewer, bundles_dir=case_dir / "review" / ("round-%d" % round_number))
                verdict = issue.get("peer_review") if isinstance(issue.get("peer_review"), dict) else {}
                out["decision"] = verdict.get("decision") or "review-failed"
                if verdict.get("decision") and _fix_example(fix_examples, issue, fix, verdict, Path(checkout)):
                    out["fix_example"] = "recorded" if verdict.get("decision") == "publish_fixed" else "forgotten"
                if verdict.get("decision") == "retry_fix" and fix_ai is not None and round_number < MAX_PEER_FIX_RETRIES:
                    history = dict(_accumulate_retry_feedback(history, {str(issue.get("finding_id")): verdict}))
                    if session.retry(history):
                        out["retries"] = round_number + 1
                        continue
                if verdict.get("decision") != "publish_fixed":
                    out["status"] = "not-approved"
                else:
                    single["findings"] = satori_findings(single)
                    report = write_private(case_dir / "report.json", single)
                    attestation = write_private(case_dir / "verdict.json", verdict)
                    fingerprint = next(f["fingerprint"] for f in single["findings"] if f.get("fingerprint"))
                    out.update(status="approved", fingerprint=fingerprint)
                    if sync:
                        done = client.run(["issue", case["satori_issue_id"], "import-fix", str(report),
                                           "--fingerprint", fingerprint, "--attestation", str(attestation)],
                                          timeout_s=300.0)
                        if done.returncode:
                            out["status"] = "import-failed"
                            out["reason"] = ((done.stderr or "") + (done.stdout or "")).strip()[-500:]
                        else:
                            out.update(status="imported", imported=True)
            break
    except Exception as exc:  # noqa: BLE001 - one case's failure never stops the backfill
        out["status"] = "error"
        out["reason"] = "%s: %s" % (type(exc).__name__, str(exc)[:300])
    finally:
        if session is not None:
            session.close()
    out["duration_s"] = round(time.monotonic() - started, 3)
    write_private(case_dir / "result.json", out)
    return out


def backfill(manifest: Mapping[str, Any], out_dir: Path, cache: Path, *, client: Any = None, sync: bool = False,
             fix_ai: Any = None, reviewer: Any = None, review_config: Any = None, case: Optional[str] = None,
             repository: Optional[str] = None, limit: int = 0, partition: str = "all",
             replayer: Optional[Callable[..., Tuple[Any, str]]] = None,
             hydrator: Optional[Callable[..., Path]] = None, corpus_dir: Optional[str] = None,
             verify_timeout_s: float = 1200.0, fix_timeout_s: float = 1200.0,
             progress: Optional[Callable[[str], None]] = None, fix_examples: Any = None) -> Dict[str, Any]:
    """Backfill every selected case whose finding has no proven fix in Satori (:func:`backfill_case`); a case
    already imported is not run again.  The private replay store is ``fix_examples`` (default: ``<out_dir>/
    fix-examples``)."""
    from pyspector.fix.examples import FixExampleStore

    check_out = hydrator or hydrate
    store = fix_examples if fix_examples is not None else FixExampleStore(Path(out_dir) / "fix-examples")
    chosen = [c for c in select(manifest, partition=partition, case=case, repository=repository,
                                missing_fixes=True) if c.get("satori_issue_id")]
    if limit > 0:
        chosen = chosen[:limit]
    results: List[Dict[str, Any]] = []
    for index, c in enumerate(chosen):
        previous = Path(out_dir) / c["case_id"] / "result.json"
        if previous.is_file() and read_json(previous).get("imported"):
            results.append(read_json(previous))
            continue
        if progress is not None:
            progress("case %d/%d %s" % (index + 1, len(chosen), c["case_id"]))
        try:
            checkout = check_out(c, cache)
        except Exception as exc:  # noqa: BLE001
            results.append({"case_id": c["case_id"], "status": "error", "reason": "checkout: %s" % str(exc)[:300]})
            continue
        results.append(backfill_case(c, checkout, out_dir, client=client, sync=sync, fix_ai=fix_ai, reviewer=reviewer,
                                     review_config=review_config, replayer=replayer, corpus_dir=corpus_dir,
                                     verify_timeout_s=verify_timeout_s, fix_timeout_s=fix_timeout_s,
                                     fix_examples=store))
    counts: Dict[str, int] = {}
    for r in results:
        counts[r.get("status", "?")] = counts.get(r.get("status", "?"), 0) + 1
    summary = {"cases": len(chosen), "sync": sync, "statuses": dict(sorted(counts.items())), "results": results}
    write_private(Path(out_dir) / "summary.json", summary)
    return summary


__all__ = ["build_manifest", "load_manifest", "select", "hydrate", "evaluate", "match", "pinned", "audit",
           "evaluate_cases", "compare", "Replay", "replay", "backfill_case", "backfill", "write_private",
           "DEFAULT_DIR", "MANIFEST_NAME"]
