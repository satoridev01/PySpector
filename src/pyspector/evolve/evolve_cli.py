"""``pyspector evolve``: evolution measured on real findings (the satori fork's additive command group).

``manifest`` builds the private benchmark of the findings Satori holds advisories for; ``audit`` runs it per recipe
configuration and compares each with no recipes; ``gate`` is the A/B gate a recipe corpus must pass before it is
published.  See :mod:`pyspector.evolve.satori_bench` and :mod:`pyspector.evolve.gate`.

Python 3.9 compatible.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional, Tuple

import click

from pyspector.evolve import satori_bench as SB


def _client(profile: Optional[str]):  # noqa: ANN202 - a seam tests replace
    from pyspector.online.satori import SatoriClient

    return SatoriClient(profile=profile)


@click.group(help="Evolution measured on real findings: the private benchmark of the findings Satori holds "
                  "advisories for, its audit per recipe configuration, and the gate a recipe corpus must pass before "
                  "it is published.")
def evolve() -> None:
    pass


@evolve.command("manifest", help="Build the private benchmark of the PySpector findings Satori holds: those of "
                                 "its reported advisories (--all-advisories adds the others) and its verified true "
                                 "positives without an advisory yet (--advisories-only leaves them out); one case "
                                 "per finding, pinned to its revision, split into train and holdout by repository.")
@click.option("--dir", "out_dir", type=click.Path(file_okay=False, path_type=Path), default=SB.DEFAULT_DIR,
              show_default=True, help="Private, git-ignored directory of the benchmark.")
@click.option("--all-advisories", is_flag=True, help="Also the advisories not reported to the maintainers yet.")
@click.option("--advisories-only", is_flag=True,
              help="Only the findings of advisories, not PySpector's findings Satori holds as true positives with a "
                   "verified exploit but no advisory yet (set by the synchronization after the peer review).")
@click.option("--seed", default=SB.DEFAULT_SEED, show_default=True, help="Salt of the train/holdout split.")
@click.option("--holdout-percent", type=click.IntRange(1, 99), default=SB.DEFAULT_HOLDOUT_PERCENT, show_default=True)
@click.option("--satori-profile", default=None, help="satori-v2 profile (default: $SATORI_PROFILE or 'default').")
def manifest_command(out_dir: Path, all_advisories: bool, advisories_only: bool, seed: str,
                     holdout_percent: int, satori_profile: Optional[str]) -> None:
    manifest = SB.build_manifest(_client(satori_profile), cache=out_dir / "cache", seed=seed,
                                 holdout_percent=holdout_percent, reported_only=not all_advisories,
                                 include_verified_issues=not advisories_only,
                                 progress=lambda line: click.echo(line, err=True))
    old_path = out_dir / SB.MANIFEST_NAME
    if old_path.is_file():
        old = SB.load_manifest(old_path)
        imported = [c for c in old["cases"] if c.get("source_kind") == "odoo_apps"]
        if imported and (str(old.get("seed")) != seed or int(old.get("holdout_percent") or 0) != holdout_percent):
            raise click.ClickException("existing Odoo Apps cases use another train/holdout split")
        by_id = {c["case_id"]: c for c in manifest["cases"]}
        by_id.update((c["case_id"], c) for c in imported)
        manifest["cases"] = [by_id[cid] for cid in sorted(by_id)]
        manifest["repositories"] = len({str(c.get("repository") or "").casefold() for c in manifest["cases"]})
    path = SB.write_private(out_dir / SB.MANIFEST_NAME, manifest)
    cases = manifest["cases"]
    holdout = sum(1 for c in cases if c["partition"] == "holdout")
    click.echo("%d case(s) of %d repositories from %d advisories (%d holdout); %s" % (
        len(cases), manifest["repositories"], manifest["advisories"], holdout, path))
    for why, count in manifest["left_out"].items():
        click.echo("  left out: %d %s" % (count, why))


@evolve.command("import-odoo", help="Import reviewed findings from a finished Odoo Apps online run into the "
                                      "private benchmark.  Pin ZIP bytes and split by publisher identity.")
@click.option("--state-dir", type=click.Path(exists=True, file_okay=False, path_type=Path), required=True,
              help="Finished `pyspector online` state directory.")
@click.option("--dir", "out_dir", type=click.Path(file_okay=False, path_type=Path), default=SB.DEFAULT_DIR,
              show_default=True, help="Private, git-ignored benchmark directory.")
@click.option("--seed", default=SB.DEFAULT_SEED, show_default=True)
@click.option("--holdout-percent", type=click.IntRange(1, 99), default=SB.DEFAULT_HOLDOUT_PERCENT,
              show_default=True)
def import_odoo_command(state_dir: Path, out_dir: Path, seed: str, holdout_percent: int) -> None:
    from pyspector.evolve.odoo_bench import import_run

    try:
        result = import_run(state_dir, out_dir, seed=seed, holdout_percent=holdout_percent)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo("%d reviewed case(s) imported, %d already present, %d skipped; %d pinned ZIP(s); %s" % (
        result["imported"], result["existing"], result["skipped"], result["artifacts"],
        out_dir / SB.MANIFEST_NAME))


@evolve.command("audit", help="Run the benchmark's cases through scan, verification and fixing under recipe "
                              "configurations (A: none, B: exploit, C: fix, D: exploit and fix, E: every kind) and "
                              "compare each with A.  Deterministic: no model is asked.  Exits 1 when a "
                              "configuration loses a case A detects, verifies or fixes.")
@click.option("--dir", "out_dir", type=click.Path(file_okay=False, path_type=Path), default=SB.DEFAULT_DIR,
              show_default=True)
@click.option("--config", "configs", multiple=True, type=click.Choice(["A", "B", "C", "D", "E"]),
              help="Configurations to run (repeatable; default: A and D).")
@click.option("--partition", type=click.Choice(["all", "train", "holdout"]), default="all", show_default=True)
@click.option("--case", default=None, help="One case id (or Satori finding id).")
@click.option("--repo", "repository", default=None, help="Only OWNER/REPO[@REVISION].")
@click.option("--limit", type=int, default=0, help="At most this many cases (0: all).")
@click.option("--missing-fixes", is_flag=True, help="Only cases whose finding has no proven fix in Satori.")
@click.option("--no-resume", is_flag=True, help="Evaluate again cases with a result already.")
@click.option("--corpus", "corpus_dir", default=None, help="Recipe corpus directory (default: the packaged one).")
@click.option("--verify-timeout", type=float, default=1200.0, show_default=True)
@click.option("--fix-timeout", type=float, default=1200.0, show_default=True)
def audit_command(out_dir: Path, configs: Tuple[str, ...], partition: str, case: Optional[str],
                  repository: Optional[str], limit: int, missing_fixes: bool, no_resume: bool,
                  corpus_dir: Optional[str], verify_timeout: float, fix_timeout: float) -> None:
    path = out_dir / SB.MANIFEST_NAME
    if not path.is_file():
        raise click.ClickException("no benchmark at %s: run `pyspector evolve manifest` first" % path)
    configs = tuple(dict.fromkeys(("A",) + (configs or ("D",))))
    summary = SB.audit(SB.load_manifest(path), out_dir / "audit", out_dir / "cache", configs=configs,
                       partition=partition, case=case, repository=repository, limit=limit,
                       missing_fixes=missing_fixes, resume=not no_resume, corpus_dir=corpus_dir,
                       verify_timeout_s=verify_timeout, fix_timeout_s=fix_timeout,
                       progress=lambda line: click.echo(line, err=True))
    click.echo(json.dumps(summary, indent=2))
    if any(v.get("accepted") is False for v in summary["configs"].values()):
        sys.exit(1)


@evolve.command("gate", help="The recipe gate a corpus must pass before it is published. Positive cases and "
                             "peer-review or real-attempt negative cases run without recipes (A) and with stable "
                             "exploit/fix recipes (D). Stable detection recipes also run in E. Every configuration "
                             "uses the same attempt budget and no model. Promotion requires no false positive, "
                             "incorrect fix, benign regression or lost case, plus detection, exploit or fix lift "
                             "(detection lift is eligible only in E). The decision is recorded privately for this "
                             "exact corpus: `pyspector "
                             "recipes publish` and `pyspector online --publish` refuse to push recipes without a "
                             "promoting one.  Resumable.  Exits 0 promote, 2 held (safe, no lift), 1 failed.")
@click.option("--dir", "out_dir", type=click.Path(file_okay=False, path_type=Path), default=SB.DEFAULT_DIR,
              show_default=True, help="Private directory of the benchmark; the decision is recorded in its gate/.")
@click.option("--corpus", "corpus_dir", type=click.Path(file_okay=False, path_type=Path), default=None,
              help="The recipe corpus to gate (default: the packaged one, or $PYSPECTOR_CORPUS_DIR).")
@click.option("--limit", type=click.IntRange(min=0), default=0, show_default=True,
              help="At most this many positive and this many negative cases (0: all).")
@click.option("--attempt-budget", type=click.IntRange(min=1), default=None,
              help="Exploit plans per finding in both configurations (default: the verifier's).")
@click.option("--fix-attempt-budget", type=click.IntRange(min=1), default=None,
              help="Fix attempts per finding in both configurations (default: the experiment harness's, 2).")
@click.option("--no-resume", is_flag=True, help="Evaluate again the cases with a result for this corpus, scanner "
                                                "and budget.")
@click.option("--verify-timeout", type=float, default=1200.0, show_default=True)
@click.option("--fix-timeout", type=float, default=1200.0, show_default=True)
@click.option("--json", "json_output", is_flag=True, help="Print the recorded decision as JSON.")
def gate_command(out_dir: Path, corpus_dir: Optional[Path], limit: int, attempt_budget: Optional[int],
                 fix_attempt_budget: Optional[int], no_resume: bool, verify_timeout: float, fix_timeout: float,
                 json_output: bool) -> None:
    from pyspector.evolve import gate as G

    try:
        record = G.run_gate(out_dir, corpus_dir=corpus_dir, limit=limit, attempt_budget=attempt_budget,
                            fix_attempt_budget=fix_attempt_budget, resume=not no_resume,
                            verify_timeout_s=verify_timeout, fix_timeout_s=fix_timeout,
                            progress=lambda line: click.echo(line, err=True))
    except G.GateError as exc:
        raise click.ClickException(str(exc))
    click.echo(json.dumps(record, indent=2, sort_keys=True) if json_output else G.render(record))
    code = G.exit_code(record)
    if code:
        sys.exit(code)


@evolve.command("backfill", help="Replay the benchmark's cases whose Satori finding has no proven fix: scan, "
                                 "verify and fix the pinned revision again (model fix candidates included, each "
                                 "proved), have a proven fix peer-reviewed, and with --sync-fixes attach an approved "
                                 "fix to the existing finding (satori-v2 issue ID import-fix).  Without "
                                 "--sync-fixes nothing reaches Satori: the report and the verdict are staged.")
@click.option("--dir", "out_dir", type=click.Path(file_okay=False, path_type=Path), default=SB.DEFAULT_DIR,
              show_default=True)
@click.option("--sync-fixes", is_flag=True, help="Import every approved fix into its Satori finding.")
@click.option("--case", default=None, help="One case id (or Satori finding id).")
@click.option("--repo", "repository", default=None, help="Only OWNER/REPO[@REVISION].")
@click.option("--limit", type=int, default=0, help="At most this many cases (0: all).")
@click.option("--no-ai-fix", is_flag=True, help="Only deterministic fixes (no model fix candidates).")
@click.option("--corpus", "corpus_dir", default=None, help="Recipe corpus directory (default: the packaged one).")
@click.option("--verify-timeout", type=float, default=1200.0, show_default=True)
@click.option("--fix-timeout", type=float, default=1200.0, show_default=True)
@click.option("--satori-profile", default=None, help="satori-v2 profile (default: $SATORI_PROFILE or 'default').")
def backfill_command(out_dir: Path, sync_fixes: bool, case: Optional[str], repository: Optional[str], limit: int,
                     no_ai_fix: bool, corpus_dir: Optional[str], verify_timeout: float, fix_timeout: float,
                     satori_profile: Optional[str]) -> None:
    from pyspector.llm.claude import ClaudeCLI
    from pyspector.online.peer_review import PeerReviewConfig, run_peer_review

    path = out_dir / SB.MANIFEST_NAME
    if not path.is_file():
        raise click.ClickException("no benchmark at %s: run `pyspector evolve manifest` first" % path)
    cli = ClaudeCLI()
    if not cli.available():
        raise click.ClickException("the backfill needs the claude CLI (Claude Code) for its peer review")
    config = PeerReviewConfig()
    fix_ai = None
    if not no_ai_fix:
        from pyspector.fix.ai_fix import ClaudeFixAdvisor

        fix_ai = ClaudeFixAdvisor()
    summary = SB.backfill(SB.load_manifest(path), out_dir / "backfill", out_dir / "cache",
                          client=_client(satori_profile), sync=sync_fixes, fix_ai=fix_ai,
                          reviewer=lambda bundle: run_peer_review(bundle, config, cli), review_config=config,
                          case=case, repository=repository, limit=limit, corpus_dir=corpus_dir,
                          verify_timeout_s=verify_timeout, fix_timeout_s=fix_timeout,
                          progress=lambda line: click.echo(line, err=True))
    click.echo(json.dumps({k: v for k, v in summary.items() if k != "results"}, indent=2))
    if any(r.get("status") in ("error", "import-failed") for r in summary["results"]):
        sys.exit(1)


def _source_root() -> Path:
    """The git checkout this PySpector runs from (the tree a repair edits)."""
    import subprocess

    package = Path(__file__).resolve().parents[1]
    done = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=str(package), capture_output=True, text=True)
    root = Path(done.stdout.strip()) if done.returncode == 0 else None
    if root is None or not (root / "src" / "pyspector").is_dir():
        raise click.ClickException("this PySpector does not run from a git checkout: pass --source")
    return root


@evolve.command("repair", help="Repair a blind spot of the scanner from a real finding the current tree does not "
                               "verify: a Claude agent (Read, Edit, Write, Grep, Glob; no shell) edits a git worktree "
                               "of the checkout, only the scanner (the Rust core, the rules, the unit tests), and the "
                               "edit is kept only if the rebuilt scanner verifies the case, the precision holdout of "
                               "safe applications gets no new finding, no passing unit test fails and the diff names "
                               "nothing of the case.  An accepted repair is committed and cherry-picked onto the "
                               "checkout's branch; --push pushes it.")
@click.option("--dir", "out_dir", type=click.Path(file_okay=False, path_type=Path), default=SB.DEFAULT_DIR,
              show_default=True)
@click.option("--case", default=None, help="One case id (or Satori finding id).")
@click.option("--repo", "repository", default=None, help="Only OWNER/REPO[@REVISION].")
@click.option("--limit", type=int, default=1, show_default=True, help="At most this many cases (0: all).")
@click.option("--attempts", type=click.IntRange(1, 10), default=3, show_default=True)
@click.option("--budget", type=float, default=2400.0, show_default=True, help="Seconds shared by a case's attempts.")
@click.option("--model", default="claude-sonnet-5-5", show_default=True)
@click.option("--push", is_flag=True, help="Push each integrated repair (default: commits stay local).")
@click.option("--source", type=click.Path(file_okay=False, path_type=Path), default=None,
              help="The PySpector git checkout to repair (default: the one this command runs from).")
def repair_command(out_dir: Path, case: Optional[str], repository: Optional[str], limit: int, attempts: int,
                   budget: float, model: str, push: bool, source: Optional[Path]) -> None:
    import shutil as _shutil

    from pyspector.evolve.self_heal import RepairOptions, repair_case

    path = out_dir / SB.MANIFEST_NAME
    if not path.is_file():
        raise click.ClickException("no benchmark at %s: run `pyspector evolve manifest` first" % path)
    if _shutil.which("claude") is None:
        raise click.ClickException("the repair needs the claude CLI (Claude Code) on PATH")
    root = Path(source).resolve() if source is not None else _source_root()
    chosen = SB.select(SB.load_manifest(path), case=case, repository=repository, limit=limit)
    if not chosen:
        raise click.ClickException("no positive case matches")
    options = RepairOptions(attempts=attempts, budget_s=budget, model=model, push=push)
    results = []
    for c in chosen:
        click.echo("case %s (%s %s:%s)" % (c["case_id"], c["rule_id"], c["file"], c["line"]), err=True)
        checkout = SB.hydrate(c, out_dir / "cache")
        result = repair_case(c, checkout, source=root, cache=out_dir / "self-heal", options=options,
                             progress=lambda line: click.echo("  " + line, err=True))
        SB.write_private(out_dir / "self-heal" / "results" / ("%s.json" % c["case_id"]), result)
        results.append({k: result.get(k) for k in ("case_id", "status", "reason", "commit", "pushed")})
    click.echo(json.dumps(results, indent=2))
    if any(r["status"] in ("refused", "not-repaired", "repaired-not-integrated") for r in results):
        sys.exit(1)
