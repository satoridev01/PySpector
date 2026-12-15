"""``recipes`` command group: validate, lint, show, stats, stage, review, promote, publish.

The group is **not** registered in the main CLI here (the integrator does that with
``main.add_command(recipes)``).  Every command accepts ``--corpus DIR`` (default: the packaged corpus /
``$PYSPECTOR_CORPUS_DIR``) and ``--json`` (machine-readable output) either before or after the
sub-command name, and exits non-zero on failures.

* ``validate [DIR]``  schema + privacy + id + manifest consistency of a corpus; exit 1 on any problem.
* ``lint [DIR]``      privacy lint only.
* ``show ID``         one recipe (id or unique prefix) with its *calculated* maturity.
* ``stats``           counts by kind/maturity and aggregated persisted stats (``--events FILE`` adds a
                      JSONL outcome-event aggregation).
* ``stage``           stage candidate recipes (JSON file) into a private staging directory.
* ``review``          deterministic peer review of a staging directory; writes ``review.json`` and the
                      attestation; exit 0 only for ``approve``.
* ``promote``         verify the attestation and write the staged recipes into the corpus at their
                      calculated maturity.  **Never pushes.**
* ``publish``         commit + push recipe changes to ``satori`` via :mod:`pyspector.evolve.gitpush`;
                      dry-run by default, ``--no-dry-run`` plus every guard required, among them a passing
                      ``pyspector evolve gate`` decision for the exact corpus (``--bench-dir``).

Python 3.9 compatible.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import click

from pyspector.evolve import attestation as att_mod
from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import gitpush, privacy, peer_review, promote as promote_mod, stats as stats_mod
from pyspector.evolve.peer_review import ReviewEvidence

__all__ = ["recipes"]


def _emit(ctx: click.Context, payload: Any, human: Callable[[Any], str]) -> None:
    if ctx.obj.get("json"):
        click.echo(json.dumps(payload, indent=2, sort_keys=True, default=str))
    else:
        click.echo(human(payload))


def _common(fn: Callable[..., Any]) -> Callable[..., Any]:
    fn = click.option("--json", "json_flag", is_flag=True, default=False, help="Machine-readable output.")(fn)
    fn = click.option("--corpus", "corpus_opt", type=click.Path(file_okay=False), default=None,
                      help="Corpus directory (default: the packaged corpus).")(fn)
    return fn


def _setup(ctx: click.Context, corpus_opt: Optional[str], json_flag: bool) -> Path:
    if json_flag:
        ctx.obj["json"] = True
    if corpus_opt:
        ctx.obj["corpus"] = corpus_opt
    return Path(ctx.obj.get("corpus") or corpus_mod.default_corpus_dir())


def _fail(ctx: click.Context, message: str, payload: Optional[Dict[str, Any]] = None, code: int = 1) -> None:
    if ctx.obj.get("json"):
        click.echo(json.dumps(dict(payload or {}, error=message), indent=2, sort_keys=True, default=str))
    else:
        click.echo("error: " + message, err=True)
    ctx.exit(code)


def _read_json(ctx: click.Context, path: str, what: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        _fail(ctx, "%s is not readable JSON" % what)
    return None


@click.group(help="Recipe corpus tooling: validate, review and promote anonymous recipes.")
@click.option("--corpus", "corpus_opt", type=click.Path(file_okay=False), default=None,
              help="Corpus directory (default: the packaged corpus).")
@click.option("--json", "json_flag", is_flag=True, default=False, help="Machine-readable output.")
@click.pass_context
def recipes(ctx: click.Context, corpus_opt: Optional[str], json_flag: bool) -> None:
    ctx.ensure_object(dict)
    ctx.obj["corpus"] = corpus_opt
    ctx.obj["json"] = json_flag


# --------------------------------------------------------------------------------------------
@recipes.command("validate")
@click.argument("directory", required=False, type=click.Path(file_okay=False))
@_common
@click.pass_context
def validate_cmd(ctx: click.Context, directory: Optional[str], corpus_opt: Optional[str], json_flag: bool) -> None:
    """Validate every recipe of a corpus directory (schema, privacy, id, manifest)."""
    base = _setup(ctx, corpus_opt, json_flag)
    target = Path(directory) if directory else base
    corpus = corpus_mod.load_corpus(target)
    problems = corpus.validate()
    payload = {"directory": str(target), "recipes": len(corpus), "counts": corpus.counts(), "problems": problems,
               "ok": not problems}
    _emit(ctx, payload, lambda p: "%d recipe(s) in %s: %s" % (p["recipes"], p["directory"],
                                                              "ok" if p["ok"] else "%d problem file(s)" % len(p["problems"]))
          + "".join("\n  %s: %s" % (k, "; ".join(v[:3])) for k, v in sorted(problems.items())))
    ctx.exit(0 if not problems else 1)


@recipes.command("lint")
@click.argument("directory", required=False, type=click.Path(file_okay=False))
@_common
@click.pass_context
def lint_cmd(ctx: click.Context, directory: Optional[str], corpus_opt: Optional[str], json_flag: bool) -> None:
    """Privacy-lint every recipe file below a directory."""
    base = _setup(ctx, corpus_opt, json_flag)
    target = Path(directory) if directory else base
    found = privacy.lint_corpus(target)
    payload = {"directory": str(target), "violations": {k: [v.to_dict() for v in vs] for k, vs in sorted(found.items())},
               "ok": not found}
    _emit(ctx, payload, lambda p: ("clean: %s" % p["directory"]) if p["ok"] else "\n".join(
        "%s: %s" % (k, ", ".join(sorted({v["code"] for v in vs}))) for k, vs in sorted(p["violations"].items())))
    ctx.exit(0 if not found else 1)


@recipes.command("show")
@click.argument("recipe_id")
@_common
@click.pass_context
def show_cmd(ctx: click.Context, recipe_id: str, corpus_opt: Optional[str], json_flag: bool) -> None:
    """Show one recipe (id or unique prefix of >= 4 characters) with its calculated maturity."""
    base = _setup(ctx, corpus_opt, json_flag)
    corpus = corpus_mod.load_corpus(base)
    hits = [r for r in corpus.all() if r.id == recipe_id] or (
        [r for r in corpus.all() if len(recipe_id) >= 4 and r.id.startswith(recipe_id)])
    if not hits:
        _fail(ctx, "no such recipe")
    if len(hits) > 1:
        _fail(ctx, "ambiguous id prefix (%d matches)" % len(hits))
    item = hits[0]
    payload = {"recipe": item.recipe, "kind": item.kind, "valid": item.valid, "errors": item.errors,
               "privacy": [v.to_dict() for v in item.privacy], "maturity": item.maturity.to_dict()}
    _emit(ctx, payload, lambda p: json.dumps(p["recipe"], indent=2, sort_keys=True) + "\n# calculated maturity: %s (claimed %s)"
          % (p["maturity"]["effective"], p["maturity"]["claimed"]))


@recipes.command("stats")
@click.option("--events", "events_file", type=click.Path(dir_okay=False), default=None, help="JSONL outcome events.")
@_common
@click.pass_context
def stats_cmd(ctx: click.Context, events_file: Optional[str], corpus_opt: Optional[str], json_flag: bool) -> None:
    """Counts by kind and calculated maturity, plus aggregated stats."""
    base = _setup(ctx, corpus_opt, json_flag)
    corpus = corpus_mod.load_corpus(base)
    totals: Dict[str, Dict[str, float]] = {}
    for item in corpus.all():
        bucket = totals.setdefault(item.kind, {})
        raw = item.recipe.get("stats") if isinstance(item.recipe.get("stats"), dict) else {}
        for key, value in raw.items():
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                bucket[key] = round(bucket.get(key, 0) + value, 3)
    payload: Dict[str, Any] = {"directory": str(base), "recipes": len(corpus), "counts": corpus.counts(), "stats": totals}
    if events_file:
        try:
            events = stats_mod.StatsStore.load(events_file)
        except Exception:
            _fail(ctx, "events file is not readable")
        payload["events"] = {rid: s.to_dict() for rid, s in stats_mod.aggregate(events, collapse=True).items()}
    _emit(ctx, payload, lambda p: "%d recipe(s)\n%s" % (p["recipes"], json.dumps(p["counts"], sort_keys=True)))


# --------------------------------------------------------------------------------------------
@recipes.command("stage")
@click.option("--candidates", "candidates_file", required=True, type=click.Path(dir_okay=False),
              help="JSON file: a list of recipes, or {\"candidates\": [...]}.")
@click.option("--staging", "staging_dir", required=True, type=click.Path(file_okay=False),
              help="New or empty staging directory (outside the corpus).")
@_common
@click.pass_context
def stage_cmd(ctx: click.Context, candidates_file: str, staging_dir: str, corpus_opt: Optional[str], json_flag: bool) -> None:
    """Stage candidate recipes for review (the live corpus is only read)."""
    base = _setup(ctx, corpus_opt, json_flag)
    raw = _read_json(ctx, candidates_file, "candidates file")
    items = raw.get("candidates") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        _fail(ctx, "candidates must be a list")
    recipes_in = [i.get("recipe", i) if isinstance(i, dict) else i for i in items]
    try:
        staged = promote_mod.stage_candidates(base, [r for r in recipes_in if isinstance(r, dict)], staging_dir)
    except promote_mod.PromotionError as exc:
        _fail(ctx, str(exc))
    payload = {"staging": str(staged.staging_dir), "staged": staged.ids, "rejected": staged.rejected,
               "artifact_sha256": staged.artifact_sha256, "base_manifest_sha256": staged.base_manifest_sha256}
    _emit(ctx, payload, lambda p: "staged %d recipe(s) in %s (%d rejected)" % (len(p["staged"]), p["staging"], len(p["rejected"])))
    ctx.exit(0 if staged.recipes else 1)


@recipes.command("review")
@click.option("--staging", "staging_dir", required=True, type=click.Path(exists=True, file_okay=False))
@click.option("--evidence", "evidence_file", type=click.Path(dir_okay=False), default=None,
              help="JSON: {events, fixtures: {recipe id: [fixture, ...]}, stable_regressions}.")
@click.option("--private-term", "private_terms", multiple=True, help="Run-specific string that must not appear.")
@click.option("--public-module", "public_modules", multiple=True, help="Extra public module for detection callees.")
@_common
@click.pass_context
def review_cmd(ctx: click.Context, staging_dir: str, evidence_file: Optional[str], private_terms: Tuple[str, ...],
               public_modules: Tuple[str, ...], corpus_opt: Optional[str], json_flag: bool) -> None:
    """Deterministic peer review of a staging directory; writes review.json and attestation.json."""
    base = _setup(ctx, corpus_opt, json_flag)
    try:
        staged = promote_mod.StagedSet.load(staging_dir)
    except promote_mod.PromotionError as exc:
        _fail(ctx, str(exc))
    evidence = ReviewEvidence.from_dict(_read_json(ctx, evidence_file, "evidence file")) if evidence_file else ReviewEvidence()
    report = peer_review.review(staged, evidence, existing=promote_mod.live_recipes(base), private_terms=list(private_terms),
                                public_modules=list(public_modules), base_manifest_sha256=staged.base_manifest_sha256)
    doc = report.to_dict()
    (staged.staging_dir / promote_mod.REVIEW_FILE).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if report.attestation is not None:
        staged.attestation_path.write_text(att_mod.dump_attestation(report.attestation), encoding="utf-8")
    _emit(ctx, doc, lambda d: "decision: %s (%d blocking finding(s))\n%s" % (
        d["decision"], len([f for f in d["findings"] if f["severity"] == "blocking"]),
        "\n".join("  [%s] %s %s" % (f["severity"], f["code"], f["path"]) for f in d["findings"][:30])))
    ctx.exit(0 if report.approved else 1)


@recipes.command("promote")
@click.option("--staging", "staging_dir", required=True, type=click.Path(exists=True, file_okay=False))
@click.option("--evidence", "evidence_file", type=click.Path(dir_okay=False), default=None)
@click.option("--attestation", "attestation_file", type=click.Path(dir_okay=False), default=None,
              help="Attestation JSON (default: <staging>/attestation.json).")
@_common
@click.pass_context
def promote_cmd(ctx: click.Context, staging_dir: str, evidence_file: Optional[str], attestation_file: Optional[str],
                corpus_opt: Optional[str], json_flag: bool) -> None:
    """Write the staged recipes into the corpus at their calculated maturity.  Never pushes."""
    base = _setup(ctx, corpus_opt, json_flag)
    try:
        staged = promote_mod.StagedSet.load(staging_dir)
    except promote_mod.PromotionError as exc:
        _fail(ctx, str(exc))
    evidence = ReviewEvidence.from_dict(_read_json(ctx, evidence_file, "evidence file")) if evidence_file else ReviewEvidence()
    source = attestation_file or str(staged.attestation_path)
    try:
        result = promote_mod.promote(staged, source, base, evidence)
    except att_mod.AttestationError as exc:
        _fail(ctx, str(exc))
    except promote_mod.PromotionRefused as exc:
        _fail(ctx, "promotion refused", {"reasons": exc.reasons})
    payload = result.to_dict()
    _emit(ctx, payload, lambda p: "promoted %d recipe(s) into %s\n%s" % (len(p["written"]), base, "\n".join(
        "  %s %s -> %s (%s)" % (w["kind"], w["id"], w["maturity"], w["action"]) for w in p["written"])))


@recipes.command("publish")
@click.option("--repo", "repo_dir", required=True, type=click.Path(exists=True, file_okay=False))
@click.option("--attestation", "attestation_file", required=True, type=click.Path(exists=True, dir_okay=False))
@click.option("--branch", default=gitpush.REQUIRED_BRANCH, show_default=True)
@click.option("--remote", default="origin", show_default=True)
@click.option("--expected-remote-sha", default=None, help="Lease: the sha the remote branch must have ('' = absent).")
@click.option("--dry-run/--no-dry-run", "dry_run", default=True, show_default=True,
              help="Plan only (default); --no-dry-run commits and pushes.")
@click.option("--local-only", is_flag=True, default=False, help="Refuse to publish.")
@click.option("--no-evolve", is_flag=True, default=False, help="Refuse to publish.")
@click.option("--allow-local-remote", is_flag=True, default=False, hidden=True,
              help="Testing only: allow a local-path remote (needs PYSPECTOR_ALLOW_LOCAL_REMOTE=1).")
@click.option("--bench-dir", type=click.Path(file_okay=False), default=None,
              help="Private benchmark of real findings whose `pyspector evolve gate` decision must promote this exact "
                   "corpus (default: <repo>/corpus/regressions/satori).")
@_common
@click.pass_context
def publish_cmd(ctx: click.Context, repo_dir: str, attestation_file: str, branch: str, remote: str,
                expected_remote_sha: Optional[str], dry_run: bool, local_only: bool, no_evolve: bool,
                allow_local_remote: bool, bench_dir: Optional[str], corpus_opt: Optional[str], json_flag: bool) -> None:
    """Commit + push recipe-only changes to satori (dry-run by default)."""
    _setup(ctx, corpus_opt, json_flag)
    if allow_local_remote and os.environ.get("PYSPECTOR_ALLOW_LOCAL_REMOTE") != "1":
        _fail(ctx, "--allow-local-remote is for tests only (set PYSPECTOR_ALLOW_LOCAL_REMOTE=1 to use it)", {})
    try:
        result = gitpush.publish_recipe_changes(
            repo_dir, branch=branch, remote=remote, attestation=attestation_file, expected_remote_sha=expected_remote_sha,
            local_only=local_only, no_evolve=no_evolve, dry_run=dry_run, allow_local_remote=allow_local_remote,
            bench_dir=bench_dir)
    except gitpush.PublishRefused as exc:
        shown = ": " + exc.detail if exc.code.startswith("gate-") else ""      # what to run before publishing
        _fail(ctx, "publish refused (%s)%s" % (exc.code, shown), {"code": exc.code, "detail": exc.detail})
    except gitpush.PublishError as exc:
        _fail(ctx, "publish failed (%s)" % exc.code, {"code": exc.code, "detail": exc.detail,
                                                       "result": exc.result.to_dict() if exc.result else None})
    payload = result.to_dict()
    _emit(ctx, payload, lambda p: ("DRY RUN - nothing committed\n" if p["dry_run"] else "published %s\n" % p["commit_sha"])
          + p["diff_stat"] + "\n" + p["commit_message"])


def main(argv: Optional[Sequence[str]] = None) -> int:  # pragma: no cover - convenience entry point
    try:
        recipes.main(args=list(argv) if argv is not None else None, standalone_mode=False)
    except click.exceptions.Exit as exc:
        return int(exc.exit_code)
    except click.ClickException as exc:
        exc.show()
        return exc.exit_code
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
