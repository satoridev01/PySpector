"""``pyspector online``: the click command of the online controller.

Registered on the main group by ``pyspector/cli.py`` (``cli.add_command(online_command, name="online")``).

Actions (mutually exclusive): the default pass (discover, verify, fix, learn), ``--preflight`` (run the checks,
print, exit non-zero when one fails), ``--estimate`` (print the run-time estimate, exit) and ``--dry-run``
(discover + enqueue only).

Invariants
    * Option conflicts are usage errors (exit 2) detected before anything runs: ``--publish`` with
      ``--local-only`` / ``--no-evolve`` / ``--dry-run``, ``--include-candidates`` with ``--no-evolve``,
      ``--preflight`` with ``--estimate``, ``--local-only`` without ``--repos``.
    * Exit codes: 0 finished/stopped/dry-run/preflight ready/estimate; 1 preflight failed or the pass crashed;
      2 usage error; 3 another controller holds the state directory.
    * ``--json`` writes exactly one JSON document to stdout (summary, preflight report or estimate); progress and
      diagnostics go to stderr.
    * No network access happens for ``--preflight``/``--estimate`` with ``--local-only`` (the checks that would
      need the network are skipped) and ``--estimate`` never touches the network at all.

Python 3.9 compatible.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import click

from pyspector.online.controller import (EXIT_FAILURE, EXIT_LOCKED, EXIT_OK, OnlineController, OnlineOptionsError,
                                         PreflightFailed, online_estimate)
from pyspector.online.governor import DEFAULT_MIN_FREE_GIB
from pyspector.online.pipeline import DEFAULT_STATE_DIR, OnlineOptions
from pyspector.online.state import LockHeldError

__all__ = ["online_command", "options_from_params"]

_HELP = """\
Discover recently pushed public repositories, verify their findings by exploiting them in an isolated sandbox,
prove deterministic fixes and (unless --no-evolve) learn anonymous recipes - with a durable queue, resume,
resource limits and a structured timing log.

\b
  pyspector online --since 24h --min-stars 5 --limit 50 --run-minutes 120
  pyspector online --preflight              check Docker, git, disk, token ... and exit
  pyspector online --estimate               print the run-time estimate and exit
  pyspector online --local-only --repos repos.txt --runtime local --no-evolve

\b
State lives in --state-dir: online.lock, state.json, queue.sqlite, events.jsonl, summary.json and
runs/<owner>__<repo>/ (the PRIVATE evidence of each repository).  Re-running the same command resumes: completed
repositories are skipped and interrupted ones are retried.  satori-sync.json keeps each Satori sync until Satori
confirmed it and peer-review-retries.json the peer reviews a transient model failure deferred: both are retried
later in the pass and at the start of the next one, a bounded number of times.  Create <state-dir>/stop.flag, or press
Ctrl-C once, for a graceful stop (in-flight work drains for --run-drain-minutes); a second Ctrl-C stops hard.

\b
--local-only   no remote effects at all: no GitHub API, no network clone (only local paths in --repos), no push.
--no-evolve    recipes are consumed but nothing is learned, staged or promoted.
--publish      explicit opt-in: after the pass, commit and push the recipe-only changes to satori with
               the guarded publisher (never the default; refuses with --local-only/--no-evolve, and without
               a `pyspector evolve gate` decision promoting the exact corpus: the attestation is then kept in
               <state-dir>/publish/ for `pyspector recipes publish` after the gate).
GitHub access uses GITHUB_TOKEN / GH_TOKEN (read-only is enough); the token is never printed or logged.

\b
Docker verifications run in at most max(2, CPUs/2) slots; on Linux the governor sheds them under memory, CPU or
I/O pressure (PSI) and adds them back while the host is healthy.  Under --min-free-gb no new clone, build or
verification starts until disk is freed.  The BuildKit cache is measured, never pruned.
"""


def _echo_err(message: str) -> None:
    click.echo(message, err=True)


@click.command("online", help=_HELP, context_settings={"max_content_width": 110})
@click.option("--since", default="24h", show_default=True, metavar="DURATION|DATE",
              help="Repositories pushed since this long ago (24h, 7d, 90m) or since an ISO-8601 time.")
@click.option("--until", default=None, metavar="DATE", help="Repositories pushed before this ISO-8601 time.")
@click.option("--limit", type=click.IntRange(min=0), default=0, show_default=True,
              help="Maximum repositories to discover (0 = no limit).")
@click.option("--min-stars", type=click.IntRange(min=0), default=0, show_default=True, help="Minimum GitHub stars.")
@click.option("--max-size-kb", type=click.IntRange(min=1), default=100 * 1024, show_default=True,
              help="Skip repositories larger than this (KiB).")
@click.option("--language", default="Python", show_default=True, help="GitHub language filter.")
@click.option("--repos", "repos_file", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None,
              help="Process these repositories instead of searching GitHub: one owner/repo[@rev], GitHub URL or "
                   "(with --local-only) local directory per line; '#' starts a comment.")
@click.option("--odoo-apps", "odoo_apps_file", type=click.Path(exists=True, dir_okay=False, path_type=Path),
              default=None, help="Process Odoo Apps 19.0/20.0 listing URLs, one per line, instead of GitHub search.")
@click.option("--odoo-archive-dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="Authorized ZIPs for --odoo-apps: DIR/<series>/<technical_name>.zip. Store downloads that "
                   "require a browser or account are not bypassed.")
@click.option("--odoo-app-url", default=None, metavar="URL",
              help="Process one direct Odoo Apps 19.0/20.0 ZIP URL; requires --odoo-archive.")
@click.option("--odoo-archive", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None,
              help="ZIP the calling playbook downloaded for --odoo-app-url; PySpector validates and pins it.")
@click.option("--concurrency", type=click.IntRange(min=1), default=None,
              help="Repositories processed in parallel (default: derived from CPUs/memory and --utilization).")
@click.option("--utilization", type=click.FloatRange(min=0, max=1, min_open=True), default=0.8, show_default=True,
              help="Fraction of the host's CPUs and memory the automatic concurrency may use.")
@click.option("--docker-cpus", type=click.FloatRange(min=0, min_open=True), default=None,
              help="CPU limit of each Docker sandbox (default 1).")
@click.option("--docker-memory", default=None, metavar="SIZE", help="Memory limit of each Docker sandbox, e.g. 2g.")
@click.option("--pids-limit", type=click.IntRange(min=16), default=None, help="Process limit of each Docker sandbox.")
@click.option("--run-minutes", type=click.FloatRange(min=0, min_open=True), default=None,
              help="Wall-clock budget of the pass; no new repository starts once only the drain window is left.")
@click.option("--run-drain-minutes", type=click.FloatRange(min=0), default=None,
              help="Window reserved at the end of the budget (and after a graceful stop) for in-flight work "
                   "(default 15).")
@click.option("--verify-timeout", type=click.IntRange(min=1), default=None, metavar="SECONDS",
              help="Wall-clock budget of the verification phase of one repository (default 900).")
@click.option("--verify-extended-timeout", type=click.IntRange(min=1), default=None, metavar="SECONDS",
              help="Budget of the verification phase of a repository once an attempt of one of its findings reached "
                   "the planned sink (default 1800; at least --verify-timeout).  A route that merely answers extends "
                   "nothing.")
@click.option("--verify-candidate-hard-timeout", type=click.IntRange(min=1), default=None, metavar="SECONDS",
              help="Ceiling for a finding whose attempts never reached the planned sink: no exploit plan or AI lane "
                   "starts later than this after its app is ready (default 180; every verified exploit reached its "
                   "sink within about a minute).  A finding stopped by a time budget is reported skipped, not "
                   "not-reproduced.")
@click.option("--fix-timeout", type=click.IntRange(min=1), default=None, metavar="SECONDS",
              help="Wall-clock budget of the fix phase of one repository (default 1200).")
@click.option("--build-timeout", type=click.IntRange(min=1), default=None, metavar="SECONDS",
              help="Timeout of one sandbox image build (default 600).")
@click.option("--clone-timeout", type=click.IntRange(min=1), default=None, metavar="SECONDS",
              help="Timeout of one clone (default 120).")
@click.option("--max-attempts", type=click.IntRange(min=1), default=None,
              help="Exploit plans tried per finding (as in `scan --max-attempts`; default 4).")
@click.option("--repo-attempts", type=click.IntRange(min=1), default=3, show_default=True,
              help="Times a repository is attempted before it is marked failed (retries back off).")
@click.option("--min-free-gb", "min_free_gb", type=click.FloatRange(min=0), default=DEFAULT_MIN_FREE_GIB,
              show_default=True, metavar="GIB",
              help="Free-disk floor: while the state directory's volume (checkouts, verification work) or Docker's "
                   "data root has less free space, no new clone, image build or verification starts; the work "
                   "waits (not counted against its timeout) and resumes once disk is freed, and no repository is "
                   "lost.  0 turns it off.")
@click.option("--network-ceiling-mbps", "network_ceiling_mbps", type=click.FloatRange(min=0, min_open=True),
              default=None, metavar="MB/S",
              help="Download rate this host's link levels off at (JSSpector's --calibrate measures it): the governor "
                   "then adds a Docker verification slot only while downloads stay under 90 percent of it.  Default: "
                   "unknown, downloads do not limit the slots.")
@click.option("--state-dir", type=click.Path(file_okay=False, path_type=Path), default=DEFAULT_STATE_DIR,
              show_default=True, help="Durable state: lock, queue, events, summary and per-repository evidence.")
@click.option("--preflight", is_flag=True, default=False,
              help="Run the environment checks, print the result and exit non-zero when one fails.")
@click.option("--estimate", is_flag=True, default=False,
              help="Print the run-time estimate (from the queue and past runs) and exit.")
@click.option("--resume/--no-resume", default=True, show_default=True,
              help="Resume the queue of --state-dir (default) or archive it and start every repository again.")
@click.option("--runtime", type=click.Choice(["auto", "docker", "local"]), default="auto", show_default=True,
              help="Sandbox: docker (isolated), local (host processes; only in a disposable environment: "
                   "PYSPECTOR_DISPOSABLE=1) or auto (Docker when available).")
@click.option("--local-only", is_flag=True, default=False,
              help="No remote effects: no GitHub API, no network clone (local --repos paths only), no push.")
@click.option("--no-evolve", is_flag=True, default=False,
              help="Consume recipes but learn nothing: no anonymising, staging or promotion.")
@click.option("--corpus", "corpus_dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="Recipe corpus directory (default: the packaged corpus).  Evolution writes only there, and only "
                   "when it is a writable checkout directory.")
@click.option("--include-candidates", is_flag=True, default=False,
              help="Also use 'candidate' recipes (trusted evolution runs only; conflicts with --no-evolve).")
@click.option("--publish", is_flag=True, default=False,
              help="After the pass, commit and push the recipe-only changes to satori (guarded; plan printed "
                   "first; refused unless `pyspector evolve gate` promoted the exact corpus).  Conflicts with "
                   "--local-only, --no-evolve and --dry-run.")
@click.option("--dry-run", is_flag=True, default=False, help="Discover and enqueue only; process nothing.")
@click.option("--json", "json_output", is_flag=True, default=False,
              help="Print one machine-readable JSON document (summary, preflight or estimate) to stdout.")
@click.option("--debug", is_flag=True, default=False, help="Verbose scanner output.")
@click.option("--skip-preflight", is_flag=True, default=False, help="Do not run the preflight before a pass.")
@click.option("--fix/--no-fix", "fix", default=True, show_default=True,
              help="Propose and prove fixes for verified findings.")
@click.option("--recipes/--no-recipes", "recipes", default=True, show_default=True,
              help="Consume stable recipes from the corpus (--no-recipes: native strategies only).")
@click.option("--ai-exploit/--no-ai-exploit", "ai_exploit", default=None,
              help="AI exploit lanes (claude CLI): a bounded Sonnet alternative when native and recipe plans fail, "
                   "and an Opus rescue after positive evidence; suggestions are validated and proved like native "
                   "plans.  Default: on when the claude CLI is installed, off with --local-only.")
@click.option("--ai-fix/--no-ai-fix", "ai_fix", default=None,
              help="AI fix lane (claude CLI): when no deterministic codemod is proven, up to 3 model candidates, "
                   "then a recovery with two independently directed candidates and a synthesis; every candidate "
                   "must pass the six-step proof.  Default: on with --fix when the claude CLI is installed, off "
                   "with --local-only.")
@click.option("--parallel-ai", "parallel_ai", type=int, default=None,
              help="Workers of the AI lane (the Sonnet exploit lanes run there), as in JSSpector.  Default: 2 "
                   "when the AI exploit lanes are on.")
@click.option("--parallel-no-ai", "parallel_no_ai", type=int, default=None,
              help="Workers of the deterministic lane (native plans and recipes only).  Default: the remaining "
                   "slots of the resource plan.  With it, the concurrency is --parallel-ai + --parallel-no-ai; 0 "
                   "sends every repository through the AI lane.")
@click.option("--peer-review/--no-peer-review", "peer_review", default=None,
              help="Opus peer review (claude CLI, no tools) of every verified finding: one adversarial, schema-bound "
                   "verdict per finding (publish fixed/unfixed, retry fix, hold, false positive), bound to the staged "
                   "evidence.  Default: on when the claude CLI is installed, off with --local-only.")
@click.option("--verify-heavy-ml", "verify_heavy_ml", is_flag=True, default=False,
              help="Also build and verify projects that declare heavy ML dependencies (torch, tensorflow, "
                   "transformers...), which an online run skips by default.")
@click.option("--verify-intentionally-vulnerable", "verify_intentionally_vulnerable", is_flag=True, default=False,
              help="Also verify projects that declare themselves intentionally vulnerable (training apps, CTFs, "
                   "vulnerable-by-design demos), which an online run records but skips by default.")
@click.option("--analyze-uncontactable", "analyze_uncontactable", is_flag=True, default=False,
              help="Also analyze repositories whose maintainers publish no contact channel (an email, a LinkedIn "
                   "profile, GitHub private vulnerability reporting, a security policy), which an online run skips "
                   "by default.")
@click.option("--analyze-contactable", "analyze_contactable", is_flag=True, default=False,
              help="Analyze only Odoo Apps with a contact channel in the published addon archive; by default "
                   "all Odoo Apps are analyzed.")
@click.option("--analyze-reported", "analyze_reported", is_flag=True, default=False,
              help="Also analyze repositories Satori already holds an issue or advisory for, which a run with "
                   "--satori-sync skips by default.")
@click.option("--verify-all-families", "verify_all_families", is_flag=True, default=False,
              help="Also exploit low-value families (file operations, dynamic attributes, ORM, logs...), which an "
                   "online run records but does not exploit by default.")
@click.option("--peer-review-model", "peer_review_model", type=str, default=None,
              help="Model of the peer review (default claude-opus-5-5).")
@click.option("--satori-sync", "satori_sync", is_flag=True, default=False,
              help="Explicit opt-in: synchronize the peer-approved findings of each repository to Satori as one "
                   "private execution (idempotent per repository, revision and evidence) and confirm them as TP once "
                   "Satori marked them EXPLOITABLE.  A sync that does not complete is resumed later; once Satori "
                   "refuses the account, no further sync is attempted in the run.  Needs the peer review and the "
                   "satori-v2 CLI.")
@click.option("--satori-profile", "satori_profile", type=str, default=None,
              help="Satori credential profile of the sync (default: $SATORI_PROFILE, else `default`).")
@click.option("--no-tui", "no_tui", is_flag=True, default=False,
              help="Print append-only logs instead of the interactive dashboard (the default on a terminal).")
@click.option("--watch", "watch", is_flag=True, default=False,
              help="Open the dashboard on the run that already uses --state-dir (starts no work; q closes the "
                   "view, s asks that run to stop).")
@click.option("--show", "show", type=str, default=None, metavar="QUERY",
              help="Print the verified findings of the pass in --state-dir that match QUERY (rule id such as "
                   "PY102, finding id/fingerprint prefix, path or family text, or 'all'): the exploit with its "
                   "real output, the proven fix and its proof, the peer review and the Satori issue.  Starts "
                   "no work.")
@click.option("--ai-model", "ai_model", type=str, default=None,
              help="Model of the AI exploit alternative lane and of the AI fix lane (default claude-sonnet-5-5).")
@click.option("--ai-rescue-model", "ai_rescue_model", type=str, default=None,
              help="Model of the rescue lane (default claude-opus-5-5).")
def online_command(**params: Any) -> None:
    direct_listing = None
    default_state = False
    default_corpus = False
    if params.get("odoo_app_url") is not None:
        from pyspector.online.odoo_apps import AppsSourceError, parse_download_url
        from pyspector.online.odoo_single_state import state_dir

        try:
            direct_listing = parse_download_url(str(params["odoo_app_url"]))
        except AppsSourceError as exc:
            raise click.UsageError(str(exc)) from exc
        context = click.get_current_context(silent=True)
        default_state = (context.get_parameter_source("state_dir") == click.core.ParameterSource.DEFAULT
                         if context is not None else str(params["state_dir"]) == DEFAULT_STATE_DIR)
        default_corpus = params.get("corpus_dir") is None
        if default_state:
            params["state_dir"] = state_dir(direct_listing)
    if params.get("show") is not None:
        from pyspector.online.show import show

        code, text = show(Path(str(params["state_dir"])).expanduser(), str(params["show"]),
                          colour=sys.stdout.isatty(), satori_profile=params.get("satori_profile"))
        click.echo(text, nl=False)
        sys.exit(code)
    if params.get("watch"):
        state_dir = Path(str(params["state_dir"])).expanduser()
        if (state_dir / "urls.txt").is_file() and (state_dir / "apps").is_dir():
            from pyspector.online.odoo_catalog_tui import run_catalog_dashboard

            sys.exit(run_catalog_dashboard(state_dir))
        from pyspector.online.tui import run_dashboard

        sys.exit(run_dashboard(state_dir, watch=True))
    try:
        options = options_from_params(params)
        options.validate(for_run=not (options.preflight or options.estimate))
    except OnlineOptionsError as exc:
        raise click.UsageError(str(exc))
    if direct_listing is not None and not (options.preflight or options.estimate):
        from pyspector.online.odoo_single_state import archive_digest, corpus_dir, state_dir

        try:
            options.odoo_archive_sha256 = archive_digest(Path(options.odoo_archive))
            if default_state:
                options.state_dir = str(state_dir(direct_listing, allocate=not options.dry_run,
                                                  dry_run=options.dry_run,
                                                  source_sha256=options.odoo_archive_sha256))
                params["state_dir"] = Path(options.state_dir)
            if default_corpus and not options.dry_run:
                options.corpus_dir = str(corpus_dir(create=True))
        except (OSError, ValueError) as exc:
            raise click.ClickException("could not prepare Odoo Apps state: %s" % exc) from exc
    if _use_dashboard(params, options):
        from pyspector.online.tui import run_dashboard

        sys.exit(run_dashboard(Path(options.state_dir).expanduser(), _controller_argv()))
    controller = OnlineController(options, progress=_echo_err)
    try:
        if options.preflight:
            _do_preflight(controller, options)
        elif options.estimate:
            _do_estimate(options)
        else:
            _do_run(controller, options)
    except OnlineOptionsError as exc:
        raise click.UsageError(str(exc))


def _use_dashboard(params: Dict[str, Any], options: OnlineOptions) -> bool:
    """The interactive dashboard runs a pass on a terminal unless logs, JSON or a report were asked for."""
    if params.get("no_tui") or options.json_output or options.preflight or options.estimate or options.dry_run:
        return False
    try:
        return sys.stdout.isatty() and sys.stderr.isatty() and sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


def _controller_argv() -> List[str]:
    """This very command as a child process with ``--no-tui`` (the dashboard only reads its events)."""
    argv = list(sys.argv[1:])
    if "online" in argv:
        argv = argv[argv.index("online") + 1:]
    return [sys.executable, "-c", "from pyspector.cli import cli; cli()", "online"] + argv + ["--no-tui"]


def options_from_params(params: Dict[str, Any]) -> OnlineOptions:
    """Build :class:`OnlineOptions` from the click parameters (``Path`` values become strings)."""
    def text(value: Any) -> Optional[str]:
        return None if value is None else str(value)

    return OnlineOptions(
        since=params["since"], until=params.get("until"), limit=params["limit"], min_stars=params["min_stars"],
        max_size_kb=params["max_size_kb"], language=params["language"], repos_file=text(params.get("repos_file")),
        odoo_apps_file=text(params.get("odoo_apps_file")),
        odoo_archive_dir=text(params.get("odoo_archive_dir")),
        odoo_app_url=text(params.get("odoo_app_url")), odoo_archive=text(params.get("odoo_archive")),
        concurrency=params.get("concurrency"), utilization=params["utilization"], docker_cpus=params.get("docker_cpus"),
        docker_memory=params.get("docker_memory"), pids_limit=params.get("pids_limit"),
        run_minutes=params.get("run_minutes"), drain_minutes=params.get("run_drain_minutes"),
        verify_timeout=params.get("verify_timeout"), verify_extended_timeout=params.get("verify_extended_timeout"),
        verify_candidate_hard_timeout=params.get("verify_candidate_hard_timeout"),
        fix_timeout=params.get("fix_timeout"),
        build_timeout=params.get("build_timeout"), clone_timeout=params.get("clone_timeout"),
        max_attempts=params.get("max_attempts"), repo_attempts=params["repo_attempts"],
        min_free_gb=params["min_free_gb"], network_ceiling_mbps=params.get("network_ceiling_mbps"),
        state_dir=str(params["state_dir"]), preflight=params["preflight"], estimate=params["estimate"],
        resume=params["resume"], runtime=params["runtime"], local_only=params["local_only"],
        no_evolve=params["no_evolve"], corpus_dir=text(params.get("corpus_dir")),
        include_candidates=params["include_candidates"], publish=params["publish"], dry_run=params["dry_run"],
        json_output=params["json_output"], debug=params["debug"], skip_preflight=params["skip_preflight"],
        fix=params["fix"], recipes=params["recipes"], ai_exploit=params.get("ai_exploit"),
        ai_model=params.get("ai_model"), ai_rescue_model=params.get("ai_rescue_model"),
        ai_fix=params.get("ai_fix"), peer_review=params.get("peer_review"),
        peer_review_model=params.get("peer_review_model"), satori_sync=bool(params.get("satori_sync")),
        verify_all_families=bool(params.get("verify_all_families")),
        verify_heavy_ml=bool(params.get("verify_heavy_ml")),
        verify_intentionally_vulnerable=bool(params.get("verify_intentionally_vulnerable")),
        analyze_uncontactable=bool(params.get("analyze_uncontactable")),
        analyze_contactable=bool(params.get("analyze_contactable")),
        analyze_reported=bool(params.get("analyze_reported")),
        parallel_ai=params.get("parallel_ai"), parallel_no_ai=params.get("parallel_no_ai"),
        satori_profile=params.get("satori_profile"))


def _do_preflight_output(report: Any, options: OnlineOptions) -> None:
    click.echo(report.to_json() if options.json_output else report.render())


def _do_preflight(controller: OnlineController, options: OnlineOptions) -> None:
    report = controller.preflight_report(check_lock=True)
    _do_preflight_output(report, options)
    sys.exit(EXIT_OK if report.ok else EXIT_FAILURE)


def _do_estimate(options: OnlineOptions) -> None:
    est, plan = online_estimate(options)
    if options.json_output:
        click.echo(json.dumps({"estimate": est.to_dict(), "plan": plan.to_dict()}, indent=2, sort_keys=True))
    else:
        click.echo(plan.render())
        click.echo("")
        click.echo(est.render())


def _do_run(controller: OnlineController, options: OnlineOptions) -> None:
    try:
        summary = controller.run()
    except LockHeldError as exc:
        click.echo(click.style("Error: %s" % exc, fg="red"), err=True)
        sys.exit(EXIT_LOCKED)
    except PreflightFailed as exc:
        _echo_err(exc.report.render())
        click.echo(click.style("Error: preflight failed; fix the checks above or pass --skip-preflight.", fg="red"),
                   err=True)
        sys.exit(EXIT_FAILURE)
    except OnlineOptionsError:
        raise
    except Exception as exc:  # noqa: BLE001
        click.echo(click.style("Error: the online pass failed: %s: %s" % (type(exc).__name__, exc), fg="red"), err=True)
        sys.exit(EXIT_FAILURE)
    click.echo(summary.to_json() if options.json_output else summary.render())
    sys.exit(EXIT_FAILURE if summary.status == "failed" else EXIT_OK)
