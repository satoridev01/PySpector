# `pyspector online` - the autonomous verification and evolution controller

`pyspector online` discovers recently pushed public Python repositories, clones the pinned commit, scans it with the
same code path as `pyspector scan`, verifies every causal finding by exploiting it inside an isolated sandbox, proves a
deterministic fix for each verified finding and - unless told not to - learns **anonymous** recipes from the result.
It is the Python counterpart of `jsspector online` and implements sections 2 and 5 of `PLAN.txt`
(contract: [ARCHITECTURE.md](ARCHITECTURE.md), sections 5-8). No LLM is involved anywhere.

```
discover -> durable queue -> worker pool -> per repository:
    clone (pinned, shallow, hardened) -> scan -> verify -> fix -> private evidence
                                                         \-> anonymise -> stage -> review -> promote   (unless --no-evolve)
                                                                                      \-> publish      (only with --publish)
```

## Quick start

```sh
pyspector online --preflight                      # check Docker, git, disk, token ... exit non-zero on a failure
pyspector online --estimate                       # how long will the queue take? (reads queue + past runs; no network)
pyspector online --since 24h --min-stars 5 --limit 50 --run-minutes 120
pyspector online                                  # re-run the same command: completed repositories are skipped (resume)

# fully offline, one local repository, nothing learned
PYSPECTOR_DISPOSABLE=1 pyspector online --repos repos.txt --local-only --runtime local --no-evolve
```

`repos.txt` has one entry per line: `owner/repo[@rev]`, `https://github.com/owner/repo[.git][@rev]` and - only with
`--local-only` - an absolute or `./relative` local directory or bare repository. `#` starts a comment; malformed lines
are reported with their line number instead of being dropped silently.

## Options

| option | default | meaning |
|---|---|---|
| `--since DURATION\|DATE` | `24h` | repositories pushed since this long ago (`24h`, `7d`, `90m`, `2w`) or an ISO-8601 time |
| `--until DATE` | now | upper bound of the push time |
| `--limit N` | `0` (none) | maximum repositories to discover (also caps `--repos`) |
| `--min-stars N` | `0` | minimum stars |
| `--max-size-kb N` | `102400` | skip larger repositories (checked from API metadata *and* after the clone) |
| `--language L` | `Python` | GitHub language filter |
| `--repos FILE` | - | process exactly these repositories instead of searching GitHub |
| `--concurrency N` | auto | repositories in parallel; auto = min(CPU share, memory share) of `--utilization` |
| `--utilization F` | `0.8` | host fraction the automatic concurrency may use |
| `--docker-cpus F` / `--docker-memory SIZE` / `--pids-limit N` | `1` / `2g` / `512` | limits of each Docker sandbox |
| `--run-minutes M` | none | wall-clock budget of the pass |
| `--run-drain-minutes M` | `15` | window reserved at the end of the budget (and after a graceful stop) for in-flight work |
| `--verify-timeout S` / `--fix-timeout S` | `900` / `1200` | per-repository budget of the verification / fix phase |
| `--build-timeout S` / `--clone-timeout S` | `600` / `120` | one sandbox image build / one clone |
| `--max-attempts N` | `4` | exploit plans per finding (as `scan --max-attempts`) |
| `--repo-attempts N` | `3` | times a repository is attempted before it is marked failed (retries back off exponentially) |
| `--state-dir DIR` | `runs/pyspector-online` | durable state (see below); must not be under `build/`, `dist/`, `venv/`, `vendor/` or a `test_*` directory - the scanner's default exclusions match absolute paths too, so such a state directory would scan as empty (preflight and the summary warn) |
| `--preflight` | | run the checks, print them, exit non-zero when one fails |
| `--estimate` | | print the run-time estimate and exit |
| `--resume` / `--no-resume` | resume | `--no-resume` moves the old queue to `archive/` and starts every repository again |
| `--runtime auto\|docker\|local` | `auto` | sandbox; `local` runs project code on this host and is refused unless `PYSPECTOR_DISPOSABLE=1` or `/.dockerenv` |
| `--local-only` | | **no remote effects at all**: no GitHub API, no network clone (local `--repos` paths only), no push, no reporting |
| `--no-evolve` | | recipes are *consumed* but nothing is learned, staged or promoted |
| `--corpus DIR` | packaged corpus | recipe corpus; evolution writes **only** there (see below) |
| `--include-candidates` | | also use `candidate` recipes (trusted evolution runs only; conflicts with `--no-evolve`/`--no-recipes`) |
| `--publish` | | explicit opt-in: after the pass push the recipe-only changes to `satori-online` (never the default; refuses with `--local-only`, `--no-evolve`, `--dry-run`) |
| `--dry-run` | | discover and enqueue only |
| `--json` | | one JSON document on stdout (summary, preflight or estimate); progress goes to stderr |
| `--debug` | | verbose scanner output |
| `--skip-preflight` | | do not run the preflight before a pass |
| `--fix` / `--no-fix` | fix | propose and prove fixes |
| `--recipes` / `--no-recipes` | recipes | consume stable recipes (`--no-recipes`: native strategies only) |
| `--verify-intentionally-vulnerable` | | also verify projects that declare themselves intentionally vulnerable (training apps, CTFs, vulnerable-by-design demos such as pygoat), which a pass records but skips by default |
| `--show QUERY` | | print the verified findings of the pass in `--state-dir` matching `QUERY` (rule id, finding id / fingerprint prefix, path or family text, `all`): exploit request and real output, proven fix and its proof steps, peer review, Satori execution; starts no work (see [DEMO.md](DEMO.md)) |

Conflicting options are usage errors (exit 2) detected before anything starts. Exit codes: `0` finished / stopped /
dry-run / ready / estimate, `1` preflight failed or the pass crashed, `2` usage error, `3` another controller holds the
state directory.

## State directory

```
<state-dir>/online.lock        exclusive instance lock (flock; released automatically when the holder dies)
<state-dir>/state.json         run state + config snapshot (secret-looking keys redacted), atomic writes
<state-dir>/queue.sqlite       durable queue: pending -> leased -> running -> done | failed | skipped
<state-dir>/events.jsonl       structured timing/outcome events (appended across passes)
<state-dir>/summary.json       the last pass's summary
<state-dir>/stop.flag          graceful-stop request (create it yourself: `touch <state-dir>/stop.flag`)
<state-dir>/runs/<owner>__<repo>/   PRIVATE evidence of one repository: report.json (JSON v2 with the full
                               descriptors, verification results, fixes and timings), result.json, events.jsonl,
                               pipeline-events.jsonl, outcomes.jsonl; the checkout and the sandbox work directory
                               exist only while the repository is processed
<state-dir>/evolve/            outcomes.jsonl (private recipe-use events), regressions.json (+ .private.json, 0600)
<state-dir>/staging/<run>-<n>/ staged candidate recipes, review.json, attestation.json, private/provenance.json
<state-dir>/archive/           queues moved aside by --no-resume
```

Everything private (repository identity, paths, routes, payloads, canaries, responses) stays in `runs/`, `staging/` and
`evolve/`; none of it is ever written to a recipe or the corpus. `events.jsonl` and `summary.json` hold counters, names
and timings only.

## Resume, locking and crash safety

* One controller per state directory: a second one fails immediately with exit code 3 and the holder's pid/host/run id.
* Every queue transition is a durable SQLite transaction and every state write is atomic. After `kill -9` the next pass
  requeues the orphaned `leased`/`running` rows (`counts.recovered`) without backoff and continues; finished repositories
  are never repeated (`counts.already_known`).
* Leases are heartbeated and owner-checked: a worker that lost its lease cancels its job and can neither complete nor
  fail the row.
* Discovery is idempotent: running the same command again only enqueues what is new.

## Budgets, stopping and failures

* `--run-minutes M`: no new repository is leased once only `--run-drain-minutes` are left; in-flight repositories may
  finish until the budget is spent, then they are cancelled (hard stop). Interrupted work goes back to `pending`
  with its attempt intact (it is never counted as a failure).
* Graceful stop: `touch <state-dir>/stop.flag`, `Ctrl-C` once, `SIGTERM` or `OnlineController.request_stop()`.
  Leasing stops at once; in-flight work drains for `--run-drain-minutes`. A second signal is a hard stop. Signal handlers
  are installed only in the main thread and restored afterwards. A stale `stop.flag` of a dead run is cleared at start.
* Every repository runs under a hard timeout (clone + scan + build + start + verify + fix + slack). An exception or timeout
  in one repository is recorded (`repo.end`, `result.json`, queue `fail`) and never stops the pass.
* Verification infrastructure trouble (Docker unreachable, not a disposable host) with nothing verified marks the
  repository `failed` (retryable): it is never reported as a security result.

## Resources and Docker

`--concurrency` (or the automatic value) is the number of job slots; it is never exceeded. Each Docker sandbox gets
`--docker-cpus`, `--docker-memory`, `--pids-limit`. Docker is needed for `--runtime docker` and for `auto` when a daemon
is reachable: the controller runs the janitor (`cleanup_stale`, only `pyspector-*` resources carrying the run label,
older than six hours) at the start of a pass. Verification containers run read-only, with all capabilities dropped,
no Docker socket, no host mounts except the read-only project copy, an offline per-run network and non-root. Images
build with network access for dependencies only. Nothing here prunes or touches resources the controller did not
create.

`--runtime local` executes the scanned project's code directly on this machine and is therefore refused outside a
disposable environment (`PYSPECTOR_DISPOSABLE=1`, or `/.dockerenv`). Route/entrypoint discovery is always static.

## GitHub token

Discovery uses `GITHUB_TOKEN` or `GH_TOKEN` (a read-only token is enough; without one the API allows 60 requests/hour).
The token is used only as an HTTP `Authorization` header on API calls made by the client, is never placed on a command
line, in a URL, in the environment given to git, in an event or in an error message, and preflight reports only whether
one is present. `--local-only` never reads it and never contacts GitHub.

## Learning: anonymise -> stage -> review -> promote

Unless `--no-evolve` (or the corpus is not writable), each repository with verified findings feeds the recipe
lifecycle `guidance -> candidate -> stable -> quarantined` of `src/pyspector/corpus/`:

1. `anonymize.anonymize_run` turns each verified exploit / proven fix into schema-v2 candidates that carry structure only
   (vocabulary tokens; the privacy lint and a private-term leak check reject anything else), clustered by applicability;
2. candidates are staged in `<state>/staging/` (never inside the corpus), the repository is recorded as their source
   (`regressions.record_derivation`) so it can never measure a recipe it taught, and the deterministic peer review runs;
3. an approving attestation, bound to the staged artifact SHA, lets `promote.promote` write the recipes into the
   `--corpus` checkout at their **computed** maturity (governance, never the claim in the JSON).

**Guidance first.** A single observation is never executable: without independent evidence the review reports
`fixtures-missing` and the recipe is written as inert `guidance` (guidance-tier attestation: the five mandatory checks
passing, tool `pyspector-online-guidance-review`). Once a recipe has been observed on two independent repository shapes
(different frameworks/ORM/layout/factory/async facts - never two runs of one repository) recorded fixtures (a verified
exploit / proven fix as the positive, its clean negative control as the negative) are attached, the full review approves
and governance promotes it to `candidate`. `stable` additionally needs a holdout-partition pass and the regression hook
(`OnlineOptions.regression_check`; default: integrity of the existing stable recipes - the behavioural gates are the
release workflow's corpus regression and the experiment holdout).

**Where evolution may write.** Recipes go only into the `--corpus` directory, and only if it exists and is writable; the
default packaged corpus counts only when it lives in a writable source checkout (a git work tree) - never inside an
installed package. Without `--corpus` an installed `pyspector` therefore never learns; pass `--corpus DIR`. Anything else
the pass writes is the state directory. `--local-only` does not disable local evolution (no remote effect), but it
disables `--publish`.

**Publishing.** `--publish` (needs a corpus inside a git checkout on branch `satori-online`) runs after the pass:
one attestation bound to exactly the recipes promoted in this pass and `HEAD`'s manifest is built, the guarded publisher
prints its dry-run plan first, then - if every guard passes (branch, remote `satoridev01/PySpector`, recipe-only paths,
validated recipes, lease) - commits as `satoridev01` and pushes with `--force-with-lease`. A refusal is recorded in the
summary (`evolution.publish.code`), never raised. Tests use a local bare remote only.

## What runs where

* **Satori jobs** (`pyspector_v3.yml`) run `pyspector scan ... --verify strict --fix`: they *consume* stable recipes and
  never mutate the corpus.
* **Evolution** (`pyspector online` with learning, `--publish`) runs from a trusted checkout such as PGX, on a
  disposable or Docker-capable host, with `--corpus` pointing at the checkout's corpus.
* **`--local-only --no-evolve`** is the hermetic mode used by tests and air-gapped runs.

## Events and metrics

`events.jsonl`: `run.start`, `discover.end`, `docker.janitor`, `queue.recovered`, `evolve.mode`, `repo.start`,
`repo.end` (`duration_s`, `docker_s`, `outcome`, `verified`, `fixed`, `findings`, `causal`, `inconclusive_reasons`,
`startup_failures`, `time_to_proof_s`, `time_to_fix_s`, `queue_status` - the shape `--estimate` reads), `evolve.promoted`,
`publish.end`, `run.end`. The summary (`--json`, `summary.json`) adds repositories processed/failed/skipped, findings,
causal, verified, proven fixes, the inconclusive-reason histogram, startup failures, verified findings/hour, proven
fixes/hour, time-to-proof and time-to-fix p50/p95 (cumulative estimates: the engines do not timestamp findings
individually), Docker minutes (all attempts) and repository runtime p50/p95. Counts use the *last* attempt per
repository.

## Programmatic API (experiment harness)

`pyspector.online.report` is the stable surface: `RepoResult`, `Metrics`, `compute_metrics(results, wall_s)`,
`metrics_from_events(events)`, `OnlineSummary`, `iter_repo_results(state_dir)`. `pyspector.online.controller.OnlineController`
takes seams for tests and harnesses (`process`, `github_client`, `probes`, `janitor`, `context_hooks`, `host`);
`pyspector.online.pipeline.process_repo(repo, RepoContext)` is the per-repository job and `scan_repository` the
`pyspector scan` code path.
