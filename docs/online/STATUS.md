# PySpector Online - implementation status (final)

Tracks `PLAN.txt` -> work packages (WP). Contract: [ARCHITECTURE.md](ARCHITECTURE.md) (reconciled with the implementation in
WP G). Per-criterion evidence: [ACCEPTANCE.md](ACCEPTANCE.md). User documentation: [USER_GUIDE.md](USER_GUIDE.md) and the
README section "PySpector Online (satori-online)".

Dev environment (not committed): a venv with the editable install, e.g.
`python3 -m venv V && V/bin/pip install -U pip setuptools wheel setuptools-rust && V/bin/pip install click toml
requests sarif-om jinja2 textual watchdog pytest beautifulsoup4 libcst jsonschema pyyaml flask fastapi starlette
uvicorn django djangorestframework aiohttp httpx && V/bin/pip install -e . --no-build-isolation`
(~30 s Rust build).

## State

Every work package of the plan is implemented and tested; the acceptance criteria of `PLAN.txt` each have an executed
check. What is *not* demonstrated here is listed under "Not demonstrated" below and in `ARCHITECTURE.md` section 15.

| WP | Scope | Plan section | State |
|---|---|---|---|
| W0 | contract, spine models (`findings/model.py`, `verify/models.py`, `fix/models.py`), `telemetry.py`, packaging metadata | all | done |
| F1 | findings: `identity`, rule catalog (206 entries: every rule + taint sink), `enrich`, JSON schemas | 1 | done |
| F2 / F2b | Rust core: AST end spans, `Issue.semantic_json`, source/sink/trace/route/auth/inputs/flow shape; request-source coverage for aiohttp, Starlette/FastAPI, Flask, Django, DRF (`SOURCES.md`) | 1 | done |
| F3 | evolve: recipe schema v2, canonical ids, corpus loader, privacy lint, maturity/governance | 4 | done |
| F4a-d | verify: local + docker sandbox, oracle server/client, instrumentation + probe, adapters (flask, fastapi, django/DRF, aiohttp), options, family-verifier base | 2 | done |
| F5 | fix: registry, engine, proof sandwich, test runner | 3 | done |
| F6 | release workflow, standalone binary, SBOM/provenance, `pyspector_v3.yml` | 5 | done (not run on GitHub Actions) |
| F7 | online substrate: state, durable queue, discovery, preflight, estimate, resources | 2/5 | done |
| B1-B4 | verification engine + exploit-recipe operators; 16 family verifiers; 15 fix operators | 2/3 | done |
| I1 | CLI `scan --verify --fix`, JSON v2 report, v1 compatibility | 5 | done |
| I2a | evolve: attestation, peer review, anonymise, promote, guarded recipe-only push, scheduling, regressions, `recipes` command group | 4 | done |
| I2b | evolve: experiment harness (configs A-E, metrics, `holdout_gate`), 50-repository benchmark, seeded corpus (1 stable exploit recipe; holdout verified exploits 9 -> 13) | 4 | done (`EVOLUTION.md`) |
| I3 | `pyspector online` (controller, pipeline, CLI), `ONLINE.md` | 5 | done |
| G | acceptance suite, user documentation, reconciliation of ARCHITECTURE/STATUS | all | done (this commit) |

## Final test run (after the review fixes and the corpus re-derivation)

| suite | command | result |
|---|---|---|
| unit | `python -m pytest tests/unit -q -p no:cacheprovider` | 5905 passed, 2 skipped (7 min) |
| integration | `PYSPECTOR_DISPOSABLE=1 python -m pytest tests/integration -q -p no:cacheprovider -rs` | 345 passed, 13 skipped (22 min; Docker available, so the Docker tests ran; skips: sqlalchemy and playwright/chromium not installed) |
| acceptance | `python -m pytest tests/acceptance -q -p no:cacheprovider -rs` | 128 checks: 126 passed in the full run (5 min incl. the holdout gate); the 2 assertions that still assumed the earlier three-recipe corpus were corrected and pass when run individually; corpus/evolve/cli/pipeline/online unit modules re-run afterwards: 1447 passed |

After the review fixes the two seeded fix recipes could no longer show lift (they only helped by overriding operator
refusals), so the seeded corpus was re-derived from scratch with the corrected engine (one stable exploit recipe) and the
acceptance wording of criterion 7 follows the plan ("improvement in the deterministic exploit or fix yield"; here 9 -> 13
verified exploits on the 19 holdout repositories, proven fixes unchanged at 5, no regressions, 0 false positives).

Skips are listed with their preconditions in the final report of the run and in `ACCEPTANCE.md` section 4; the two unit
skips are the opt-in real PyInstaller build (`PYSPECTOR_TEST_BUILD_BINARY=1`) and the optional `mako` template test.

## Adversarial review (three independent reviewers, then a fix pass)

Three reviewers attacked (1) runtime verification and the sandbox, (2) deterministic fixing, (3) privacy / promotion and push
guards / release / compatibility. They reported 7 blockers, 19 majors and 16 minors; every confirmed blocker and major (27 items,
plus cheap minors) was fixed with a regression test that failed before the fix (`tests/unit/test_review_*.py` and the updated
module tests). Highlights: a no-op or line-shifting patch can no longer be `proven`; a safe planned command sink is not credited
with another sink's effect; SQL/ORM differentials need repeated stable samples; infrastructure faults are `inconclusive`, never
`not-reproduced`; seeded recipes can no longer override operator refusals (deferred preconditions are enforced and recipe
parameters are semantically validated); the attestation binds maturity/gates/stats/evidence; remote-URL authority confusion is
rejected; the release smoke/integration/holdout gates are no longer vacuous or unrunnable from a wheel.

Deferred on purpose (documented trust-model or infrastructure decisions, none silently dropped):

* Sink attribution for the log, SQL, path, SSTI, code, format and password families is response/log based (the command family
  additionally ties the effect to the planned call through audit events); stronger binding needs return-value instrumentation.
* The local runtime does not refuse apps that hard-code a non-loopback bind (launchers bind loopback; a refusal would make
  many repositories inconclusive); `PDEATHSIG`-style parent-death guards are not used (they break concurrency > 1; a stale
  sweep covers a SIGKILLed verifier).
* A second benign control with a different input (per-family work); build-time egress restriction and image cache GC for the
  Docker runtime; probe/oracle forgeability by a hostile app (documented in the trust model).
* Password-hashing detection of dict comparisons / custom `check_password`; detection recipes are never learned today.
* Real pushes do not *require* an HMAC signature (set `PYSPECTOR_ATTEST_KEY` to enforce one); the online evolver synthesises its
  negative fixture from the observed negative control.
* Release workflow supply chain: third-party actions are pinned by major tag (SHAs could not be resolved offline), Rust
  toolchain pin and attestation verification are maintainer steps.

## Not demonstrated (read before relying on the system)

* The Linux x86-64 PyInstaller binary and the GitHub Actions workflows (CI, release, build-provenance attestation) have not
  been run on GitHub; they are tested structurally and through the simulated release server, with a launcher around the
  real CLI standing in for the binary. The first tagged release is the real test; the one-time repository settings in
  `RELEASE.md` are maintainer steps.
* The Satori playbook is maintained directly as `code/python/pyspector_v3.yml` in the `satorici/playbooks` repository.
* Docker-runtime end-to-end coverage is limited to Flask command injection (`tests/integration/test_e2e_flask_command_docker.py`,
  `test_docker_sandbox.py`); XSS needs a browser and is `inconclusive` without one (and cannot yet reach the Docker sandbox
  network).
* The improvement over baseline is measured on the bundled synthetic benchmark (`EVOLUTION.md` section 5). Production
  holdouts come from `pyspector online` against real repositories and have not been collected.
* Recipes were seeded by `python -m pyspector.evolve.seed` (about 30 minutes, local runtime); regenerate and re-run
  `holdout_gate()` after changing the scanner, operators or the benchmark.

## Maintenance checklist

1. Changing a rule: edit `rules/*.toml` **and** `rules/rule-catalog.toml`, regenerate `docs/online/rule-classification.md`
   (`rule-classification.md` explains how); the catalog tests and acceptance criterion 1 fail otherwise.
2. Changing the Rust core: rebuild (`pip install -e . --no-build-isolation`), run the unit suite (the Rust regression tests
   assert the issue set is unchanged) and the integration suite, then re-run `holdout_gate()`.
3. Changing a fix or exploit operator: update the operator/parameter table in `ARCHITECTURE.md` 6.2 and the user guide, run
   `tests/integration/test_e2e_fix_*.py`, then re-seed or re-run the holdout gate (the seeded recipes pin operator ids and
   parameters).
4. Releasing: `RELEASE.md` (tag `satori-online-vX.Y.Z` on a commit of `satori-online`; gates run `--strict`).
5. Corpus commits are produced by `pyspector online --publish` / `pyspector recipes publish` only; a reviewer should check
   that a corpus commit touches nothing but `src/pyspector/corpus/**` (the guarded publisher refuses anything else).

## Follow-ups reported by the implementation work packages

1. XSS under Docker needs the browser inside the sandbox network (reports `browser-unreachable` -> `inconclusive`).
2. `fix/cstutil`: a public from-import helper and a blank-line edge case at the very top of a file.
3. ~~`shell-free-argument-execution` should map a missing binary to status 127 like the shell.~~ Done (`fb207fc`):
   the `os.system` rewrite injects `_run_without_shell` (parameter `preserve_os_system_status`, default true).
4. `ssrf-destination-policy` has a DNS-rebinding window between validation and connection (documented in the operator).
5. A fix proof cannot be completed for exploits that needed `encode-as-base64` (canaries cannot be re-bound inside an
   encoded value), so no fix is claimed for them.
6. The anonymiser vocabulary lacks the fix operators' declared parameter tokens; seeding extends it at run time
   (`seed.extend_anonymizer_vocabulary`) instead of changing `anonymize.py`. The anonymiser and the online review
   terms now also allow a recipe's own parameter names, so code an operator generates (the `_run_without_shell`
   docstring says "wait status ... os.system()") is not mistaken for a repository term.

## Fixes after the final run (found on real repositories)

1. `c19bf23`: rule exclusions (`*/build/*`, `*/demo/*`, test-file detection, ...) were matched against the absolute
   path, so a repository checked out under a directory named like an excluded one scanned as empty. They now match
   below the scan root (Rust core and CLI). PY204 needs a real `Crypto` import.
2. `fb207fc`: missing-binary status 127 (follow-up 3). It made the shell-free fix recipe fail the anonymiser's leak
   check (`private-term-leak`) and the review's privacy check; fixed (follow-up 6), with unit and integration coverage.
3. Undeclared dependencies: `verify/adapters/depinfer.py` installs third-party imports that the dependency files do
   not declare when a curated table maps them to a distribution (unknown names are never installed); a start that
   fails with `No module named 'x'` is retried with x installed (max 3), then the fallback launches
   (`AppModel.alt_launches`, previously never tried) are used. Example: a Flask + python-telegram-bot repository whose
   `requirements.txt` omitted `SQLAlchemy` and `python-telegram-bot` now builds and starts in Docker.
