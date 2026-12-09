# PySpector Online - architecture contract

Implements `PLAN.txt` ("PySpector Online: deterministic exploitation, fixing, and evolution") on the
long-lived `satori-online` branch.  This document is the **contract every contributor builds
against** and, since the final reconciliation (work package G), it describes the system **as implemented**:
package map, seams, vocabularies, invariants, conventions, operator and parameter names, environment variables,
known limitations and the acceptance matrix.  Where code exists (`findings/model.py`, `verify/models.py`,
`fix/models.py`, `telemetry.py`) the code is authoritative; this document explains intent.  Companion documents:
[USER_GUIDE](USER_GUIDE.md) (field reference, FAQ), [ONLINE](ONLINE.md) (controller), [EVOLUTION](EVOLUTION.md)
(experiment, benchmark, seeded corpus), [RELEASE](RELEASE.md), [SOURCES](SOURCES.md) (request-source coverage),
[ACCEPTANCE](ACCEPTANCE.md) (PLAN criterion -> test), [rule-classification](rule-classification.md), [STATUS](STATUS.md).
Reference architecture (read-only, do not modify): `/Users/fear/repos/JSSpector` (Rust; its Python governance/online
scripts under `scripts/online` and `scripts/evolution` were adapted) and `/Users/fear/repos/satori/playbooks`.

## 1. Invariants (never violate)

1. **Deterministic.** No LLM at runtime. Recipes never execute arbitrary code: they *select and
   parameterise* compiled, allowlisted operators.
2. **Additive.** Existing PySpector behaviour, CLI flags and every v1 JSON field stay unchanged.
   `main` stays upstream-compatible; new code lives in new subpackages; edits to existing files are
   minimal and additive.
3. **`verified` means causal proof**: the malicious input produces the expected effect **and** the
   negative control does not **and** the planned sink is observed at the planned file/line with this
   run's canary in the dangerous argument. HTTP 4xx/5xx alone is never proof. Infrastructure
   uncertainty (build/start/health/timeouts) is `inconclusive`, never a security result.
   `VerificationResult.proof_errors()` is the single implementation of this rule.
4. **A fix is `proven` only after the full proof sandwich** (`fix.models.PROOF_SANDWICH_STEPS`).
   If the behavioural contract cannot be inferred safely: report the verified vulnerability, outcome
   `no-safe-fix`, never invent a fix.
5. **Untrusted repository code runs only inside an isolation boundary**: Docker by default (no host
   secrets, no Docker socket, caps dropped, CPU/mem/pids limited, offline runtime, controlled
   internal oracle network). `--local` is allowed only in an already disposable environment
   (`PYSPECTOR_DISPOSABLE=1` or `/.dockerenv`) - otherwise refuse. Discovery of routes/entrypoints
   is **static** (never executes repo code on the host).
6. **Privacy.** Repository names, paths, routes, payloads, credentials, responses, canaries and
   customer code are private run evidence and never enter recipes or the public corpus.
7. **Safety of automation.** Scanner code and compiled operators are human-reviewed and cannot
   self-modify. Automated pushes are limited to validated recipe data under
   `src/pyspector/corpus/**` on `satori-online`, with branch lease + promotion attestation.
8. **No network side effects in tests.** Never call the GitHub API or any external service from
   tests; never push. Docker: only create resources named `pyspector-*`, always clean them up, never
   `docker system prune`, never touch containers/images you did not create (the machine runs other
   jobs). Servers bind ephemeral ports (port 0).
9. **Python 3.9-compatible syntax** in all `src/` code (`from __future__ import annotations`; no
   `match`, no `X | Y` at runtime, no `slots=True`/`kw_only`, no `tomllib` - use the `toml`
   package). The probe runtime shipped into target sandboxes is stdlib-only and Python 3.8+.
10. Windows must still be able to *import* every module (guard `fcntl`, `resource`, `os.fork`...).

## 2. Package map

```
src/pyspector/
  cli.py                       upstream CLI + additive: scan --verify/--fix/--runtime/..., registers the `online`
                               and `recipes` command groups (from online.cli / evolve.cli)
  reporting.py                 upstream Reporter + additive JSON v2 (kwargs scan_root/descriptors/verification/fixes/meta)
  config.py                    upstream + additive: stable detection recipes -> extra ruleset fragment
  telemetry.py                 EventLog (JSONL events + phase timing; PYSPECTOR_VERIFY_PROGRESS streams to stderr)
  findings/                    "driveable findings" (Python side)
    model.py                   dataclasses + vocabularies (FindingDescriptor, SourceInfo, SinkInfo, ...)
    identity.py                stable semantic finding_id + normalisation (golden vectors)
    catalog.py                 rule catalog loader/classifier (data: rules/rule-catalog.toml), coverage_report()
    enrich.py                  Issue(+semantic_json) -> FindingDescriptor; fallbacks; v1_projection
  schemas/                     finding-v2, report-v2, recipe-{detection,exploit,fix}-v2, attestation-v1 (JSON Schema 2020-12)
  rules/rule-catalog.toml      per-rule family/classification/verifier (every rule + taint sink, 206 entries)
  verify/
    models.py                  plan/result models + proof_errors() + to_report_fields()
    options.py                 VerifyOptions (explicit > PYSPECTOR_VERIFY_* > default)
    engine.py                  VerificationEngine (adapter -> sandbox -> plan -> oracle -> verdict), replay()
    planning.py                bounded plan merging (recipe hints first, one native slot kept), as_strategy_hint
    recipes_runtime.py         exploit-recipe operators (route/sibling/encoding/payload/oracle selection), RecipeBook
    pipeline.py                run_pipeline(): descriptors -> verify -> fix (the one entry the CLI and controller use)
    adapters/                  base.py detect.py common.py flask.py fastapi.py django.py aiohttp.py
                               + helpers _fastapi_*.py _django_*.py _aiohttp_*.py (static discovery, launch configs)
    sandbox/                   base.py local.py docker.py network.py image.py copytree.py limits.py
    instrument/                callsite.py (LibCST wrapper of the planned call), prepare.py, events.py,
                               _probe_runtime.py (stdlib-only, shipped into sandboxes)
    oracle/                    server.py (stdlib HTTP oracle), client.py (in-network driver),
                               browser.py (Playwright XSS oracle, optional), canary.py
    families/                  base.py + command code ssti deserialization dynamic_import sql orm path fileops ssrf
                               redirect xss log attribute fmt password   (16 verifiers, auto-discovered)
  fix/
    models.py                  FixResult + PROOF_SANDWICH_STEPS
    registry.py                allowlisted operator registry (auto-discovery of fix/operators/*) + param validation
    engine.py                  FixEngine.propose(): recipe candidates first, then native operators
    proof.py                   the six-step sandwich (prove_fix)
    contract.py tests_runner.py treecopy.py diffing.py cstutil.py   behaviour contract, project tests, tree copies,
                               unified diffs, LibCST helpers
    operators/                 base.py + 15 operator modules (table in 6.2)
  evolve/
    schema.py canonical.py     recipe v2 validation, canonical content-derived ids
    operator_ids.py            the closed vocabularies (operators, classes, shapes, constraints)
    matching.py                recipe applicability matching against descriptors
    corpus.py                  load/index/save the three corpora, RecipeBook, detection -> ruleset fragments
    privacy.py                 privacy lint (lint_recipe, lint_corpus)
    governance.py              maturity computation, promotion decisions, quarantine
    attestation.py             SHA-bound promotion attestation (+ optional HMAC) and branch lease
    peer_review.py             deterministic peer review (schema/canonical/privacy/applicability/abstraction/operators/gates)
    anonymize.py promote.py    evidence -> anonymous candidate recipes; stage/review/promote/quarantine/demote
    gitpush.py                 guarded recipe-only commit + push to satori-online (publish_recipe_changes)
    scheduling.py stats.py     smoothed-rate expected-utility ranking; outcome event aggregation
    regressions.py             regression manifests + repository-level train/holdout partition + leakage check
    experiment.py benchmark.py seed.py   configs A-E + metrics + holdout_gate(); the 50-repository benchmark; corpus seeding
    cli.py                     the `pyspector recipes` click group
  online/
    cli.py controller.py pipeline.py discover.py github.py queue.py state.py preflight.py estimate.py resources.py
    report.py timeparse.py     `pyspector online` (see ONLINE.md)
  corpus/                      packaged recipe corpora (detection-recipes/ exploit-recipes/ fix-recipes/, manifest.json)
  _rust_core/                  Rust core (upstream) + additive: AST end spans, semantic index (analysis/sem/*),
                               analysis/enrich.rs + provenance.rs, Issue.semantic_json, request-source coverage
corpus/regressions/benchmark.json   repository benchmark + derivation record (NOT packaged)
docs/online/                   this directory
scripts/release/               build_binary.py gates.py sbom.py simulate_release_server.py
packaging/                     PyInstaller spec, entry point, hooks
../satori/playbooks/code/python/pyspector_v3.yml   the production Satori playbook (separate repository)
.github/workflows/             satori-online-ci.yml, satori-online-release.yml
tests/unit tests/integration tests/acceptance   flat pytest suites; tests/fixtures/apps/<framework>/<name>/ fixture apps
```

**Auto-discovery rule:** registries (`families/`, `fix/operators/`, `adapters/`) discover modules
with `pkgutil.iter_modules` + a module-level `register()`/class attribute. **Never edit a shared
registry file to add a module** - add a new file. Shared files (`cli.py`, `reporting.py`, `setup.py`,
`MANIFEST.in`, `pyproject.toml`, `lib.rs`, ...) have a single designated owner per work package.

## 3. Findings: Rust <-> Python seam and JSON v2

### 3.1 `Issue.semantic_json` (rust-semantic-v1)
`pyspector._rust_core.Issue` gains `semantic_json: Optional[str]` (getter) and the constructor gains
trailing optional kwargs; existing positional signature is unchanged. It is a JSON object:

```jsonc
{ "v": 1, "kind": "taint|ast|pattern",
  "function": {"name","qualname","class","line","end_line","is_async","decorators":["app.route('/x', methods=['GET'])"],"params":["host"]},
  "source": {"expression","kind":"<SOURCE_KINDS>","name", "line","col","end_line","end_col"},
  "sink":   {"call","arg_index","arg_keyword","arg_expression","receiver":false,
             "line","col","end_line","end_col","arg_line","arg_col","arg_end_line","arg_end_col"},
  "trace":  [{"kind":"<TRACE_KINDS>","file","line","col","function","expression","note"}],
  "flow_shape": "<FLOW_SHAPES>",
  "framework": {"name","evidence",
                "route": {"path","methods":[],"decorator","handler"},
                "auth":  {"required":null,"mechanisms":[],"evidence":[]}},
  "inputs": {"names":[{"name","location"}], "encoding":"<REQUEST_ENCODINGS>"} }
```
Additive keys the Rust core also emits (consumers must ignore unknown keys): `inputs.tainted` (name of the tainted
input), `inputs.names[].default` / `.required`, `sink.arg_tainted` (bool), `end_line`/`end_col` on every trace step, and
`framework.name` may be `starlette` or `drf` (the Python side maps aliases to the fastapi/django adapters). For interprocedural flows `framework`/`route`/`inputs`
describe the entry-point handler while `function`/`sink` describe the sink's function. AST/pattern issues also carry
`framework`/`route`/`auth`/`inputs` and, when a call argument carries taint, `source` + `trace`. Every engine-created issue
has a `semantic_json` (minimal payload when the file is unknown to the semantic index).
Paths are as passed to `run_scan` (the Python side normalises to POSIX relative). Rust provides
best-effort *static* structure (same-file decorators/registrations; Django urlconf/DRF routers/aiohttp
route tables when resolvable). Python adapters complete cross-file route resolution. The issue set
(rule_id/file/line) produced by the engine must be **identical** before/after these changes - they
only enrich. AST JSON gains `end_lineno`/`end_col_offset`; bump `ast_cache.CACHE_VERSION`.

### 3.2 Stable `finding_id`
`pys1-` + first 16 hex of sha256 over canonical JSON of
`[rule_id, family, rel_path, enclosing_function_qualname, sink_call, argument_selector,
 source_kind, normalised_source_expression, occurrence_index]` where `occurrence_index` is the index
among findings with identical earlier components in the same function ordered by position. **No line
numbers** (ID survives unrelated edits); whitespace/quote normalisation per `identity.py`; golden
vectors in tests. `fingerprint` stays the legacy sha1.

### 3.3 Report JSON v2 (additive; full field reference in [USER_GUIDE](USER_GUIDE.md) section 3)
`-f json` keeps `{"summary": {"issue_count"}, "issues": [...]}` and every v1 per-issue key, first and in the original
order; `summary` is never extended. New per-issue keys (always emitted): `finding_id, fingerprint, family, sink_family,
classification, classification_reason?, verifier?, source, sink, trace, entry, inputs{required[],encoding},
flow_shape`. New top-level keys: `schema_version: 2`, `scanner{name,version}`, `git{revision}?`, and with
`--verify`/`--fix`: `verify{mode,runtime,summary{total,verified,outcomes,fixes?,fixes_proven?},fix,runtimes_used,
recipes{enabled,errors},timing}`. With `--verify`, per finding: `exploitation{outcome,tried,how|reason,verifier,
framework,runtime,plan{plan_id,method,path,encoding,operators,oracle},controls[],evidence{sink,oracle},recipes[],timing}`
(static-only findings get `{"outcome":"static-only","tried":0,"reason"}`) + `poc{command,commands[],evidence,
output_safety,environment}` for verified ones (see `VerificationResult.to_report_fields`); with `--fix`, per verified
finding `fix{outcome,reason,strategy,operator,params,recipe,file,files,diff,benign_status,validation{steps[]},timing}`
(see `FixResult.to_report_fields`) - key names deliberately mirror JSSpector's so Satori's existing verification/fix
plumbing consumes them. `exploitation.outcome=="verified"` requires complete proof (schema `if/then` +
`proof_errors()`: a `verified` claim without it is *rendered* as `inconclusive`, a `proven` fix without the full
sandwich as `unproven`; `verify.summary` applies the same downgrade). If enrichment cannot be built the report degrades
to the v1 keys. Old consumers (e.g. Satori's `parsers/pyspector.py`: reads
`issues[*].rule_id,file_path,line_number,description,code,severity,cwe,remediation` after the first `{`) keep working
byte-for-byte on the v1 subset; the default `scan -f json` stdout is still banner, version, joke, then one JSON document.

## 4. Rule catalog and classification
`rules/rule-catalog.toml` has one `[[entry]]` per rule id **and** per taint-sink `vulnerability_id`
across `built-in-rules.toml` and `built-in-rules-ai.toml` (206 entries: 50 `causal`, 156 `static-only`, no
`unsupported-framework` entry because every framework-specific rule targets one of the four supported frameworks):
`id, family, sink_family, classification (causal|static-only|unsupported-framework), verifier, reason`. `static-only`
entries carry a documented reason (embedded secrets, weak crypto, dependency advisories, config smells, DoS/validation
sinks with no security-relevant observable effect...); these reasons are the "explicit documented exclusions" of the
plan. Unit and acceptance tests enforce **every rule/sink is classified**, every `causal` entry names a verifier id
that is registered in `verify.families.registry()` and serves the entry's family, no verifier is orphaned, and
`rule-classification.md` is the generated rendering of the catalog. Finding-level classification = catalog
classification, downgraded to `static-only` when the source is not request-driven (CLI/env/file/network/unknown), and to
`unsupported-framework` when the detected framework has no adapter; never upgraded.

## 5. Runtime verification

### 5.1 Engine flow (`verify/engine.py`)
`VerificationEngine(project_root, options, *, recipes=None, events=None, adapters=None, resolver=None).verify(descriptors) ->
Dict[finding_id, VerificationResult]` (`adapters`/`resolver` are test seams): classify -> choose adapter (`adapters.detect`) -> static
`discover()` -> `resolve_route()` -> family verifier `build_plans()` (native strategies, reordered/
parameterised by exploit-recipe operators within a bounded attempt budget; native order is always the
fallback) -> sandbox prepare/start (once per app, shared by findings) -> execute plans -> collect probe
observations + oracle state -> `evaluate()` -> assemble result -> enforce `proof_errors()`.
Timing/attribution for every phase and recipe goes to `EventLog`. `engine.replay(project_root, plan)`
re-runs a stored plan on another tree (used by the fix proof).

### 5.2 Adapters (`FrameworkAdapter`)
`detect(root) -> Detection|None` (deps + imports, static; `detect_all` for multi-app repositories), `discover(root, detection) -> AppModel`
(entrypoint, routes with params/body schema/auth, health check, databases, project-native launch config:
Procfile, Dockerfile CMD, gunicorn/uvicorn config, `manage.py`, `FLASK_APP`, compose, Makefile; Python
version from `.python-version`/`runtime.txt`/pyproject; requirement files), `resolve_route(app,
descriptor)`, `variants(app, route, descriptor)` (request shapes to try), `build_request(app, route, descriptor, value, variant)` (places the tainted value, fills
required siblings, picks encoding). Frameworks: **flask**, **fastapi** (incl. Starlette), **django**
(incl. DRF), **aiohttp**. Databases other than sqlite -> `inconclusive: needs-external-database`.

**Undeclared dependencies (`adapters/depinfer.py`, deterministic, no model).** After `discover()` the engine adds a
`pip install` step for third-party imports of the app's non-test files that no declared distribution provides
(optional `try/except ImportError` and `TYPE_CHECKING` imports skipped), mapped through the curated
`IMPORT_TO_DIST` table; an import the table does not know is noted as `unknown` and never installed (no guessing
of distribution names: typosquatting). At start, `No module named 'x'` with a curated x is installed and the
launch retried (`MAX_DEPENDENCY_RETRIES` = 3); then `alt_launches` are tried; if an inferred package fails to
install, the discovered launch without inferred packages is tried last. Decisions are recorded in `AppModel.notes`.

### 5.3 Sandbox
`Sandbox.prepare/start/stop`, `RunningApp.request(RequestSpec) -> HttpResult`, `.logs()`,
`.probe_events()`, `.read_canary()`. **LocalSandbox**: venv/processes on loopback, guarded by the
disposable check. **DockerSandbox**: copy of the project (no `.git`, no `.env*`, secrets scrubbed,
symlinks contained), image build with network (deps only) cached by content hash `pyspector-verify:<hash>`;
runtime containers: `--read-only` rootfs + tmpfs, `--cap-drop ALL`, `--security-opt no-new-privileges`,
`--pids-limit`, `--memory`, `--cpus`, non-root user, no `-v` of host paths except the read-only project
copy, no Docker socket, env scrubbed, `--network` = per-run `--internal` network
`pyspector-net-<run>` shared with an *oracle* container (HTTP callbacks, canary store, probe-event
sink) and the *driver*: requests reach the app via `docker exec <oracle> python -m
pyspector.verify.oracle.client` (the host never talks to the app directly). All resources are named
`pyspector-*` with a run id and removed in `finally` (plus a janitor for stale `pyspector-*` older than N
hours).

### 5.4 Instrumentation and sink binding
`instrument/callsite.py` rewrites **only the planned call expression** in the sandbox copy
(LibCST) so the call goes through `__pyspector_probe__.wrap(sink_id, file, line, call, arg_selector)(func)(...)`:
records the dangerous argument's digest and whether it carries this run's canary, then delegates
(evaluation order preserved; sync and awaitable results; methods, builtins, C functions). Independently
`_probe_runtime.py` (loaded via `sitecustomize` on `PYTHONPATH`) installs `sys.addaudithook`
corroboration (`os.system`, `subprocess.Popen`, `open`, `socket.connect`, `exec`/`compile`, `import`,
`os.symlink/mkdir/remove`, ...) tagged with the caller frame. Events go to a JSONL file / the oracle
sink. `matched_planned_sink` = file (+line span) + call agree with `SinkTarget`.

### 5.5 Oracle families (all request-driven causal families; safe, deterministic, fresh canaries)

| family | effect observed (oracle kind) | negative control |
|---|---|---|
| command-injection | harmless marker file/echo only reachable via injection (canary-file) | benign value, no marker |
| code-injection | evaluated arithmetic with fresh operands / canary file | literal data |
| ssti | `{{a*b}}` product appears (response-contains) | literal braces unchanged |
| deserialization | payload's `__reduce__`/loader constructor hits oracle or writes canary | benign object |
| dynamic-import | attacker-chosen module imported; module writes canary on import | allowed module |
| sql-injection / orm-injection | boolean/union differential + statement text carries payload at sink (sql-differential) | benign literal |
| path-traversal / file-operation / symlink / cookie-file | read/write/delete/link of sandbox canary outside root | in-root path |
| ssrf | oracle listener receives request with run token (http-callback) | allowed host/none |
| open-redirect | `Location` points at oracle host, not followed (redirect-location) | relative path |
| xss (reflected/stored) | script executes in isolated browser (browser-xss; Playwright, optional; absent browser => `inconclusive`) | escaped/benign string |
| log-injection | forged record in captured log stream (log-stream) | no CR/LF |
| dynamic-attribute / unsafe-format | attacker-chosen attribute read/written, or format string reads probe attr (attribute-probe/response-contains) | allowed attr/plain text |
| plaintext-password | stored credential equals plaintext canary (stored-value) | hashed store |

Verifier ids (module names in `verify/families/`) and the oracle kinds they emit: `command` canary-file - `code`
response-contains, canary-file - `ssti` response-contains - `deserialization` canary-file - `dynamic_import` canary-file,
state-differential - `sql`, `orm` sql-differential - `path` response-contains, canary-file - `fileops` (file-operation,
symlink, cookie-file) canary-file, response-contains - `ssrf` http-callback - `redirect` redirect-location - `xss`
browser-xss - `log` log-stream - `attribute` state-differential, attribute-probe - `fmt` response-contains - `password`
stored-value. Oracle kinds `http-status`, `status-code`, `error-response` and `response-time` are *weak* and can never be proof.

Other causal rules are added only if a security-relevant observable effect can be demonstrated;
static-only rules (embedded secrets, dependency advisories, weak crypto...) never claim runtime proof.

## 6. Deterministic fixing

### 6.1 Engine
`fix/registry.py` is an allowlist of compiled `FixOperator`s (`id, families, param_schema, priority, match(ctx),
apply(match, params), postconditions()`), built on LibCST (format-preserving) using the finding's spans. Recipe data may
choose an operator id and typed parameters validated against `param_schema` (`Registry.validate_params`, no additional
properties) - nothing else. `FixEngine.propose(project, descriptor, verification, recipes)` selects (recipe first,
then native) -> `FixProposal(diff, files, operator, params)` or `NoSafeFix` (`no-safe-fix`).

### 6.2 Operators (all 15 ids of `evolve.operator_ids.FIX_OPERATORS`, one module each in `fix/operators/`)
| operator id (module) | families | typed parameters (`param_schema`) |
|---|---|---|
| `shell-free-argument-execution` (`shell_free`) | command-injection | `reject_leading_dash`:bool |
| `safe-parse-instead-of-eval` (`eval_safe`) | code-injection | `parser`: auto\|literal\|int\|float\|json; `strict_types`:bool |
| `fixed-template-with-context` (`template`) | ssti | `escape`:bool |
| `safe-deserialization` (`deserialize`) | deserialization | `wire_format`: auto\|json; `allowed_classes`:[str] |
| `import-allowlist` (`import_allowlist`) | dynamic-import | `allowed`:[str]; `mode`: auto\|allowlist\|segment |
| `parameterized-sql-query` (`sql_param`) | sql-injection | `paramstyle`: auto\|qmark\|format; `identifier_allowlist`:[str] |
| `orm-field-allowlist` (`orm_allowlist`) | orm-injection | `allowed`:[str]; `allow_descending`:bool; `fallback`:str |
| `canonical-root-confinement` (`path_confine`) | path-traversal, file-operation, symlink, cookie-file | `contract`: auto\|confine\|leaf-only; `violation`: PermissionError\|ValueError\|FileNotFoundError |
| `ssrf-destination-policy` (`ssrf_policy`) | ssrf | `mode`: auto\|allowlist\|public-address; `allowed_hosts`:[str]; `schemes`:[str]; `redirects`: validate\|disable |
| `redirect-destination-policy` (`redirect_policy`) | open-redirect | `allowed_hosts`:[str]; `same_origin`:bool; `fallback`:str |
| `context-aware-escaping` (`escape`) | xss | `mode`: auto\|format\|escape |
| `normalize-log-crlf` (`log_normalize`) | log-injection | `mode`: escape\|strip\|repr |
| `dynamic-attribute-allowlist` (`attr_allowlist`) | dynamic-attribute | `policy`: auto\|allowlist\|public-names; `allowed`:[str]; `exclude_sensitive`:bool |
| `safe-format-values` (`format_values`) | unsafe-format | `mode`: auto\|escape-braces\|simple-fields\|safe-substitute |
| `framework-password-hashing` (`password_hash`) | plaintext-password | `scheme`: auto\|werkzeug\|django\|scrypt; `include_verifier`:bool; `check_other_modules`:bool |

Operators refuse (`NoSafeFix`) instead of guessing when the behavioural contract cannot be inferred (for example `eval()`
without usage evidence, an interpolated `ORDER BY` key without an allowlist, a redirect built as `"https://" + host`
without a policy); a recipe parameter (`parser=literal`, `policy=public-names`, `allowed=[...]`) can supply the missing
contract. `fix/engine.py` `FixEngine.propose()` selects recipe candidates first (`FixCandidate(operator, params,
recipe_id, maturity)`), then native operators, and returns a `FixProposal(diff, files, operator, params)` or `NoSafeFix`
(rendered as outcome `no-safe-fix`). Exploit-recipe operators (`evolve.operator_ids.EXPLOIT_OPERATORS`, applied by
`verify/recipes_runtime.py`): `use-native-route, resolve-route-from-entry, infer-required-siblings-from-schema,
infer-fixed-guard-values, mint-session-from-discovered-auth-endpoints, move-entry-to-query|body|path|header,
encode-as-json|form|multipart|base64, select-payload-family, select-oracle-family`.

### 6.3 Proof sandwich (`fix/proof.py`)
1 reproduce exploit on the original tree -> 2 apply codemod to a copy -> 3 build + run the project's
existing tests (`tests_runner`: pytest/unittest/`manage.py test`/compileall; recorded, never blocks if no
tests exist but records `no-tests`) -> 4 original exploit no longer works -> 5 negative + legitimate
controls still behave (`benign_status`) -> 6 restore vulnerable tree, reproduce exploit again.
`FixResult.proof_errors()` enforces completeness and order. Failure -> `unproven`/`regressed` (a failing project test
suite is `regressed`; the sandwich stops there and later steps are not recorded as passed). The scanned tree is never
modified: every step works on temporary copies that are removed afterwards.

## 7. Recipe evolution (`evolve/`)
Three separate schema-v2 corpora (`src/pyspector/corpus/{detection,exploit,fix}-recipes/recipes/...`),
`schema_version: 2`, `kind`, **canonical content-derived id** (`sha256(canonical json w/o id,
maturity, gates, stats, evidence)[:16]`), `applicability` (class, sink_family, source_kind, entry_shape,
flow_shape, framework), `operators`/`operator`, `preconditions`/negative constraints, `proof` gates,
`maturity`, `gates`, aggregate `stats`. Lifecycle `guidance -> candidate -> stable -> quarantined`;
**maturity is computed by the engine from evidence, never trusted from the JSON**. Runtime use:
guidance inert; candidate only in trusted evolution/experiment runs; **stable** everywhere;
quarantined disabled. Detection recipes compile to extra taint source/sink/sanitizer ruleset fragments
(structural predicates required; never an API-name match alone). Promotion gates: schema + privacy
validation; positive + negative fixtures; peer-review attestation bound to the staged artifact SHA;
success on >=2 independent repository shapes; repository-level holdout pass; no regression of existing
stable recipes (upstream suite + corpus regression). Privacy lint rejects repo names, paths, routes,
concrete payloads, credentials, responses, canaries, literals. Recipe-only promotions may commit and push
to `satori-online` as `satoridev01` (checks: branch == satori-online, diff touches only
`src/pyspector/corpus/**`, attestation present, `--force-with-lease` branch lease) - disabled by
`--local-only`/`--no-evolve`; tests use a local bare remote only. Scheduling: expected utility =
smoothed success rate x applicability confidence / expected cost, deterministic, family-diverse, native
plan always the fallback. Experiment protocol: configs A none, B exploit-only, C fix-only, D
exploit+fix, E all; split train/holdout **by repository**; metrics: verified findings/hour, proven
fixes/hour, time-to-proof, time-to-fix, Docker-minutes, startup failures, p50/p95, false verification,
fix regressions, recipe contribution.

Implementation notes (see [EVOLUTION](EVOLUTION.md) for the measurements): corpus layout is
`src/pyspector/corpus/<kind>-recipes/recipes/<class>/<id>.json` plus `manifest.json` (recipe hashes, `corpus_version`;
`evolve.corpus.write_manifest`, `verify_manifest`); `PYSPECTOR_CORPUS_DIR` / `--corpus` override it. Maturity of a
loaded recipe is calculated by `governance.compute_maturity` from the persisted `gates`/`stats` aggregates (a claim above
what the evidence earns is ignored; `review_sha256` binds the peer review to the recipe content, so editing a recipe drops
its review). Guarded publishing is `evolve.gitpush.publish_recipe_changes` (branch `satori-online`, remote
`satoridev01/PySpector`, recipe paths + manifest only, no deletions/symlinks, attestation verified against exactly the
changed recipes and `HEAD`'s manifest, `--force-with-lease`, bot identity passed with `-c`, version bump of the corpus
manifest only; default `dry_run=True`). `pyspector online` evolves into `--corpus` only (never an installed package) and
publishes only with an explicit `--publish`. The packaged corpus holds one seeded stable exploit recipe
derived from the TRAIN partition of the bundled benchmark (no fix recipe survives the review-hardened gates, because a recipe may
not override an operator refusal; no detection recipe was derivable). The holdout gate is
`evolve.experiment.holdout_gate(strict=True)`; `scripts/release/gates.py --strict` calls it.

## 8. CLI and online controller
`pyspector scan PATH -f json --verify [strict|lenient] --fix` (every upstream option unchanged). Additive options:
`--verify [strict|lenient]` (bare = strict), `--fix` (requires `--verify`; never edits files), `--runtime
[auto|docker|local]` / `--local`, `--verify-timeout SECONDS` (per finding, default 120), `--max-attempts N` (default 4),
`--recipes/--no-recipes`, `--corpus DIR`, `--allow-incomplete`, `--events-file FILE`, `--docker-cpus` (1), `--docker-memory`
(1g), `--pids-limit` (256). Concurrency, build/start/request timeouts and the oracle wait come from `PYSPECTOR_VERIFY_*`
(section 13). Exit code `3` = verification infrastructure failure (the report is still written).
`pyspector online` (registered from `pyspector.online.cli`; every option in [ONLINE](ONLINE.md)): repository/time filters
(`--since 24h`, `--until`, `--language`, `--min-stars`, `--limit`, `--repos FILE`, `--max-size-kb`), `--concurrency`/
`--utilization`, Docker limits (`--docker-cpus`, `--docker-memory`, `--pids-limit`), budgets (`--run-minutes`,
`--run-drain-minutes`, `--verify-timeout`, `--fix-timeout`, `--build-timeout`, `--clone-timeout`), `--preflight`,
`--estimate`, resume (durable SQLite queue with leases; `--resume/--no-resume`), `--runtime`, `--local-only`,
`--no-evolve`, `--corpus`, `--include-candidates`, `--publish`, `--dry-run`, `--json`, `--state-dir`. Exit codes: 0 finished,
1 preflight failed or crash, 2 usage error, 3 another controller holds the state directory. State dir: `online.lock`,
`state.json`, `queue.sqlite`, `events.jsonl`, `summary.json`, `runs/<owner>__<repo>/` (private evidence), `evolve/`,
`staging/`, `archive/`. Per-repo pipeline: clone (shallow, pinned commit) -> scan -> classify -> verify -> fix -> record
outcome events -> (unless `--no-evolve`) anonymise -> stage -> review -> promote.
`pyspector recipes [--corpus DIR] [--json]`: `lint`, `validate`, `stats`, `show`, `stage`, `review`, `promote`,
`publish` (dry run by default).

## 9. Release and Satori
`.github/workflows/satori-online-release.yml` (tag `satori-online-vMAJOR.MINOR.PATCH` only; never `main`): `guard`
(tag commit is an ancestor of `origin/satori-online`) -> `gates` (`scripts/release/gates.py --strict`: tag, unit,
integration, corpus, holdout, smoke) -> `build-linux-x86_64` (PyInstaller; CLI + Rust core + stable corpus + schemas;
`pyspector --self-test`) -> `attest` (build provenance) -> `release`. Assets: `pyspector-<version>-x86_64-unknown-linux-gnu.tar.gz`,
the unversioned alias `pyspector-x86_64-unknown-linux-gnu.tar.gz`, `.sha256` for each, CycloneDX SBOM, `manifest.json`.
`satori-online-ci.yml` runs the unit suite on push/PR to `satori-online` only. The production Satori playbook
`code/python/pyspector_v3.yml` in `satorici/playbooks` (modelled on `jsspector.yml`) resolves
`releases/latest/download/...` without the GitHub API, verifies the SHA-256 (`sha256sum -c`), installs to
`$HOME/.pyspector/bin`, runs `pyspector scan . -f json --verify strict --fix --allow-incomplete` (Docker when `docker
info` works, else disposable local mode inside a Satori/Docker container, else refusal with exit 2) and never mutates the
corpus. Evolution runs from a trusted checkout (e.g. PGX). See [RELEASE](RELEASE.md).

## 10. Testing, fixtures, conventions
- Run tests: `python -m pytest <paths> -q -p no:cacheprovider` (needs the editable install with the Rust extension and
  flask, fastapi, starlette, uvicorn, django, djangorestframework, aiohttp, httpx, libcst, jsonschema, pyyaml,
  beautifulsoup4, pytest). Rebuild Rust: `pip install -e . --no-build-isolation -q` (~30 s). Suites: `tests/unit`
  (offline), `tests/integration` (real sandbox/CLI/fixes; `PYSPECTOR_DISPOSABLE=1`; Docker/browser tests skip without
  them), `tests/acceptance` (one executed check per PLAN criterion, `acceptance_slow` marker). Counts at the final
  reconciliation are in [STATUS](STATUS.md).
- New tests are flat: `tests/unit/test_<area>_<topic>.py`; integration in `tests/integration/`
  (`pytest.mark.skipif` when Docker/browser unavailable); acceptance in `tests/acceptance/`.
- **Fixture apps** live in `tests/fixtures/apps/<framework>/<name>/`. The scanner's default exclusions
  skip `*/tests/fixtures/*`, `*_test.py`, `*/test_*.py` (and paths containing such components): tests that *scan* a fixture
  must first copy it to a temp dir (not under `tests/fixtures`, not named `test_*`) and fixture files must not start with
  `test_`.
- Every module: type hints, docstring stating purpose + invariants, no TODO stubs, real behaviour, tests
  that run offline. Public functions raise typed errors, never `assert` for input validation.
- `.gitignore` ignores `*.spec`, `*.so`, `build/`, `dist/`: release files need explicit negations.

## 11. Acceptance matrix (PLAN.txt -> automated check)
Executed checks live in `tests/acceptance/test_plan_acceptance.py` (class `TestCriterionNN...`); the table with what each
proves, runtimes and honest limits is [ACCEPTANCE](ACCEPTANCE.md). Supporting unit/integration tests are listed there too.

| criterion | primary check |
|---|---|
| every causal rule maps to a verifier or documented exclusion | `TestCriterion01RuleCoverage` (both rule files, verifier registry, reasons, generated doc) + `test_findings_catalog.py` |
| four adapters pass positive + negative fixtures | `TestCriterion02FrameworkAdapters` (real scan + verify per framework) + `test_e2e_{flask,fastapi,django,aiohttp}_command.py` |
| verified findings always include causal proof + controls | `TestCriterion03CausalProof` (all verified reports, mutation of every proof element, schema rejection) |
| published fixes pass the proof sandwich and repo tests | `TestCriterion04ProvenFixes` (command injection + open redirect, project tests, `git apply`, exploit blocked) + `test_e2e_fix_*` |
| no private run data in the public corpus | `TestCriterion05PrivacyOfTheCorpus` (sentinel through `pyspector online` anonymise/review/promote, `lint_corpus`) |
| stable recipes do not regress the upstream suite | `TestCriterion06UpstreamSuite` (13 upstream files in a subprocess with the packaged corpus; maturity computed) |
| independent holdout improves over baseline | `TestCriterion07Holdout` (`holdout_gate(strict=True)`; empty corpus must fail) |
| latest release installs/runs through `pyspector_v3.yml` | `TestCriterion08ReleasePlaybook` (real bash install against the simulated server + test step) |
| existing JSON consumers unchanged | `TestCriterion09JsonConsumers` (pre-change reporter oracle, Satori parser replica, banner-then-JSON) |
| `main` untouched; custom code + promotions only on `satori-online` | `TestCriterion10BranchDiscipline` (guarded publisher against temp repos, branch/path/remote guards, main ancestry) |

## 12. Rules of engagement for contributors
Edit only the files you own; report needed changes elsewhere. No `git add/commit/checkout/stash/reset`
(the orchestrator commits). Read JSSpector/satori freely, modify neither. Do not read or print
secrets/tokens; never use real credentials. Keep tests deterministic and fast; ephemeral ports; clean up
processes/containers/temp dirs in `finally`. Document deviations from this contract in your report.

## 13. Environment variables
| variable | read by | meaning |
|---|---|---|
| `PYSPECTOR_DISPOSABLE=1` | sandbox/local, fix tests runner, online preflight | declares the environment disposable; without it (and without `/.dockerenv`) the local runtime and host-side project tests are refused |
| `PYSPECTOR_VERIFY_PROGRESS=1` | telemetry | stream structured JSONL timing events to stderr |
| `PYSPECTOR_VERIFY_MODE`, `_RUNTIME`, `_TIMEOUT`, `_BUILD_TIMEOUT`, `_START_TIMEOUT`, `_REQUEST_TIMEOUT`, `_ORACLE_WAIT`, `_CONCURRENCY`, `_MAX_ATTEMPTS`, `_ALLOW_INCOMPLETE`, `_KEEP_ARTIFACTS`, `_SEED`, `_INSTALL_DEPS` | `VerifyOptions.from_env` | defaults of the `--verify` options (explicit > env > default); `_INSTALL_DEPS=0` uses the interpreter's packages (offline) |
| `PYSPECTOR_CORPUS_DIR` | `evolve.corpus`, `config`, experiment | recipe corpus directory instead of the packaged one |
| `PYSPECTOR_ATTEST_KEY` / `PYSPECTOR_ATTEST_KEY_FILE` | `evolve.attestation` | HMAC key (secret or key-file path) signing/verifying promotion attestations; never printed |
| `PYSPECTOR_BOT_EMAIL` | `evolve.gitpush` | e-mail of the `satoridev01` commit identity (default: the GitHub noreply address) |
| `PYSPECTOR_XSS_BROWSER` | `verify.families.xss` | browser selection for the XSS oracle |
| `PYSPECTOR_NO_PARALLEL=1` | `_parallel` | disable the process-pool parser (always off in the frozen binary) |
| `PYSPECTOR_RUN_ID`, `PYSPECTOR_PORT` (with `PORT`), `PYSPECTOR_PROBE_*`, `PYSPECTOR_ORACLE_URL`, `PYSPECTOR_CANARY_DIR` | sandboxes / probe runtime / adapters | internal plumbing set *for* the sandboxed app (run id, port the app must bind, probe plan/output/root/canaries, oracle URL, canary dir); not user settings |
| `PYSPECTOR_BUILD_VERSION`, `PYSPECTOR_BUILD_INFO`, `PYSPECTOR_TEST_BUILD_BINARY` | release build / tests | version baked into the binary, build metadata, opt-in heavy build test |
| `PYSPECTOR_TARGET`, `PYSPECTOR_ARCHIVE`, `PYSPECTOR_LATEST`, `PYSPECTOR_TMP`, `PYSPECTOR_RUNTIME` | playbook shell only | local variables of `pyspector_v3.yml` (not read by the program) |
| `GITHUB_TOKEN` / `GH_TOKEN` | `online.github` | read-only discovery token; only used as an `Authorization` header, never logged |

## 14. Vocabularies
* Exploitation outcomes (`verify.models.OUTCOMES`): `verified, not-reproduced, inconclusive, skipped, static-only,
  unsupported-framework, not-attempted`. Fix outcomes (`fix.models.FIX_OUTCOMES`): `proven, unproven, no-safe-fix,
  not-attempted, regressed`. Classifications: `causal, static-only, unsupported-framework`.
* Inconclusive/skipped reasons seen in practice: `not-disposable`, `docker-unavailable`, `build-failed`, `start-failed`,
  `health-timeout`, `timeout`, `needs-external-database`, `no-route`, `no-response`, `browser-unavailable`,
  `browser-error`, `browser-unreachable`.
* Recipe maturities: `guidance, candidate, stable, quarantined`; recipe kinds `detection, exploit, fix`.
* Proof sandwich steps (`fix.models.PROOF_SANDWICH_STEPS`): `reproduce-original, apply-codemod, build-and-tests,
  exploit-blocked, controls-preserved, restore-and-reproduce`.
* Oracle kinds (`verify.models.ORACLE_KINDS`): `canary-file, http-callback, response-contains, response-differential,
  sql-differential, redirect-location, browser-xss, log-stream, stored-value, attribute-probe, state-differential`.

## 15. Known limitations (honest list)
1. **XSS** needs a browser (Playwright, optional). Without one XSS is `inconclusive`, never `verified`; under the Docker
   runtime the browser cannot yet reach the internal sandbox network (reported as `browser-unreachable`, `inconclusive`).
2. **Databases**: only SQLite is provided to sandboxed apps; PostgreSQL/MySQL/... -> `inconclusive: needs-external-database`.
3. **Release**: the Linux x86-64 binary and the GitHub Actions workflows (release, CI, attestation) are tested
   structurally and through the simulated release server only; they have not run on GitHub Actions. The PyInstaller build
   cannot cross-compile and is not built by the default test run (`PYSPECTOR_TEST_BUILD_BINARY=1`).
4. **Docker runtime coverage**: only the Flask command-injection end-to-end and the sandbox unit/integration tests run under
   Docker; every other family is exercised with the local runtime (the oracle and instrumentation code is shared).
5. **Fix proof replay** re-mints canaries, which cannot be re-bound inside a *base64-encoded* request value: a verified
   exploit that needed `encode-as-base64` is not turned into a proven fix (reproduce-original fails; no false claim).
6. **`ssrf-destination-policy`** validates the destination before the request: a DNS-rebinding window remains.
7. **Operator follow-ups** reported by their authors (see STATUS): `fix/cstutil` public from-import helper and a blank-line
   edge case at the very top of a file; `shell-free-argument-execution` should map a missing binary to status 127 like the shell.
8. **Evidence of improvement is synthetic**: the bundled benchmark (50 fixtures and generated shape apps, 40% holdout
   by repository) shows the machinery works and does not regress controls; it is not an estimate of lift on arbitrary
   repositories (production holdouts come from `pyspector online`). The gate's holdout is the one that informed the
   promotion, so it is a deterministic non-regression and lift check, not an unbiased estimate.
9. **Maturity trust boundary**: maturity is calculated from the persisted `gates`/`stats` aggregates and the review
   binding; someone with write access to the corpus can forge aggregates. Protection is the guarded publisher (recipe paths
   only, attestation bound to the changed recipes, branch lease) and human review of corpus commits.
10. **aiohttp** findings depend on the Rust core's request-source modelling ([SOURCES](SOURCES.md)); patterns it does not
    model yield no finding (not a false verification).
11. **Windows**: every module is importable by design (`fcntl`/`resource` guarded) but the sandbox runtimes and the
    controller are exercised on POSIX only.
12. Authenticated routes: sessions are minted only from discoverable auth endpoints (`mint-session-from-discovered-auth-endpoints`);
    other schemes end as `not-reproduced`/`skipped` rather than a guess.
