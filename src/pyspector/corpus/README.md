# Recipe corpus

Public, anonymous, schema-v2 recipe data consumed by PySpector Online. Three separate corpora:

| directory | kind | what a recipe does |
|---|---|---|
| `detection-recipes/` | `detection` | adds a taint source / sink / sanitizer to the ruleset (guards and propagators are recorded as data), only when a *structural* predicate is stated |
| `exploit-recipes/` | `exploit` | selects and parameterises allowlisted exploit operators (route, siblings, auth, entry, encoding, payload family, oracle family) |
| `fix-recipes/` | `fix` | selects an allowlisted fix operator and typed parameters; or, as inert guidance only, names the kind of transformation a proven model-written fix made (no operator, never executed) |

Layout: `<kind>-recipes/recipes/<vulnerability-class>/<id>.json`, plus `manifest.json` (recipe id ->
canonical SHA-256, maintained by `pyspector.evolve.corpus.write_manifest`).

**The packaged corpus is seeded, never hand-written.** Recipes are never typed into it: they come from
verification and fixing runs, are anonymised, reviewed and promoted by the evolution tooling
(`pyspector.evolve`), and arrive here as recipe-only changes. The initial set was derived from the TRAIN
repositories of the bundled benchmark, validated on its HOLDOUT repositories and written by
`python -m pyspector.evolve.seed --write` (the repository's README, under "How PySpector improves itself", says
what the maturities mean and how the benchmarks measure recipes). Only recipes that passed every gate are present
as `stable`; later promotions from `pyspector online` add to them. Automated publishing (`pyspector recipes
publish`, `pyspector online --publish`) also needs a `pyspector evolve gate` decision that promoted this exact
corpus on the private benchmark of real findings.

## Rules

* Recipes are data. They never contain code: an operator id from the compiled allowlist
  (`pyspector.evolve.operator_ids`) plus typed parameters is all an executable recipe can say.
* A fix recipe learned from a proven model-written fix that no allowlisted operator reproduces names a
  `transformation` instead of an operator: one of the seven kinds of
  `pyspector.evolve.operator_ids.FIX_TRANSFORMATIONS` (classified by `pyspector.fix.transformations`). It has no
  operator and no parameters, its maturity can only be `guidance` (or `quarantined`), and nothing executes it: the
  AI fix lane is only shown it, as untrusted example data.
* The id is content-derived: `sha256(canonical JSON without id/maturity/gates/stats/evidence/quarantine)[:16]`.
* `maturity` in the JSON is only a claim. The engine calculates it from evidence
  (`pyspector.evolve.governance`): `guidance` is inert, `candidate` runs only in trusted evolution
  runs, `stable` runs everywhere, `quarantined` is disabled. A recipe that claims more than it has
  earned is demoted; editing a reviewed recipe invalidates its peer-review binding.
* Promotion to `stable` needs: valid schema and clean privacy lint, positive and negative fixtures, a
  peer-review attestation bound to the artifact SHA-256, success on at least two independent repository
  shapes, a repository-level holdout pass, no regression of existing stable recipes and no known false
  match or unsafe behaviour.
* Version-1 or unknown-version documents are readable as guidance only and can never execute.

## Privacy

Repository names, owner/repo pairs, URLs, file paths, route paths, concrete payloads, credentials,
tokens, responses, canary tokens, string literals, IP addresses, e-mail addresses and customer
identifiers are private run evidence. `pyspector.evolve.privacy.lint_recipe` rejects them and a test
(`tests/unit/test_evolve_corpus.py`) lints everything in this directory. The only free-form strings in a
recipe are lowercase vocabulary tokens and, for detection recipes, dotted public API names.

## Overriding

Set `PYSPECTOR_CORPUS_DIR` (or pass `--corpus DIR`) to use a different corpus directory; an empty or
missing directory means "no recipes" and leaves a scan byte-identical to a scan without the feature.
