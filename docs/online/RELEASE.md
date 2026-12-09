# Release automation (satori-online)

Releases of the standalone `pyspector` binary come only from the `satori-online` branch; `main` never
releases. Files: `.github/workflows/satori-online-{ci,release}.yml`, `packaging/` (PyInstaller),
`scripts/release/{build_binary,gates,sbom,simulate_release_server}.py`,
the production playbook [`code/python/pyspector_v3.yml`](https://github.com/satorici/playbooks/blob/main/code/python/pyspector_v3.yml).

## Version policy
* Tag format: `satori-online-v<MAJOR.MINOR.PATCH>` (digits only; anything else never triggers or fails the guard).
* The binary reports the *release* version (`pyspector --version` -> `pyspector 1.2.3`); it is baked
  at build time and need not equal `setup.cfg`/`Cargo.toml`.
* Cut a release: merge to `satori-online`, then `git tag satori-online-v1.2.3 <commit on satori-online> && git push origin satori-online-v1.2.3`.

## Pipeline (`satori-online-release.yml`)
`guard -> gates -> build-linux-x86_64 -> attest -> release`, every job fails closed, `permissions: {}` at
top level, one release at a time (`concurrency`, no cancel).

| job | what | permissions |
|---|---|---|
| guard | tag matches the policy and its commit is an ancestor of `origin/satori-online` (`git merge-base --is-ancestor`) | contents: read |
| gates | `scripts/release/gates.py --strict --tag $TAG` | contents: read |
| build-linux-x86_64 | ubuntu-22.04 (older glibc baseline), `pip install ".[release]"`, `build_binary.py --target x86_64-unknown-linux-gnu` | contents: read |
| attest | `actions/attest-build-provenance` over `*.tar.gz` | id-token, attestations: write; contents: read |
| release | re-verifies checksums, `gh release create --verify-tag` | contents: write |

Third-party actions are pinned by commit SHA; first-party `actions/*` use a major tag with a comment.
Expressions never appear inside `run:` scripts (they go through `env:`).

## Gates (`gates.py`)
`tag`, `unit` (tests/unit), `integration` (tests/integration; Docker tests skip without Docker, which is
reported in `detail.docker_available`/`skipped`), `corpus` (packaged corpus JSON validity, privacy lint,
corpus/regression tests), `holdout`, `smoke` (scan -> `--verify strict --fix` on a throw-away project).
Writes `gates.json`; exit 1 if a required gate is not passed. `--strict` (always used in the release):
an unavailable holdout, or a build without `scan --verify`, FAILS instead of being skipped.

Hooks into the evolution package (probed at run time): `pyspector.evolve.privacy.lint_corpus(path)`
(`{path: violations}`; the built-in regex lint is used when absent) and
`pyspector.evolve.experiment.holdout_gate() -> {"passed": bool, ...}` (the holdout evaluation on the
bundled repo-level holdout set; improvement over baseline).

## Assets (`build_binary.py`)
`pyspector-<v>-<target>.tar.gz` (`pyspector-<v>-<target>/{pyspector,LICENSE,NOTICE.md}`), the
unversioned alias `pyspector-<target>.tar.gz` (identical bytes), a `.sha256` for each (first line is
exactly `<hex>  <filename>`), `<versioned>.cdx.json` (CycloneDX; `cyclonedx-py` when installed, else a
deterministic in-repo generator from pip metadata + `Cargo.lock`), `manifest.json` (version, git sha,
target, sha256s, binary sha, corpus manifest hash). Archives are deterministic (sorted, fixed
mtime/uid/gid, gzip mtime 0). Before packaging the binary must print `pyspector <version>` and pass
`pyspector --self-test` (Rust core, rules, schemas, probe runtime, LibCST, jsonschema present in the bundle).
The PyInstaller build cannot cross-compile: `--target x86_64-unknown-linux-gnu` fails on other hosts, so the
Linux asset is built by the workflow. In a frozen binary the process-pool parser is disabled (`_parallel.py`).

Local build: `pip install ".[release]" && python scripts/release/build_binary.py --version 0.0.1 --out out/`.
Heavy test: `PYSPECTOR_TEST_BUILD_BINARY=1 pytest tests/unit/test_release_build_binary.py -k real`.

## Playbook
`code/python/pyspector_v3.yml` in the `satorici/playbooks` repository. It installs from
`releases/latest/download/pyspector-x86_64-unknown-linux-gnu.tar.gz`.
Tests execute its shell against `simulate_release_server.py` (success, tampered checksum, missing asset,
unsupported architecture, runtime selection).

## One-time repository settings (maintainer)
1. Settings -> Actions -> General: allow GitHub Actions; workflow permissions "Read repository contents" default.
2. Settings -> Rules -> Tag rulesets: restrict creation of `satori-online-v*` tags to maintainers (the
   guard only proves ancestry, not authorship).
3. Branch protection on `satori-online`: require the `satori-online-ci` checks; no force pushes.
4. Settings -> Actions: artifact attestations require the repo to be public or on a plan that supports
   them; no secrets are needed (the release uses the job `github.token`).
5. Optionally a `release` environment with required reviewers (then add `environment: release` to the
   `release` job).
6. Ensure `main` does not carry `satori-online-v*` tags and that releases are not created from it.
7. Verify a published asset: `gh attestation verify pyspector-x86_64-unknown-linux-gnu.tar.gz -R satoridev01/PySpector`.
