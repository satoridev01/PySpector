# Demo: exploit, fix, peer review and Satori sync on pygoat

A recorded walkthrough of `pyspector online` against
[adeyosemanputra/pygoat](https://github.com/adeyosemanputra/pygoat), OWASP's deliberately vulnerable Python
application. The demo shows one pass doing everything:

1. **Analysis.** The Rust taint engine scans the repository in under a second: 97 findings, 9 of them causal
   (request data reaches a dangerous sink in a Flask lab).
2. **Exploitation.** Every causal finding is attacked inside an isolated Docker sandbox. A finding only counts as
   verified when a per-run canary is observed at the planned sink and the negative and legitimate controls stay
   clean. On pygoat, 7 of the 9 findings verify: OS command injection, `eval` code injection, two pickle
   deserializations, SQL injection, path traversal and SSRF. The other two belong to `a9_uckv_lab`, which pins
   Pillow 8.0 and PyYAML 5.1; those versions do not build on the sandbox's Python 3.11.
3. **PoC with real output.** Each verified finding carries a reproducible `curl` request and the response the
   sandboxed application really returned. For the command injection, the response contains the output of `id`:
   `uid=10001(pyspector) gid=10001(pyspector)`.
4. **Fix.** A deterministic codemod is tried first, then the AI fix lane (Sonnet).
5. **Proof of the fix.** Every candidate must pass the six-step proof:
   * reproduce the exploit on the original code
   * apply the change
   * build and run the tests (scoped to the lab's own directory)
   * check that the exploit is blocked
   * check that the controls are preserved
   * restore the original code and reproduce the exploit again
6. **Peer review.** Opus reviews each finding adversarially, together with its evidence, fix and proof. It
   either approves the finding (`publish_fixed`) or sends the fix back with reasons (`retry_fix`), and the
   rejected fix is retried with that feedback.
7. **Satori.** The approved findings are synchronized as one private Satori execution and confirmed as TP.

## Prerequisites (once)

```bash
pyspector online --preflight --satori-sync     # Docker, git, GitHub token, claude CLI, satori-v2 profile
```

All checks must be `ok`. A `playwright` warning only matters for XSS, which pygoat's labs do not exercise.

## Recording

Use a new `--state-dir` for each take: a resumed state directory skips a repository that is already done.

```bash
pyspector online --repos docs/online/demo/pygoat.repos --runtime docker \
  --verify-intentionally-vulnerable --satori-sync --state-dir runs/pygoat-demo/take1
```

`--verify-intentionally-vulnerable` is required. pygoat's `SECURITY.md` declares the project intentionally
vulnerable, and a pass skips such projects unless the operator names one explicitly.

The dashboard runs in the foreground. Timeline of the rehearsal (10 CPUs, 32 GiB, Docker images already cached):

| t (min) | what happens | what to show |
|---|---|---|
| 0:00 | clone (1 s), scan (0.4 s): 97 findings, 9 causal | dashboard: repository phase |
| 0:20 – 1:55 | one sandbox per lab; the 7 exploits verify, the first in 25 s | verified counter climbing |
| 1:55 – 9:05 | the fixes are proved one finding at a time (~1 min each, the first proven at 3:40). The proof rejects an AI candidate that changes the lab's legitimate response; the next candidate is proven | proof steps |
| 9:05 – 12:50 | Opus peer review of the 7: 5 `publish_fixed`, 2 `retry_fix` | decisions |
| 12:50 – 21:10 | up to three peer-guided fix retries, each re-reviewed: 6 `publish_fixed` | `retry_fix` → `publish_fixed` |
| 21:10 – 21:40 | Satori sync: one private execution, 6 issues confirmed TP | `satori` ✔ |

The first run builds the Docker images: allow a few extra minutes, or do a rehearsal first.

## Presenting a finding

```bash
pyspector online --state-dir runs/pygoat-demo/take1 --show PY102        # the OS command injection
pyspector online --state-dir runs/pygoat-demo/take1 --show all          # every verified finding
```

`--show` prints, from the pass's own artifacts, one card per finding:

* the source-to-sink trace;
* the exploit request and the real sandbox output;
* the controls;
* the fix diff and its six proof steps;
* the peer review's decision, conclusion and the bypasses it checked;
* the Satori execution, with the execution's issues listed through a read-only `satori-v2 issues` query.

It starts no work. Other good cards are `PY101` (UNION-based SQL injection that joins two per-run tokens),
`PY002` (pickle gadget) and `SSRF_001` (callback to the isolated oracle carrying the canary).

## Where the evidence lives

| file under `--state-dir` | content |
|---|---|
| `runs/adeyosemanputra__pygoat/report.json` | full JSON v2 report: exploitation, PoC, fix and proof, peer review per issue |
| `runs/adeyosemanputra__pygoat/peer-reviews/<n>-<fingerprint>/` | prompt, evidence and verdict of each review (and of each retry under `fix-retry-<k>/`) |
| `peer-reviews.json` | every verdict, keyed by evidence digest |
| `satori-sync.json` | the Satori execution id, the synced fingerprints and the confirmed status |
| `events.jsonl`, `runs/*/pipeline-events.jsonl` | timing of every phase |

## Known limits seen on pygoat

* The labs ship no tests, so the proof's build step records "no tests found; modified files build". Behaviour is
  preserved by the replayed legitimate controls, not by a test suite.
* `/bin/sh: dig: not found` in the command-injection output: the sandbox image installs the lab's Python
  dependencies only, not `dnsutils`. The `id` output proves execution regardless.
* The peer review may keep one finding at `retry_fix` after three retries (for example, an SSRF validator with a
  residual DNS-rebinding gap). Such a finding is not synced; only approved findings reach Satori.
