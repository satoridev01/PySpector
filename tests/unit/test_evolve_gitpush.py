"""Guarded recipe publishing.  Every git operation here happens inside temporary directories against a
LOCAL bare repository: no network, no real remote, no global git configuration is touched."""
import copy
import hashlib
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from pyspector.evolve import attestation as att
from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import gitpush, promote
from pyspector.evolve.canonical import canonical_sha256, dump_recipe, with_id
from pyspector.findings.model import SourceInfo
from test_evolve_anonymize import descriptor, run_evidence
from test_evolve_promote import candidates, stage_review
from test_evolve_samples import exploit_recipe, mutate

CORPUS = "src/pyspector/corpus"
SEED_ID = ["-c", "user.name=seed", "-c", "user.email=seed@example.invalid", "-c", "commit.gpgsign=false"]


class Env:
    """origin (bare) + work clone on satori + a second clone for concurrent pushes."""

    def __init__(self, tmp_path, monkeypatch):
        self.tmp = tmp_path
        self.gitconfig = tmp_path / "global.gitconfig"
        self.gitconfig.write_text("[user]\n\tname = Someone Else\n\temail = someone@example.invalid\n")
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(self.gitconfig))
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.delenv(att.KEY_ENV, raising=False)
        monkeypatch.delenv(att.KEY_FILE_ENV, raising=False)
        monkeypatch.delenv(gitpush.BOT_EMAIL_ENV, raising=False)
        self.origin = tmp_path / "origin.git"
        self.git(tmp_path, "init", "--bare", "-b", "main", str(self.origin))
        seed = tmp_path / "seed"
        seed.mkdir()
        self.git(seed, "init", "-b", "main")
        corpus_mod.write_manifest(seed / CORPUS)
        (seed / ".gitignore").write_text("/corpus/regressions/satori/\n")      # the private benchmark, as upstream
        (seed / "setup.cfg").write_text("[metadata]\nversion = 9.9.9\n")
        (seed / "src" / "pyspector").mkdir(parents=True, exist_ok=True)
        (seed / "src" / "pyspector" / "scanner.py").write_text("print('scanner')\n")
        self.git(seed, "add", "-A")
        self.git(seed, *SEED_ID, "commit", "-m", "seed")
        self.git(seed, "remote", "add", "origin", str(self.origin))
        self.git(seed, "push", "origin", "main")
        self.git(seed, "checkout", "-b", "satori")
        self.git(seed, "push", "origin", "satori")
        self.work = tmp_path / "work"
        self.git(tmp_path, "clone", str(self.origin), str(self.work))
        self.git(self.work, "checkout", "satori")
        self.corpus = self.work / CORPUS
        self.bench = self.work / "corpus" / "regressions" / "satori"
        self.counter = 0

    # -- the A/B gate ---------------------------------------------------------------------------
    def gate(self, outcome="promote"):
        """Record a gate decision (``promote``: a passing one) for the corpus as it is now, over a benchmark."""
        from pyspector.evolve import gate, satori_bench

        manifest = self.bench / satori_bench.MANIFEST_NAME
        if not manifest.is_file():
            satori_bench.write_private(manifest, {"schema_version": 1, "kind": satori_bench.MANIFEST_KIND,
                                                  "cases": []})
        return gate.record_decision(self.bench, {
            "schema_version": 1, "kind": gate.RECORD_KIND, "corpus_sha256": gate.corpus_digest(self.corpus),
            "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(), "outcome": outcome,
            "publish": outcome == "promote", "reason": "recorded by the test"})

    # -- git ------------------------------------------------------------------------------
    def git(self, cwd, *args, check=True):
        proc = subprocess.run(["git"] + list(args), cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True)
        if check and proc.returncode:
            raise AssertionError("git %s failed: %s" % (" ".join(args), proc.stderr))
        return proc.stdout.strip()

    def tip(self, branch="satori"):
        return self.git(self.origin, "rev-parse", "refs/heads/%s" % branch)

    def head(self):
        return self.git(self.work, "rev-parse", "HEAD")

    # -- promotions -------------------------------------------------------------------------
    def promote_new(self, tag="1", corpus=None):
        """Promote a fresh batch into the work tree (uncommitted); returns (attestation, recipes)."""
        corpus = corpus or self.corpus
        self.counter += 1
        desc = None
        if tag != "1":                       # a different signature gives different (new) recipes
            desc = descriptor(source=SourceInfo(expression="request.form['host']", kind="http-form", name="host"),
                              request_encoding="form")
        runs = [run_evidence(tag=tag + "a", repo="o/a%s" % tag, shape="shape-1", desc=desc),
                run_evidence(tag=tag + "b", repo="o/b%s" % tag, shape="shape-2", desc=desc)]
        from pyspector.evolve import anonymize

        cands = anonymize.anonymize_runs(runs).candidates
        staged, evidence, report = stage_review(corpus, self.tmp / ("stage-%d" % self.counter), cands)
        assert report.approved, [f.to_dict() for f in report.blocking]
        promoted = promote.promote(staged, report.attestation, corpus, evidence)
        assert promoted.attestation is not None            # promote() seals the earned state into the attestation
        return promoted.attestation, staged.recipes

    def other_clone(self):
        other = self.tmp / "other"
        if not other.exists():
            self.git(self.tmp, "clone", str(self.origin), str(other))
            self.git(other, "checkout", "satori")
        return other

    def push_from_other(self, name="moved.txt"):
        other = self.other_clone()
        (other / name).write_text("x\n")
        self.git(other, "add", name)
        self.git(other, *SEED_ID, "commit", "-m", "move the remote")
        self.git(other, "push", "origin", "satori")
        return self.tip()

    def publish(self, att_, gate=True, **kw):
        """Publish (for real unless ``dry_run``); ``gate``: the A/B gate promoted the corpus as it is now."""
        if gate:
            self.gate()
        kw.setdefault("allow_local_remote", True)
        kw.setdefault("dry_run", False)
        return gitpush.publish_recipe_changes(self.work, attestation=att_, **kw)

    def status(self):
        return self.git(self.work, "status", "--porcelain=v1", "--untracked-files=all")


@pytest.fixture()
def env(tmp_path, monkeypatch):
    return Env(tmp_path, monkeypatch)


def refused(code, env_, att_, **kw):
    head, status, tip = env_.head(), env_.status(), env_.tip()
    with pytest.raises(gitpush.PublishRefused) as info:
        env_.publish(att_, **kw)
    assert info.value.code == code, str(info.value)
    assert env_.head() == head and env_.status() == status and env_.tip() == tip     # nothing happened
    assert not (Path(env_.git(env_.work, "rev-parse", "--absolute-git-dir")) / gitpush.LEASE_FILE).exists()
    return info.value


# --------------------------------------------------------------------------------------------
# success / dry run
# --------------------------------------------------------------------------------------------

def test_dry_run_is_the_default_and_changes_nothing(env):
    attestation, recipes = env.promote_new()
    env.gate()
    head, status, manifest = env.head(), env.status(), (env.corpus / "manifest.json").read_text()
    result = gitpush.publish_recipe_changes(env.work, attestation=attestation, allow_local_remote=True)
    assert result.dry_run and result.ok and result.commit_sha is None and not result.pushed
    assert env.head() == head and env.status() == status and (env.corpus / "manifest.json").read_text() == manifest
    assert env.tip() == head
    ids_ = sorted(r["id"] for r in recipes)
    assert result.recipe_ids == ids_
    assert gitpush.MANIFEST_REL in result.paths and len(result.paths) == len(ids_) + 1
    assert result.corpus_version == "0.0.1" and "corpus-version: 0.0.1" in result.commit_message
    assert result.attestation_sha256 == attestation["artifact_sha256"] and attestation["artifact_sha256"] in result.commit_message
    assert all(i in result.commit_message for i in ids_)
    assert "o/a" not in result.commit_message and "repo" not in result.commit_message.lower().replace("recipes", "")
    assert result.lease == {"branch": "satori", "expected": head, "argument": "--force-with-lease=satori:%s" % head}
    assert result.expected_remote_sha == result.remote_tip == head
    assert result.identity == {"name": "satoridev01", "email": "satoridev01@users.noreply.github.com"}
    assert "file(s) changed" in result.diff_stat and gitpush.MANIFEST_REL in result.diff_stat
    assert not (Path(env.git(env.work, "rev-parse", "--absolute-git-dir")) / gitpush.LEASE_FILE).exists()


def test_real_publish_commits_exactly_the_recipes_as_the_bot_and_pushes(env):
    attestation, recipes = env.promote_new()
    base = env.head()
    global_before = env.gitconfig.read_text()
    result = env.publish(attestation)
    assert result.ok and result.pushed and not result.dry_run and result.commit_sha == env.head() == env.tip()
    changed = set(env.git(env.work, "diff-tree", "--no-commit-id", "--name-only", "-r", result.commit_sha).splitlines())
    assert changed == set(result.paths) and all(p.startswith(CORPUS + "/") for p in changed)
    assert env.git(env.work, "rev-parse", result.commit_sha + "^") == base
    # bot identity on the commit, nothing persisted in any git config
    assert env.git(env.work, "log", "-1", "--format=%an <%ae>|%cn <%ce>") == \
        "satoridev01 <satoridev01@users.noreply.github.com>|satoridev01 <satoridev01@users.noreply.github.com>"
    assert env.git(env.work, "config", "--local", "--get", "user.name", check=False) == ""
    assert env.git(env.work, "config", "--local", "--get", "user.email", check=False) == ""
    assert env.gitconfig.read_text() == global_before
    # message: attestation sha and recipe ids, never a repository name
    body = env.git(env.work, "log", "-1", "--format=%B")
    assert attestation["artifact_sha256"] in body and all(r["id"] in body for r in recipes)
    assert "o/a" not in body and "owner" not in body
    # main untouched, version bumped only in the corpus manifest, scanner files untouched
    assert env.tip("main") != env.tip() and env.git(env.origin, "log", "-1", "--format=%s", "refs/heads/main") == "seed"
    assert json.loads((env.corpus / "manifest.json").read_text())["corpus_version"] == "0.0.1"
    assert (env.work / "setup.cfg").read_text() == "[metadata]\nversion = 9.9.9\n"
    assert env.status() == ""
    assert not (Path(env.git(env.work, "rev-parse", "--absolute-git-dir")) / gitpush.LEASE_FILE).exists()
    assert corpus_mod.load_corpus(env.corpus).validate() == {}
    # nothing left to publish
    refused("no-changes", env, attestation)


def test_second_publish_bumps_the_patch_version_again(env):
    first, _ = env.promote_new("1")
    env.publish(first)
    second, _ = env.promote_new("2")
    result = env.publish(second)
    assert result.corpus_version == "0.0.2"
    assert json.loads((env.corpus / "manifest.json").read_text())["corpus_version"] == "0.0.2"
    assert gitpush.bump_patch("1.2.9") == "1.2.10" and gitpush.bump_patch(None) == "0.0.1" and gitpush.bump_patch("x") == "0.0.1"


def test_identity_email_from_environment_and_name_is_pinned(env, monkeypatch):
    attestation, _ = env.promote_new()
    monkeypatch.setenv(gitpush.BOT_EMAIL_ENV, "bot@example.invalid")
    env.publish(attestation)
    assert env.git(env.work, "log", "-1", "--format=%an <%ae>") == "satoridev01 <bot@example.invalid>"
    attestation2, _ = env.promote_new("2")
    refused("identity-not-allowed", env, attestation2, identity=("someone-else", "x@example.invalid"))
    refused("identity-not-allowed", env, attestation2, identity=("satoridev01", "not an email"))


def test_publishing_to_a_remote_without_the_branch_creates_it(tmp_path, monkeypatch):
    env = Env(tmp_path, monkeypatch)
    env.git(env.origin, "branch", "-D", "satori")
    env.git(env.work, "update-ref", "-d", "refs/remotes/origin/satori")
    attestation, _ = env.promote_new()
    result = env.publish(attestation)
    assert result.pushed and result.expected_remote_sha == "" and env.tip() == result.commit_sha
    # but a lease that expects "absent" is refused once the branch exists
    attestation2, _ = env.promote_new("2")
    refused("lease-mismatch", env, attestation2, expected_remote_sha="")


# --------------------------------------------------------------------------------------------
# guard order and refusals
# --------------------------------------------------------------------------------------------

def test_local_only_and_no_evolve_refuse_before_anything_else(env, tmp_path):
    for kw, code in (({"local_only": True}, "local-only"), ({"no_evolve": True}, "no-evolve")):
        with pytest.raises(gitpush.PublishRefused) as info:
            gitpush.publish_recipe_changes(tmp_path / "does-not-exist", attestation=None, dry_run=False, **kw)
        assert info.value.code == code
    attestation, _ = env.promote_new()
    refused("local-only", env, attestation, local_only=True)
    refused("no-evolve", env, attestation, no_evolve=True)
    with pytest.raises(gitpush.PublishRefused) as info:
        gitpush.publish_recipe_changes(env.work, attestation=attestation, local_only=True, branch="main")
    assert info.value.code == "local-only"                                   # order: switches first


def test_branch_must_be_satori_exactly(env):
    attestation, _ = env.promote_new()
    for branch in ("main", "master", "Satori-Online", "satori-2", "refs/heads/satori", ""):
        refused("branch-not-allowed", env, attestation, branch=branch)
    # wrong checked-out branch
    env.git(env.work, "stash", "-u")
    env.git(env.work, "checkout", "main")
    env.git(env.work, "stash", "pop")
    refused("wrong-branch", env, attestation)
    with pytest.raises(gitpush.PublishRefused) as info:                      # dry-run is guarded too
        env.publish(attestation, dry_run=True)
    assert info.value.code == "wrong-branch"
    # detached HEAD
    env.git(env.work, "stash", "-u")
    env.git(env.work, "checkout", "--detach", "satori")
    env.git(env.work, "stash", "pop")
    refused("wrong-branch", env, attestation)
    refused("wrong-branch", env, attestation, branch="satori")


def test_not_a_git_repository_and_unknown_remote(env, tmp_path):
    attestation, _ = env.promote_new()
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(gitpush.PublishRefused) as info:
        gitpush.publish_recipe_changes(plain, attestation=attestation, dry_run=False)
    assert info.value.code == "not-a-git-repo"
    refused("remote-missing", env, attestation, remote="nope")
    refused("remote-name", env, attestation, remote="--upload-pack=evil")


def test_remote_url_guard(env):
    attestation, _ = env.promote_new()
    # a local path remote is refused unless explicitly allowed
    refused("remote-url", env, attestation, allow_local_remote=False)
    env.git(env.work, "remote", "set-url", "origin", "https://github.com/someone-else/PySpector.git")
    refused("remote-url", env, attestation)
    env.git(env.work, "remote", "set-url", "origin", "https://github.com/satoridev01/PySpector-fork.git")
    refused("remote-url", env, attestation)
    # a push URL pointing elsewhere is just as bad
    env.git(env.work, "remote", "set-url", "origin", str(env.origin))
    env.git(env.work, "remote", "set-url", "--push", "origin", "https://github.com/someone-else/PySpector.git")
    refused("remote-url", env, attestation)
    env.git(env.work, "config", "--unset-all", "remote.origin.pushurl")
    # the *effective* URL counts: an insteadOf rewrite of the genuine URL into a local path is not "GitHub"
    env.git(env.work, "remote", "set-url", "origin", "https://github.com/satoridev01/PySpector.git")
    env.git(env.work, "config", "url.%s.insteadOf" % env.origin, "https://github.com/satoridev01/PySpector.git")
    refused("remote-url", env, attestation, allow_local_remote=False)
    assert env.publish(attestation).pushed                      # with the explicit test switch the local rewrite works


@pytest.mark.parametrize("url,ok", [
    ("https://github.com/satoridev01/PySpector.git", True),
    ("https://github.com/satoridev01/PySpector", True),
    ("https://github.com/satoridev01/PySpector/", True),
    ("https://x-access-token:abc@github.com/satoridev01/PySpector.git", True),
    ("git@github.com:satoridev01/PySpector.git", True),
    ("git@github.com:satoridev01/PySpector", True),
    ("ssh://git@github.com/satoridev01/PySpector.git", True),
    ("ssh://git@github.com:22/satoridev01/PySpector", True),
    ("https://github.com/satoridev01/pyspector.git", False),
    ("https://github.com/SatoriDev01/PySpector.git", False),
    ("https://github.com/satoridev01/PySpector.git.evil.com/x", False),
    ("https://github.com.evil.com/satoridev01/PySpector.git", False),
    ("https://evil.com/github.com/satoridev01/PySpector.git", False),
    ("https://github.com/satoridev01/PySpector.git\nhttps://evil", False),
    ("http://github.com/satoridev01/PySpector.git", False),
    ("git@github.com:evil/PySpector.git", False),
    ("git@evil.com:satoridev01/PySpector.git", False),
    ("https://github.com/satoridev01/PySpector/extra", False),
    ("", False), ("   ", False), ("/tmp/some/path", False), ("file:///tmp/x", False), ("../relative", False),
])
def test_remote_url_allowed_matrix(url, ok):
    assert gitpush.remote_url_allowed(url) is ok


def test_local_urls_only_with_explicit_allowance():
    assert gitpush.remote_url_allowed("/tmp/some/path", allow_local=True)
    assert gitpush.remote_url_allowed("file:///tmp/x", allow_local=True)
    assert gitpush.remote_url_allowed("../relative", allow_local=True)
    assert not gitpush.remote_url_allowed("https://evil.com/x.git", allow_local=True)
    assert not gitpush.remote_url_allowed("git@evil.com:x/y.git", allow_local=True)
    assert not gitpush.remote_url_allowed("ssh://evil.com/x", allow_local=True)


def test_credentials_in_urls_are_never_echoed():
    err = gitpush.PublishRefused("remote-url", "bad https://user:SECRETTOKEN@evil.com/x.git here")
    assert "SECRETTOKEN" not in str(err) and "SECRETTOKEN" not in err.detail


# --------------------------------------------------------------------------------------------
# path guard
# --------------------------------------------------------------------------------------------

def test_any_non_recipe_path_aborts(env):
    attestation, _ = env.promote_new()
    cases = {
        "src/pyspector/scanner.py": lambda p: p.write_text("print('pwned')\n"),                  # tracked, modified
        "src/pyspector/evil.py": lambda p: p.write_text("x = 1\n"),                               # untracked
        "setup.cfg": lambda p: p.write_text("[metadata]\nversion = 99\n"),
        CORPUS + "/README.md": lambda p: p.write_text("notes\n"),                                  # corpus, but not a recipe
        CORPUS + "/exploit-recipes/recipes/command-injection/notanid.json": lambda p: p.write_text("{}"),
        CORPUS + "/exploit-recipes/recipes/command-injection/sub/" + "a" * 16 + ".json": lambda p: p.write_text("{}"),
        CORPUS + "/exploit-recipes/other/" + "a" * 16 + ".json": lambda p: p.write_text("{}"),
        CORPUS + "/exploit-recipes/recipes/Bad_Class/" + "a" * 16 + ".json": lambda p: p.write_text("{}"),
        CORPUS + "/exploit-recipes/recipes/command-injection/" + "A" * 16 + ".json": lambda p: p.write_text("{}"),
        CORPUS + "/.hidden": lambda p: p.write_text("x"),
        ".github/workflows/evil.yml": lambda p: p.write_text("on: push\n"),
        "src/pyspector/corpus_evil/x.json": lambda p: p.write_text("{}"),
    }
    for rel, write in cases.items():
        path = env.work / rel
        existed = path.exists()
        original = path.read_text() if existed else None
        path.parent.mkdir(parents=True, exist_ok=True)
        write(path)
        err = refused("path-not-allowed", env, attestation)
        assert "SECRET" not in str(err)
        if existed:
            path.write_text(original)
        else:
            path.unlink()


def test_staged_non_recipe_paths_abort_too(env):
    attestation, _ = env.promote_new()
    (env.work / "NOTES.txt").write_text("x\n")
    env.git(env.work, "add", "NOTES.txt")
    refused("path-not-allowed", env, attestation)


def test_path_traversal_and_escape_strings_are_refused(env):
    top = env.work
    bad = ["src/pyspector/corpus/../../setup.cfg", "src/pyspector/corpus/./manifest.json", "/etc/passwd", "../outside.json",
           "src/pyspector/corpus\\manifest.json", "C:/x", "src/pyspector/corpus//manifest.json", "src/pyspector/corpus/manifest.json\0x",
           "", "src/pyspector/corpus/exploit-recipes/recipes/x/../../../../../scanner.py"]
    for rel in bad:
        with pytest.raises(gitpush.PublishRefused) as info:
            gitpush._validate_path(top, rel, "??")
        assert info.value.code == "path-not-allowed", rel


def test_symlinks_are_refused(env, tmp_path):
    attestation, recipes = env.promote_new()
    outside = tmp_path / "outside"
    outside.mkdir()
    # 1. a recipe file replaced by a symlink to an outside file
    target = next(Path(p) for p in env.corpus.rglob("*.json") if p.name != "manifest.json")
    original = target.read_bytes()
    (outside / "r.json").write_bytes(original)
    target.unlink()
    target.symlink_to(outside / "r.json")
    err = refused("symlink", env, attestation)
    assert "outside" not in str(err)
    target.unlink()
    target.write_bytes(original)
    # 2. a parent directory replaced by a symlink (recipe-shaped files hide behind it)
    cls_dir = target.parent
    moved = tmp_path / "moved-dir"
    cls_dir.rename(moved)
    cls_dir.symlink_to(moved, target_is_directory=True)
    with pytest.raises(gitpush.PublishRefused) as info:
        env.publish(attestation)
    assert info.value.code in ("symlink", "path-not-allowed")
    cls_dir.unlink()
    moved.rename(cls_dir)
    # 3. a new symlink with a recipe-shaped name
    link = env.corpus / "fix-recipes" / "recipes" / "command-injection" / ("b" * 16 + ".json")
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(outside / "r.json")
    refused("symlink", env, attestation)
    link.unlink()
    # 4. the manifest as a symlink
    manifest = env.corpus / "manifest.json"
    content = manifest.read_text()
    (outside / "m.json").write_text(content)
    manifest.unlink()
    manifest.symlink_to(outside / "m.json")
    with pytest.raises(gitpush.PublishRefused) as info:
        env.publish(attestation)
    assert info.value.code in ("symlink", "type-change", "path-not-allowed")
    manifest.unlink()
    manifest.write_text(content)
    assert env.publish(attestation).pushed                                  # and the clean tree still publishes


def test_deletions_and_manifest_only_changes_are_refused(env):
    attestation, _ = env.promote_new()
    env.publish(attestation)
    victim = next(p for p in env.corpus.rglob("*.json") if p.name != "manifest.json")
    victim.unlink()
    refused("deletion-not-allowed", env, attestation)
    env.git(env.work, "checkout", "--", str(victim.relative_to(env.work)))
    manifest = env.corpus / "manifest.json"
    manifest.write_text(manifest.read_text() + "\n")
    refused("no-recipes", env, attestation)
    env.git(env.work, "checkout", "--", gitpush.MANIFEST_REL)


# --------------------------------------------------------------------------------------------
# recipe + attestation verification from the working tree
# --------------------------------------------------------------------------------------------

def test_missing_rejecting_and_tampered_attestations_are_refused(env):
    attestation, recipes = env.promote_new()
    refused("attestation-missing", env, None)
    refused("attestation-invalid", env, {"nonsense": True})
    refused("attestation-invalid", env, env.tmp / "absent.json")
    rejecting = att.create_attestation(recipes, [(n, False, "x") for n in att.MANDATORY_CHECKS], "reject",
                                       base_manifest_sha256=attestation["base_manifest_sha256"])
    err = refused("attestation-invalid", env, rejecting)
    assert "attestation-not-approved" in err.detail
    tampered = copy.deepcopy(attestation)
    tampered["artifact_sha256"] = "0" * 64
    assert "artifact-sha-mismatch" in refused("attestation-invalid", env, tampered).detail
    flipped = copy.deepcopy(attestation)
    flipped["checks"][0]["passed"] = False
    refused("attestation-invalid", env, flipped)
    # an attestation for a different (smaller) recipe set
    partial = att.create_attestation(recipes[:1], [(n, True, "x") for n in att.MANDATORY_CHECKS], "approve",
                                     base_manifest_sha256=attestation["base_manifest_sha256"])
    assert "recipe-set-mismatch" in refused("attestation-invalid", env, partial).detail
    # attestation file path works
    path = env.tmp / "attestation.json"
    path.write_text(att.dump_attestation(attestation))
    assert env.publish(path).pushed


def test_recipe_added_after_review_is_not_covered_by_the_attestation(env):
    attestation, recipes = env.promote_new()
    extra = exploit_recipe(operators=["use-native-route", "move-entry-to-body", "select-oracle-family"])
    corpus_mod.save_recipe(env.corpus, extra)                                 # valid, canonical, manifest updated - but unreviewed
    err = refused("attestation-invalid", env, attestation)
    assert "recipe-set-mismatch" in err.detail


def test_stale_base_manifest_is_refused(env):
    first, _ = env.promote_new("1")
    env.publish(first)
    # the batch is reviewed against the corpus as it is now (in a scratch copy) ...
    scratch = env.tmp / "corpus-copy"
    shutil.copytree(env.corpus, scratch)
    stale, recipes = env.promote_new("2", corpus=scratch)
    # ... then somebody else lands a recipe on satori and we fast-forward onto it
    other = env.other_clone()
    stranger = exploit_recipe(operators=["use-native-route", "encode-as-json", "select-oracle-family"])
    corpus_mod.save_recipe(other / CORPUS, stranger)
    env.git(other, "add", "-A")
    env.git(other, *SEED_ID, "commit", "-m", "another recipe")
    env.git(other, "push", "origin", "satori")
    env.git(env.work, "pull", "--ff-only", "origin", "satori")
    # the reviewed recipes are applied to the moved tree: the attestation's base manifest is stale
    for recipe in recipes:
        src = corpus_mod.recipe_path(scratch, recipe)
        dst = corpus_mod.recipe_path(env.corpus, recipe)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes())
    promote.write_manifest_preserving_version(env.corpus)
    err = refused("attestation-invalid", env, stale, expected_remote_sha=env.tip())
    assert "stale-base-manifest" in err.detail
    # re-basing the (unsigned) attestation on HEAD's manifest is all it takes: staleness was the only problem
    head_manifest = json.loads(env.git(env.work, "show", "HEAD:" + gitpush.MANIFEST_REL))
    rebased = copy.deepcopy(stale)
    rebased["base_manifest_sha256"] = att.manifest_digest(head_manifest)
    assert env.publish(rebased, expected_remote_sha=env.tip()).pushed


def test_maturity_claim_beyond_calculated_is_refused_at_publish_time(env):
    attestation, recipes = env.promote_new()
    victim = next(p for p in env.corpus.rglob("*.json") if p.name != "manifest.json")
    doc = json.loads(victim.read_text())
    assert doc["maturity"] == "candidate"
    doc["maturity"] = "stable"                                                # engine-owned field: not part of the attested SHA
    victim.write_text(dump_recipe(doc))
    refused("maturity-not-earned", env, attestation)


def test_invalid_private_or_non_canonical_recipes_are_refused(env):
    attestation, recipes = env.promote_new()
    victim = next(p for p in env.corpus.rglob("*.json") if p.name != "manifest.json")
    good = victim.read_text()
    doc = json.loads(good)
    victim.write_text("{not json")
    refused("recipe-invalid", env, attestation)
    victim.write_text(json.dumps(dict(doc, operators=["use-native-route", "rm-rf"]) if doc["kind"] == "exploit"
                                 else dict(doc, operator="rm-rf")))
    refused("recipe-invalid", env, attestation)
    victim.write_text(json.dumps(dict(doc, id="0" * 16)))
    refused("recipe-invalid", env, attestation)
    victim.write_text(json.dumps(dict(doc, **{"SENTINELkey": 1})))
    assert refused("recipe-invalid", env, attestation)
    victim.write_text(json.dumps([doc]))
    refused("recipe-invalid", env, attestation)
    victim.write_text("x" * (gitpush.MAX_RECIPE_BYTES + 10))
    refused("recipe-too-large", env, attestation)
    victim.write_text(good)
    # a recipe stored under the wrong class directory
    wrong = victim.parent.parent / "ssti" / victim.name
    wrong.parent.mkdir(parents=True, exist_ok=True)
    wrong.write_text(good)
    victim.unlink()
    with pytest.raises(gitpush.PublishRefused):
        env.publish(attestation)
    victim.parent.mkdir(parents=True, exist_ok=True)
    victim.write_text(good)
    wrong.unlink()
    wrong.parent.rmdir()
    assert env.publish(attestation).pushed


def test_inconsistent_manifest_is_refused(env):
    attestation, _ = env.promote_new()
    manifest = env.corpus / "manifest.json"
    doc = json.loads(manifest.read_text())
    kind = next(k for k, v in doc["recipes"].items() if v)
    rid = next(iter(doc["recipes"][kind]))
    doc["recipes"][kind][rid] = "0" * 64
    manifest.write_text(json.dumps(doc))
    refused("corpus-invalid", env, attestation)


# --------------------------------------------------------------------------------------------
# lease
# --------------------------------------------------------------------------------------------

def test_remote_moved_since_expected_sha_is_refused(env):
    attestation, _ = env.promote_new()
    old = env.tip()
    moved = env.push_from_other()
    assert moved != old
    err = refused("lease-mismatch", env, attestation, expected_remote_sha=old)
    assert old[:12] in err.detail and moved[:12] in err.detail
    # without an explicit lease the last known remote-tracking value is the lease: also stale
    refused("lease-mismatch", env, attestation)
    refused("lease-mismatch", env, attestation, dry_run=True)
    # a malformed lease value is refused, not passed to git
    refused("lease-mismatch", env, attestation, expected_remote_sha="--force")


def test_diverged_remote_is_refused_even_with_the_right_lease(env):
    attestation, _ = env.promote_new()
    other = env.other_clone()
    env.git(other, "checkout", "--orphan", "rewritten")
    env.git(other, "rm", "-rf", "--quiet", ".")
    (other / "x").write_text("x\n")
    env.git(other, "add", "x")
    env.git(other, *SEED_ID, "commit", "-m", "unrelated history")
    env.git(other, "push", "--force", "origin", "rewritten:satori")
    new_tip = env.tip()
    refused("diverged", env, attestation, expected_remote_sha=new_tip)


def test_push_uses_force_with_lease_so_a_race_after_the_check_is_rejected(env):
    attestation, _ = env.promote_new()
    # the remote moves between our lease check and our push: simulated by a pre-receive hook that
    # advances nothing but proves the push carries the expected value; here we move the remote first
    # and give the *stale* expectation explicitly, which `--force-with-lease` would also reject.
    old = env.tip()
    env.push_from_other()
    err = None
    with pytest.raises(gitpush.PublishRefused):
        env.publish(attestation, expected_remote_sha=old)
    assert env.tip() != old


def test_local_lease_lock_prevents_concurrent_publishers(env):
    attestation, _ = env.promote_new()
    lease = Path(env.git(env.work, "rev-parse", "--absolute-git-dir")) / gitpush.LEASE_FILE
    now = 1_000_000.0
    lease.write_text(json.dumps({"pid": 1, "token": "other", "created": now - 10, "ttl_s": 600}))
    head, status = env.head(), env.status()
    with pytest.raises(gitpush.PublishRefused) as info:
        env.publish(attestation, now=now)
    assert info.value.code == "lease-held" and env.head() == head and env.status() == status
    assert lease.exists()                                                    # someone else's lease is never removed
    # dry runs do not need the lock
    assert gitpush.publish_recipe_changes(env.work, attestation=attestation, allow_local_remote=True, now=now).dry_run
    # an expired lease is stale and gets replaced; ours is removed afterwards
    lease.write_text(json.dumps({"pid": 1, "token": "other", "created": now - 5000, "ttl_s": 600}))
    assert env.publish(attestation, now=now).pushed
    assert not lease.exists()
    # unreadable lease files are treated as stale as well
    attestation2, _ = env.promote_new("2")
    lease.write_text("garbage")
    assert env.publish(attestation2, now=now).pushed and not lease.exists()


def test_lease_is_released_when_the_push_fails(env):
    attestation, recipes = env.promote_new()
    hook = env.origin / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\necho rejected >&2\nexit 1\n")
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR)
    with pytest.raises(gitpush.PublishError) as info:
        env.publish(attestation)
    assert info.value.code == "push-failed" and info.value.result is not None
    local_commit = info.value.result.commit_sha
    assert local_commit == env.head() and env.tip() != local_commit          # committed locally, not pushed
    assert not (Path(env.git(env.work, "rev-parse", "--absolute-git-dir")) / gitpush.LEASE_FILE).exists()


# --------------------------------------------------------------------------------------------
# hooks / config isolation
# --------------------------------------------------------------------------------------------

def test_repository_hooks_never_run_and_config_is_never_modified(env):
    attestation, _ = env.promote_new()
    marker = env.tmp / "hook-ran"
    for name in ("pre-commit", "commit-msg", "pre-push", "post-commit", "prepare-commit-msg"):
        hook = env.work / ".git" / "hooks" / name
        hook.write_text("#!/bin/sh\ntouch %s\nexit 1\n" % marker)
        hook.chmod(hook.stat().st_mode | stat.S_IXUSR)
    env.git(env.work, "config", "commit.gpgsign", "true")                     # signing would fail: it must be disabled for the commit
    local_before = (env.work / ".git" / "config").read_text()
    result = env.publish(attestation)
    assert result.pushed and not marker.exists()
    assert (env.work / ".git" / "config").read_text() == local_before


def test_dry_run_never_acquires_the_lock_or_modifies_files(env):
    attestation, _ = env.promote_new()
    env.gate()
    before = {p: p.read_bytes() for p in env.work.rglob("*") if p.is_file() and ".git" not in p.parts}
    gitpush.publish_recipe_changes(env.work, attestation=attestation, allow_local_remote=True)
    after = {p: p.read_bytes() for p in env.work.rglob("*") if p.is_file() and ".git" not in p.parts}
    assert before == after
    assert env.git(env.work, "diff", "--cached", "--name-only") == ""
