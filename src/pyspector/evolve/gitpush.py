"""Recipe-only commits and pushes to ``satori`` (guarded, leased, attested).

``publish_recipe_changes`` is the single place where automated evolution may touch git.  Scanner
code, compiled operators and every other path stay human-reviewed: this module only ever stages
validated recipe data below ``src/pyspector/corpus/`` and pushes it to the long-lived
``satori`` branch of ``satoridev01/PySpector``.

HARD GUARDS, evaluated in this order (the first failure raises :class:`PublishRefused`; nothing is
modified until every guard passed and, for a real run, the lease is held):

1. ``local_only`` / ``no_evolve`` -> refuse;
2. ``branch`` must equal ``satori`` exactly and so must the *current* branch (never ``main``,
   never detached);
3. the remote's fetch and push URLs must be ``satoridev01/PySpector`` (https or ssh forms; a local
   path remote only with ``allow_local_remote=True``, which tests use; credentials in a URL are
   never printed);
4. the working tree may change ONLY ``src/pyspector/corpus/manifest.json`` and recipe files at
   ``src/pyspector/corpus/<kind>-recipes/recipes/<class>/<id>.json``: any other changed or untracked
   path, ``..`` segments, absolute/backslash/NUL paths, symlinks (the file or any parent), deletions
   and unmerged paths abort;
5. every changed recipe is re-validated from the working tree (schema, privacy, canonical id, file
   name, canonical location, manifest consistency, *earned* maturity) and the attestation must verify
   against exactly that artifact (SHA of the changed recipe set, signature when a key exists, base
   manifest = ``HEAD``'s manifest);
   5b. the A/B gate on real findings must have promoted exactly the working-tree corpus
   (:func:`pyspector.evolve.gate.require_passing`: a ``pyspector evolve gate`` decision bound to the corpus
   digest, recorded in the private benchmark directory ``bench_dir``, default
   ``<checkout>/corpus/regressions/satori``); no benchmark, no gate decision, a decision about another
   benchmark or one that held or failed refuse (``gate-*`` codes) - there is no override;
6. branch LEASE: the remote branch tip is read (``git fetch`` to ``FETCH_HEAD``, remote-tracking refs
   untouched) and must equal ``expected_remote_sha`` (default: the last known remote-tracking value,
   or "absent"); it must be an ancestor of ``HEAD``; the push uses
   ``--force-with-lease=<branch>:<expected>``; an additional local lock file with a TTL (in the git
   dir) keeps two local processes from publishing concurrently.

Then (unless ``dry_run``): the corpus manifest ``corpus_version`` gets a patch bump (nothing else is
ever version-bumped: not ``setup.cfg``, ``Cargo.toml`` or scanner code), exactly the validated paths are
staged and committed with the bot identity passed via ``-c user.name/-c user.email`` (the repository's
and the global git config are never altered; hooks and signing are disabled for the commit), the
commit is verified to contain exactly those paths, and pushed.  The commit message records the
attestation SHA and the recipe ids, never a repository name.

``dry_run`` (the default) performs every guard and returns the plan - paths, diff stat, commit
message, lease, new corpus version - without committing, bumping or acquiring the lock.

Python 3.9 compatible.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from pyspector.evolve import attestation as att_mod
from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import gate as gate_mod
from pyspector.evolve import governance, operator_ids as ids, privacy, schema
from pyspector.evolve.canonical import dump_recipe, has_canonical_id

REQUIRED_BRANCH = "satori"
BOT_USER = "satoridev01"
DEFAULT_BOT_EMAIL = "satoridev01@users.noreply.github.com"
BOT_EMAIL_ENV = "PYSPECTOR_BOT_EMAIL"
REMOTE_OWNER_REPO = "satoridev01/PySpector"
CORPUS_PREFIX = "src/pyspector/corpus/"
MANIFEST_REL = CORPUS_PREFIX + corpus_mod.MANIFEST_NAME
LEASE_FILE = "pyspector-recipe-publish.lease"
DEFAULT_LEASE_TTL_S = 600.0
CORPUS_VERSION_KEY = "corpus_version"
MAX_RECIPE_BYTES = 1_000_000
GIT_TIMEOUT_S = 120

_RECIPE_PATH = re.compile(
    r"^src/pyspector/corpus/(?:detection|exploit|fix)-recipes/recipes/[a-z][a-z0-9-]*/[0-9a-f]{16}\.json$")
# The userinfo is restricted to unreserved characters: '#', '?', '/', '@' or ':' inside it would let git/curl end
# the authority early and connect to a different host ('https://evil.example#@github.com/...').
_USERINFO = r"[A-Za-z0-9._~%-]+(?::[A-Za-z0-9._~%-]*)?@"
_REMOTE_PATTERNS = (
    re.compile(r"^https://(?:%s)?[Gg][Ii][Tt][Hh][Uu][Bb]\.com/satoridev01/PySpector(?:\.git)?/?$" % _USERINFO),
    re.compile(r"^(?:[A-Za-z0-9._-]+@)?[Gg][Ii][Tt][Hh][Uu][Bb]\.com:satoridev01/PySpector(?:\.git)?$"),
    re.compile(r"^ssh://(?:%s)?[Gg][Ii][Tt][Hh][Uu][Bb]\.com(?::22)?/satoridev01/PySpector(?:\.git)?/?$" % _USERINFO),
)
_SAFE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,100}$")
_CRED = re.compile(r"(?<=://)[^/@\s]+@")

__all__ = [
    "PublishRefused", "PublishError", "PublishResult", "publish_recipe_changes", "remote_url_allowed", "bump_patch",
    "REQUIRED_BRANCH", "BOT_USER", "DEFAULT_BOT_EMAIL", "MANIFEST_REL", "CORPUS_PREFIX",
]


class PublishRefused(Exception):
    """A guard failed; nothing was committed or pushed.  ``code`` is a stable machine-readable id."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = _CRED.sub("", detail)
        super().__init__("%s%s" % (code, ": " + self.detail if self.detail else ""))


class PublishError(Exception):
    """A step after the guards failed (``result`` carries what was already done, e.g. a local commit)."""

    def __init__(self, code: str, detail: str, result: Optional["PublishResult"] = None) -> None:
        self.code = code
        self.detail = _CRED.sub("", detail)
        self.result = result
        super().__init__("%s: %s" % (code, self.detail))


@dataclass
class PublishResult:
    ok: bool
    dry_run: bool
    branch: str
    remote: str
    commit_sha: Optional[str] = None
    pushed: bool = False
    paths: List[str] = field(default_factory=list)
    diff_stat: str = ""
    commit_message: str = ""
    attestation_sha256: str = ""
    recipe_ids: List[str] = field(default_factory=list)
    corpus_version: str = ""
    expected_remote_sha: str = ""
    remote_tip: str = ""
    lease: Dict[str, Any] = field(default_factory=dict)
    identity: Dict[str, str] = field(default_factory=dict)
    gate: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


# --------------------------------------------------------------------------------------------
# git plumbing
# --------------------------------------------------------------------------------------------

#: Variables that could redirect git to another repository or override the commit identity.
_STRIPPED_ENV = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR", "GIT_NAMESPACE",
                 "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_AUTHOR_DATE",
                 "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_DATE", "GIT_EXTERNAL_DIFF", "GIT_SSH_COMMAND",
                 "GIT_SSH", "GIT_PROXY_COMMAND", "GIT_EXEC_PATH", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_PAGER",
                 "GIT_TEMPLATE_DIR", "GIT_CEILING_DIRECTORIES")


def _git(repo: Path, *args: str, check: bool = True, config: Sequence[str] = ()) -> "subprocess.CompletedProcess[str]":
    # GIT_CONFIG_* (COUNT/KEY_n/VALUE_n/PARAMETERS/GLOBAL/SYSTEM) can inject any configuration, hooks included
    env = {k: v for k, v in os.environ.items() if k not in _STRIPPED_ENV and not k.startswith("GIT_CONFIG")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    argv = ["git"]
    for item in config:
        argv += ["-c", item]
    argv += list(args)
    try:
        proc = subprocess.run(argv, cwd=str(repo), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=GIT_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PublishError("git-failed", "%s: %s" % (args[0] if args else "git", type(exc).__name__))
    if check and proc.returncode != 0:
        raise PublishError("git-failed", "git %s failed: %s" % (args[0] if args else "", proc.stderr.strip()[:300]))
    return proc


def remote_url_allowed(url: str, *, allow_local: bool = False) -> bool:
    """Is ``url`` ``satoridev01/PySpector`` on GitHub (https/ssh forms), or - only with ``allow_local`` - a
    local path / ``file://`` remote?"""
    text = (url or "").strip()
    if not text or "\n" in text or "\r" in text or text != url.strip():
        return False
    if any(p.match(text) for p in _REMOTE_PATTERNS):
        return True
    if allow_local:
        if text.startswith("file://"):
            return True
        if "://" not in text and not re.match(r"^[A-Za-z0-9._-]+@[^/]+:", text):
            return True
    return False


def bump_patch(version: Optional[str]) -> str:
    """``1.2.3 -> 1.2.4``; an absent/unparseable version starts at ``0.0.1``."""
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)$", version or "")
    if not match:
        return "0.0.1"
    major, minor, patch = (int(g) for g in match.groups())
    return "%d.%d.%d" % (major, minor, patch + 1)


# --------------------------------------------------------------------------------------------
# guards
# --------------------------------------------------------------------------------------------

def _toplevel(repo_dir: Path) -> Path:
    if not repo_dir.is_dir():
        raise PublishRefused("not-a-git-repo", "directory does not exist")
    proc = _git(repo_dir, "rev-parse", "--show-toplevel", check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise PublishRefused("not-a-git-repo", "not inside a git work tree")
    return Path(proc.stdout.strip())


def _current_branch(top: Path) -> str:
    proc = _git(top, "symbolic-ref", "--quiet", "--short", "HEAD", check=False)
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _check_remote(top: Path, remote: str, allow_local: bool) -> None:
    if not _SAFE_REF.match(remote or "") or remote.startswith("-"):
        raise PublishRefused("remote-name", "unsafe remote name")
    urls: List[str] = []
    for args in (("remote", "get-url", remote), ("remote", "get-url", "--push", "--all", remote)):
        proc = _git(top, *args, check=False)
        if proc.returncode != 0:
            raise PublishRefused("remote-missing", "remote %s is not configured" % remote)
        urls.extend(line for line in proc.stdout.splitlines() if line)
    if not urls:
        raise PublishRefused("remote-missing", "remote %s has no URL" % remote)
    for url in urls:
        if not remote_url_allowed(url, allow_local=allow_local):
            raise PublishRefused("remote-url", "the remote does not point at %s" % REMOTE_OWNER_REPO)


def _status_paths(top: Path) -> List[Tuple[str, str]]:
    """``[(XY, path)]`` of every changed/untracked path (renames contribute both names)."""
    proc = _git(top, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames")
    out: List[Tuple[str, str]] = []
    parts = proc.stdout.split("\0")
    i = 0
    while i < len(parts):
        entry = parts[i]
        i += 1
        if not entry:
            continue
        if len(entry) < 4:
            raise PublishRefused("status-unreadable", "unexpected git status output")
        out.append((entry[:2], entry[3:]))
    return out


def _validate_path(top: Path, rel: str, code: str) -> None:
    if "\0" in rel or "\\" in rel or rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        raise PublishRefused("path-not-allowed", "unsafe path")
    segments = rel.split("/")
    if any(s in ("", ".", "..") for s in segments):
        raise PublishRefused("path-not-allowed", "path traversal segment")
    if not (rel == MANIFEST_REL or _RECIPE_PATH.match(rel)):
        # an untracked path outside the corpus may be private run data (runs/<owner>__<repo>/...): never echo it
        shown = _short(rel) if rel.startswith(CORPUS_PREFIX) else "<outside the corpus>"
        raise PublishRefused("path-not-allowed", "only recipe files and the corpus manifest may change (%s)" % shown)
    if code[0] == "U" or code[1] == "U" or code in ("AA", "DD"):
        raise PublishRefused("unmerged-path", "unmerged paths cannot be published")
    if "D" in code:
        raise PublishRefused("deletion-not-allowed", "recipes are quarantined, never deleted")
    if "T" in code:
        raise PublishRefused("type-change", "a file changed type")
    corpus_root = (top / "src" / "pyspector" / "corpus")
    cursor = top
    for seg in segments:
        cursor = cursor / seg
        if os.path.islink(str(cursor)):
            raise PublishRefused("symlink", "symlinks are not allowed (%s)" % _short(rel))
    if not os.path.isfile(str(top / rel)):
        raise PublishRefused("path-not-allowed", "not a regular file (%s)" % _short(rel))
    real = os.path.realpath(str(top / rel))
    root = os.path.realpath(str(corpus_root))
    if not (real == root or real.startswith(root + os.sep)):
        raise PublishRefused("path-escape", "path resolves outside the corpus (%s)" % _short(rel))


def _short(rel: str) -> str:
    return rel if len(rel) <= 120 else rel[:117] + "..."


def _read_file(top: Path, rel: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(top / rel), flags)
    except OSError:
        raise PublishRefused("path-not-allowed", "cannot read %s safely" % _short(rel))
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(MAX_RECIPE_BYTES + 1)
    if len(data) > MAX_RECIPE_BYTES:
        raise PublishRefused("recipe-too-large", _short(rel))
    return data


def _snapshot(top: Path, paths: Sequence[str]) -> Dict[str, str]:
    return {p: hashlib.sha256(_read_file(top, p)).hexdigest() for p in paths}


def _head_manifest(top: Path) -> Optional[Dict[str, Any]]:
    proc = _git(top, "show", "HEAD:%s" % MANIFEST_REL, check=False)
    if proc.returncode != 0:
        return None
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _load_changed_recipes(top: Path, paths: Sequence[str]) -> List[Dict[str, Any]]:
    recipes: List[Dict[str, Any]] = []
    corpus_dir = top / CORPUS_PREFIX.rstrip("/")
    for rel in paths:
        if rel == MANIFEST_REL:
            continue
        try:
            data = json.loads(_read_file(top, rel).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise PublishRefused("recipe-invalid", "a changed recipe is not valid JSON (%s)" % _short(rel))
        if not isinstance(data, dict):
            raise PublishRefused("recipe-invalid", "a changed recipe is not an object")
        if schema.validate(data):
            raise PublishRefused("recipe-invalid", "schema validation failed for %s" % _short(rel))
        if privacy.lint_recipe(data):
            raise PublishRefused("recipe-privacy", "privacy lint failed for %s" % _short(rel))
        if not has_canonical_id(data):
            raise PublishRefused("recipe-invalid", "non-canonical id in %s" % _short(rel))
        expected = corpus_mod.recipe_path(corpus_dir, data).relative_to(corpus_dir).as_posix()
        if rel != CORPUS_PREFIX + expected:
            raise PublishRefused("recipe-invalid", "recipe stored at a non-canonical path (%s)" % _short(rel))
        result = governance.compute_maturity(data)
        if result.effective != data.get("maturity"):
            raise PublishRefused("maturity-not-earned", "claimed maturity exceeds the calculated maturity (%s)" % _short(rel))
        recipes.append(data)
    return recipes


# --------------------------------------------------------------------------------------------
# lease lock
# --------------------------------------------------------------------------------------------

class _Lease:
    """A local lock file with a TTL in the git dir: two local publishers can never overlap."""

    def __init__(self, top: Path, ttl_s: float, now: float) -> None:
        proc = _git(top, "rev-parse", "--absolute-git-dir")
        self.path = Path(proc.stdout.strip()) / LEASE_FILE
        self.ttl_s = float(ttl_s)
        self.now = now
        self.token = uuid.uuid4().hex
        self.held = False

    def acquire(self) -> None:
        payload = json.dumps({"pid": os.getpid(), "token": self.token, "created": self.now, "ttl_s": self.ttl_s})
        for _ in range(2):
            try:
                fd = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                if self._expired():
                    try:
                        self.path.unlink()
                    except OSError:
                        pass
                    continue
                raise PublishRefused("lease-held", "another local publish holds the lease")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            self.held = True
            return
        raise PublishRefused("lease-held", "could not take the local lease")

    def _expired(self) -> bool:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return float(data["created"]) + float(data["ttl_s"]) < self.now
        except (OSError, ValueError, KeyError, TypeError):
            return True        # unreadable lease files are stale

    def release(self) -> None:
        if not self.held:
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if data.get("token") == self.token:
                self.path.unlink()
        except (OSError, ValueError):
            pass
        self.held = False


# --------------------------------------------------------------------------------------------
# remote tip / lease
# --------------------------------------------------------------------------------------------

def _remote_tip(top: Path, remote: str, branch: str) -> str:
    """The remote branch's current commit ('' when it does not exist); objects are fetched to FETCH_HEAD only."""
    listing = _git(top, "ls-remote", "--heads", remote, "refs/heads/%s" % branch, check=False)
    if listing.returncode != 0:
        raise PublishError("remote-unreachable", "git ls-remote failed: %s" % listing.stderr.strip()[:200])
    tip = ""
    for line in listing.stdout.splitlines():
        sha, _, ref = line.partition("\t")
        if ref.strip() == "refs/heads/%s" % branch:
            tip = sha.strip()
    if tip:
        have = _git(top, "cat-file", "-e", "%s^{commit}" % tip, check=False)
        if have.returncode != 0:
            # --refmap= disables the opportunistic remote-tracking update: the lease basis stays untouched
            _git(top, "fetch", "--no-tags", "--refmap=", remote, "refs/heads/%s" % branch)
    return tip


def _expected_tip(top: Path, remote: str, branch: str, explicit: Optional[str]) -> str:
    if explicit is not None:
        if explicit and not re.match(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$", explicit):
            raise PublishRefused("lease-mismatch", "expected_remote_sha is not a commit id")
        return explicit
    proc = _git(top, "rev-parse", "--verify", "--quiet", "refs/remotes/%s/%s" % (remote, branch), check=False)
    return proc.stdout.strip() if proc.returncode == 0 else ""


# --------------------------------------------------------------------------------------------
# public entry point
# --------------------------------------------------------------------------------------------

def _diff_stat(top: Path, status: Sequence[Tuple[str, str]]) -> str:
    lines = []
    for code, rel in sorted(status, key=lambda t: t[1]):
        data = (top / rel).read_bytes() if (top / rel).is_file() else b""
        mark = "A" if code.strip() in ("??", "A") or code[0] == "A" else "M"
        lines.append(" %s %s | %d lines, %d bytes" % (mark, rel, data.count(b"\n"), len(data)))
    lines.append(" %d file(s) changed" % len(status))
    return "\n".join(lines)


def publish_recipe_changes(
    repo_dir: Union[str, Path],
    *,
    branch: str = REQUIRED_BRANCH,
    remote: str = "origin",
    identity: Optional[Tuple[str, str]] = None,
    attestation: Union[Mapping[str, Any], str, Path, None] = None,
    expected_remote_sha: Optional[str] = None,
    local_only: bool = False,
    no_evolve: bool = False,
    dry_run: bool = True,
    allow_local_remote: bool = False,
    lease_ttl_s: float = DEFAULT_LEASE_TTL_S,
    now: Optional[float] = None,
    key: Optional[bytes] = None,
    require_signature: Optional[bool] = None,
    bench_dir: Union[str, Path, None] = None,
) -> PublishResult:
    """Commit and push the recipe changes of ``repo_dir`` (see the module docstring for every guard).

    ``identity`` defaults to ``("satoridev01", $PYSPECTOR_BOT_EMAIL or the GitHub noreply address)``;
    any other user name is refused.  ``expected_remote_sha`` is the lease: the sha the remote branch
    must currently have (``""`` = must not exist; ``None`` = the last known remote-tracking value).
    ``bench_dir`` is the private benchmark directory holding the A/B gate's decisions (default:
    ``<checkout>/corpus/regressions/satori``).
    Raises :class:`PublishRefused` for a failed guard and :class:`PublishError` when git itself fails
    after the guards (the error's ``result`` shows a local commit that was made but not pushed)."""
    clock = time.time() if now is None else now
    # 1 -----------------------------------------------------------------------------------------
    if local_only:
        raise PublishRefused("local-only", "publishing is disabled by --local-only")
    if no_evolve:
        raise PublishRefused("no-evolve", "publishing is disabled by --no-evolve")
    # 2 -----------------------------------------------------------------------------------------
    if branch != REQUIRED_BRANCH:
        raise PublishRefused("branch-not-allowed", "only %s may be published to" % REQUIRED_BRANCH)
    name, email = identity if identity is not None else (BOT_USER, os.environ.get(BOT_EMAIL_ENV, "").strip() or DEFAULT_BOT_EMAIL)
    if name != BOT_USER:
        raise PublishRefused("identity-not-allowed", "commits are made as %s only" % BOT_USER)
    if not re.match(r"^[^\s<>@]+@[^\s<>@]+$", email or ""):
        raise PublishRefused("identity-not-allowed", "the bot email is malformed")
    top = _toplevel(Path(repo_dir))
    current = _current_branch(top)
    if current != REQUIRED_BRANCH:
        raise PublishRefused("wrong-branch", "the checked-out branch is not %s" % REQUIRED_BRANCH)
    # 3 -----------------------------------------------------------------------------------------
    _check_remote(top, remote, allow_local_remote)
    # 4 -----------------------------------------------------------------------------------------
    status = _status_paths(top)
    if not status:
        raise PublishRefused("no-changes", "the working tree has no changes to publish")
    for code, rel in status:
        _validate_path(top, rel, code)
    paths = sorted({rel for _, rel in status})
    already_staged = set(filter(None, _git(top, "diff", "--cached", "--name-only", "-z").stdout.split("\0")))
    if not already_staged <= set(paths):
        raise PublishRefused("path-not-allowed", "the index holds paths outside the validated set")
    if os.path.isfile(str(top / MANIFEST_REL)):
        _validate_path(top, MANIFEST_REL, " M")
    # 5 -----------------------------------------------------------------------------------------
    recipes = _load_changed_recipes(top, paths)
    validated = _snapshot(top, paths)
    if not recipes:
        raise PublishRefused("no-recipes", "only the manifest changed; there is no recipe to attest")
    corpus_dir = top / CORPUS_PREFIX.rstrip("/")
    problems = corpus_mod.load_corpus(corpus_dir).validate()
    if problems:
        raise PublishRefused("corpus-invalid", "the working-tree corpus is inconsistent (%d problem file(s))" % len(problems))
    if attestation is None:
        raise PublishRefused("attestation-missing", "a promotion attestation is required")
    try:
        att = att_mod.load_attestation(attestation)
    except att_mod.AttestationError as exc:
        raise PublishRefused("attestation-invalid", str(exc))
    verification = att_mod.verify_attestation(
        att, recipes, require_signature, base_manifest_sha256=att_mod.manifest_digest(_head_manifest(top)), key=key,
        require_state=True)
    if not verification.ok:
        raise PublishRefused("attestation-invalid", ", ".join(verification.reasons[:12]))
    # 5b ----------------------------------------------------------------------------------------
    bench = Path(bench_dir) if bench_dir is not None else top / gate_mod.DEFAULT_BENCH_DIR
    try:
        gate = gate_mod.require_passing(corpus_dir, bench)
    except gate_mod.GateRefused as exc:
        raise PublishRefused(exc.code, exc.detail)
    # 6 -----------------------------------------------------------------------------------------
    tip = _remote_tip(top, remote, branch)
    expected = _expected_tip(top, remote, branch, expected_remote_sha)
    if tip != expected:
        raise PublishRefused("lease-mismatch", "the remote branch moved (expected %s, found %s)" % (expected[:12] or "none", tip[:12] or "none"))
    head = _git(top, "rev-parse", "HEAD").stdout.strip()
    if tip and _git(top, "merge-base", "--is-ancestor", tip, "HEAD", check=False).returncode != 0:
        raise PublishRefused("diverged", "the remote branch tip is not an ancestor of HEAD")

    # plan --------------------------------------------------------------------------------------
    manifest_text = (top / MANIFEST_REL).read_text(encoding="utf-8") if (top / MANIFEST_REL).is_file() else "{}"
    try:
        manifest_doc = json.loads(manifest_text)
    except ValueError:
        raise PublishRefused("corpus-invalid", "the manifest is not valid JSON")
    new_version = bump_patch(manifest_doc.get(CORPUS_VERSION_KEY) if isinstance(manifest_doc, dict) else None)
    final_paths = sorted(set(paths) | {MANIFEST_REL})
    ids_listed = sorted(str(r["id"]) for r in recipes)
    sha = str(att.get("artifact_sha256"))
    verb = "demote" if att.get("kind") == "demotion" else "promote"
    message = "recipes: %s %d recipe(s) [attestation %s]\n\nattestation-sha256: %s\nrecipes: %s\ncorpus-version: %s\n" % (
        verb, len(ids_listed), sha[:12], sha, " ".join(ids_listed), new_version)
    result = PublishResult(
        ok=True, dry_run=bool(dry_run), branch=branch, remote=remote, paths=final_paths,
        diff_stat=_diff_stat(top, status), commit_message=message, attestation_sha256=sha, recipe_ids=ids_listed,
        corpus_version=new_version, expected_remote_sha=expected, remote_tip=tip,
        lease={"branch": branch, "expected": expected, "argument": "--force-with-lease=%s:%s" % (branch, expected)},
        identity={"name": name, "email": email},
        gate={k: gate.get(k) for k in ("outcome", "corpus_sha256", "manifest_sha256", "decided_at")})
    if dry_run:
        return result

    # real run ----------------------------------------------------------------------------------
    lease = _Lease(top, lease_ttl_s, clock)
    lease.acquire()
    try:
        if _snapshot(top, paths) != validated or sorted({rel for _, rel in _status_paths(top)}) != paths:
            raise PublishRefused("tree-changed", "the working tree changed while publishing")
        manifest_doc[CORPUS_VERSION_KEY] = new_version
        corpus_mod._atomic_write(top / MANIFEST_REL, json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n")
        _git(top, "add", "--", *final_paths)
        staged = set(filter(None, _git(top, "diff", "--cached", "--name-only", "-z").stdout.split("\0")))
        if staged != set(final_paths):
            raise PublishRefused("path-not-allowed", "the index does not match the validated paths")
        hooks = os.devnull
        _git(top, "commit", "--no-verify", "--no-gpg-sign", "-m", message,
             config=("user.name=%s" % name, "user.email=%s" % email, "commit.gpgsign=false", "core.hooksPath=%s" % hooks))
        commit = _git(top, "rev-parse", "HEAD").stdout.strip()
        result.commit_sha = commit
        changed = set(filter(None, _git(top, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", commit).stdout.split("\0")))
        parent = _git(top, "rev-parse", "%s^" % commit, check=False).stdout.strip()
        if changed != set(final_paths) or parent != head:
            raise PublishError("commit-mismatch", "the new commit does not contain exactly the validated paths", result)
        push = _git(top, "push", "--no-verify", "--force-with-lease=%s:%s" % (branch, expected), remote,
                    "%s:refs/heads/%s" % (commit, branch), check=False,
                    config=("core.hooksPath=%s" % hooks,))
        if push.returncode != 0:
            raise PublishError("push-failed", "git push failed: %s" % push.stderr.strip()[:300], result)
        result.pushed = True
        return result
    finally:
        lease.release()
