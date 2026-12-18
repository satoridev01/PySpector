"""Scrubbed copy of a project tree for sandboxed execution.

The sandbox never runs against the user's working tree: it runs against a copy produced by
:func:`safe_copy_project`, which leaves behind everything that must not enter an untrusted run.

Invariants
----------
* Never copied: VCS metadata (``.git``/``.hg``/``.svn``), ``node_modules``, ``__pycache__``,
  virtualenvs (any directory containing ``pyvenv.cfg``), ``.env``/``.env.*`` (except
  ``*.example``/``.sample``/``.template``/``.dist``), private keys and certificates (``*.pem``,
  ``*.key``, ``id_rsa*``...), package-manager credentials (``.npmrc``/``.pypirc``/``.netrc``),
  ``credentials*`` data files (source files such as ``credentials.py`` are kept), service-account
  files and cloud credential directories (``.aws``, ``.azure``, ``.ssh``, ``.kube``, ``.docker``...).
* A symlink is reproduced (with a relative target) only when its target resolves *inside* the source
  root and is not itself a skipped path; any other symlink is skipped and recorded, so the copy can
  never point at host files.
* The copy is bounded by ``max_mb`` (and ``max_files``); exceeding either raises
  ``StartError('copy-failed')`` and leaves nothing for the caller to clean up except ``dst``.
* With ``include`` (project-relative paths, or patterns of files with ``*``), only those files and directories are
  copied (the app runs from them, ``AppModel.copy_paths``); the rules above apply inside them unchanged.
* With ``exclude`` (project-relative directories), those directories are not copied even inside an included path
  (the app never reads them, ``AppModel.copy_exclude``).

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import fnmatch
import os
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence, Set, Tuple, Union

from pyspector.verify.sandbox.base import StartError

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".tox", ".nox", ".aws", ".azure", ".gcloud", ".ssh", ".gnupg", ".kube", ".docker", ".terraform",
    ".idea", ".vscode",
})
#: Directory chains (relative POSIX paths) that are skipped as a unit.
SKIP_DIR_PATHS = frozenset({".config/gcloud", ".config/gh", ".config/doctl"})
SECRET_FILE_NAMES = frozenset({
    ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".htpasswd", ".dockercfg", ".pgpass",
    ".boto", "terraform.tfstate", "terraform.tfvars", "secrets.yml", "secrets.yaml", "secrets.json",
    ".envrc", "secrets.toml", "secret.toml", "secrets.ini", "secrets.cfg", ".vault-token", "kubeconfig",
    ".kube-config", ".s3cfg", ".dockerconfigjson", "credentials", ".git-credential",
})
SECRET_FILE_GLOBS = (
    "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.keytab", "*.ppk",
    "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*", "service-account*.json", "service_account*.json",
    "*-credentials.json", "*_credentials.json", "*.secret", "*.secrets", "*.kdbx",
    "*secret*.toml", "*secrets*.json", "*secret*.yaml", "*secret*.yml", "kubeconfig*", "*.tfvars",
)
_ENV_ALLOWED_SUFFIXES = (".example", ".sample", ".template", ".dist", ".tpl")
_CREDENTIAL_SOURCE_SUFFIXES = (".py", ".pyi", ".pyc", ".md", ".rst", ".html", ".js", ".ts", ".txt", ".tpl")


@dataclass
class CopyManifest:
    files: List[str] = field(default_factory=list)                       # POSIX relative paths
    skipped: List[Tuple[str, str]] = field(default_factory=list)         # (relative path, reason)
    symlinks: List[str] = field(default_factory=list)                    # symlinks that were reproduced
    total_bytes: int = 0

    def skipped_reasons(self) -> List[str]:
        return sorted({reason for _, reason in self.skipped})

    def was_skipped(self, rel: str) -> bool:
        return any(p == rel or p.startswith(rel.rstrip("/") + "/") for p, _ in self.skipped)


def _file_skip_reason(name: str) -> Optional[str]:
    lower = name.lower()
    if lower == ".env" or lower.startswith(".env."):
        return None if lower.endswith(_ENV_ALLOWED_SUFFIXES) else "env-file"
    if lower.endswith(".env") and lower not in (".env",):
        # e.g. "production.env" / "local.env"
        return "env-file"
    if lower in SECRET_FILE_NAMES:
        return "secret-file"
    for pattern in SECRET_FILE_GLOBS:
        if fnmatch.fnmatch(lower, pattern):
            return "secret-file"
    if lower.startswith("credentials") and not lower.endswith(_CREDENTIAL_SOURCE_SUFFIXES):
        return "credentials-file"
    return None


def _dir_skip_reason(dirpath: str, rel_posix: str, name: str) -> Optional[str]:
    if name in SKIP_DIRS:
        return "excluded-dir"
    if rel_posix in SKIP_DIR_PATHS or any(rel_posix.endswith("/" + p) for p in SKIP_DIR_PATHS):
        return "credential-dir"
    if os.path.isfile(os.path.join(dirpath, "pyvenv.cfg")):
        return "virtualenv"
    return None


def _path_skip_reason(src_root: str, rel_posix: str, is_dir: bool) -> Optional[str]:
    """Skip reason for an arbitrary relative path (used to vet symlink *targets*)."""
    parts = rel_posix.split("/")
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        sub = "/".join(parts[: i + 1])
        if not last or is_dir:
            reason = _dir_skip_reason(os.path.join(src_root, *parts[: i + 1]), sub, part)
            if reason:
                return reason
        if last and not is_dir:
            reason = _file_skip_reason(part)
            if reason:
                return reason
    return None


def _included(rel: str, include: Optional[Sequence[str]], is_dir: bool) -> bool:
    """Whether ``rel`` is copied when only ``include`` is: one of those paths, inside one, or (a directory) on the
    way to one.  An entry with ``*`` is a pattern of files (``addons/*.py``, where ``*`` crosses directories): a file
    it matches is copied, and every directory below its fixed head is on the way to it."""
    if not include:
        return True
    for path in include:
        if "*" in path:
            prefix = path.split("*", 1)[0]
            head = prefix.rsplit("/", 1)[0] if "/" in prefix else ""     # the directories before the wildcard
            if is_dir:
                if not head or rel == head or rel.startswith(head + "/") or head.startswith(rel + "/"):
                    return True
            elif fnmatch.fnmatchcase(rel, path):
                return True
            continue
        if rel == path or rel.startswith(path + "/"):
            return True
        if is_dir and path.startswith(rel + "/"):
            return True
    return False


def safe_copy_project(
    src: Union[str, Path],
    dst: Union[str, Path],
    *,
    max_mb: float = 200,
    max_files: int = 100_000,
    include: Optional[Sequence[str]] = None,
    exclude: Optional[Sequence[str]] = None,
) -> CopyManifest:
    """Copy ``src`` to ``dst`` (created) honouring the invariants in the module docstring."""
    include = [p.strip("/") for p in (include or []) if p and p.strip("/") not in ("", ".")] or None
    excluded = {p.strip("/") for p in (exclude or []) if p and p.strip("/") not in ("", ".")}
    src_root = os.path.realpath(os.fspath(src))
    dst_path = os.path.abspath(os.fspath(dst))
    if not os.path.isdir(src_root):
        raise StartError("copy-failed", "project root is not a directory: %s" % src)
    if os.path.lexists(dst_path) and os.listdir(dst_path):
        raise StartError("copy-failed", "destination is not empty: %s" % dst)
    os.makedirs(dst_path, exist_ok=True)
    dst_real = os.path.realpath(dst_path)
    limit = int(max_mb * 1024 * 1024)
    manifest = CopyManifest()
    skipped_dirs: Set[str] = set()

    def over_budget(extra: int) -> None:
        if manifest.total_bytes + extra > limit:
            raise StartError("copy-failed", "project exceeds the %s MB copy limit" % max_mb)
        if len(manifest.files) >= max_files:
            raise StartError("copy-failed", "project exceeds the %d file copy limit" % max_files)

    try:
        for dirpath, dirnames, filenames in os.walk(src_root, topdown=True, followlinks=False):
            rel_dir = os.path.relpath(dirpath, src_root)
            rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")
            kept: List[str] = []
            for name in sorted(dirnames):
                rel = (rel_dir + "/" + name) if rel_dir else name
                full = os.path.join(dirpath, name)
                if os.path.islink(full):
                    _handle_symlink(src_root, dst_path, full, rel, manifest)
                    continue
                if os.path.realpath(full) == dst_real or os.path.realpath(full).startswith(dst_real + os.sep):
                    manifest.skipped.append((rel, "destination"))
                    continue
                reason = _dir_skip_reason(full, rel, name)
                if reason:
                    manifest.skipped.append((rel, reason))
                    skipped_dirs.add(rel)
                    continue
                if not _included(rel, include, True) or rel in excluded:
                    continue
                kept.append(name)
                if not dst_real.startswith(os.path.realpath(full) + os.sep):  # never mirror dst's own ancestors
                    os.makedirs(os.path.join(dst_path, *rel.split("/")), exist_ok=True)
            dirnames[:] = kept
            for name in sorted(filenames):
                rel = (rel_dir + "/" + name) if rel_dir else name
                full = os.path.join(dirpath, name)
                if not _included(rel, include, False):
                    continue
                if os.path.islink(full):
                    _handle_symlink(src_root, dst_path, full, rel, manifest)
                    continue
                reason = _file_skip_reason(name)
                if reason:
                    manifest.skipped.append((rel, reason))
                    continue
                try:
                    st = os.lstat(full)
                except OSError as exc:
                    manifest.skipped.append((rel, "unreadable: %s" % exc.__class__.__name__))
                    continue
                if not stat.S_ISREG(st.st_mode):
                    manifest.skipped.append((rel, "special-file"))
                    continue
                over_budget(st.st_size)
                target = os.path.join(dst_path, *rel.split("/"))
                os.makedirs(os.path.dirname(target), exist_ok=True)
                try:
                    shutil.copyfile(full, target)
                    mode = stat.S_IMODE(st.st_mode)
                    os.chmod(target, mode | stat.S_IRUSR | stat.S_IWUSR)
                except OSError as exc:
                    manifest.skipped.append((rel, "unreadable: %s" % exc.__class__.__name__))
                    continue
                manifest.files.append(rel)
                manifest.total_bytes += st.st_size
    except OSError as exc:
        raise StartError("copy-failed", "%s: %s" % (exc.__class__.__name__, exc))
    manifest.files.sort()
    return manifest


def _handle_symlink(src_root: str, dst_path: str, full: str, rel: str, manifest: CopyManifest) -> None:
    try:
        target_real = os.path.realpath(full)
    except OSError:
        manifest.skipped.append((rel, "symlink-unresolvable"))
        return
    inside = target_real == src_root or target_real.startswith(src_root + os.sep)
    if not inside:
        manifest.skipped.append((rel, "symlink-outside-root"))
        return
    if not os.path.lexists(target_real):
        manifest.skipped.append((rel, "symlink-broken"))
        return
    target_rel = os.path.relpath(target_real, src_root).replace(os.sep, "/")
    if target_rel != ".":
        reason = _path_skip_reason(src_root, target_rel, os.path.isdir(target_real))
        if reason:
            manifest.skipped.append((rel, "symlink-to-skipped (%s)" % reason))
            return
    link_path = os.path.join(dst_path, *rel.split("/"))
    os.makedirs(os.path.dirname(link_path), exist_ok=True)
    relative_target = os.path.relpath(os.path.join(dst_path, *(target_rel.split("/") if target_rel != "." else [])),
                                      os.path.dirname(link_path))
    try:
        os.symlink(relative_target, link_path)
    except (OSError, NotImplementedError, AttributeError) as exc:
        manifest.skipped.append((rel, "symlink-unsupported: %s" % exc.__class__.__name__))
        return
    manifest.symlinks.append(rel)
