"""Copy / restore project trees for the proof sandwich.

Invariants
    * The user's tree is **never modified**: proofs run on copies produced here and are deleted in
      ``finally`` (:class:`TreeCopy` is a context manager).
    * Not copied: VCS metadata (``.git``/``.hg``/``.svn``), virtualenvs (any directory containing
      ``pyvenv.cfg`` plus ``.venv``/``venv``), ``__pycache__``/``*.pyc``, tool caches and
      ``node_modules``.  Everything else - including ``.env`` files a test-suite may need - is copied
      faithfully (this is a *fidelity* copy for the project's own tests, not the scrubbed sandbox copy of
      ``verify.sandbox.copytree``; run the result only inside the isolation boundary).
    * File modes (executable bits) and mtimes are preserved.
    * Symlink safe: symlinks are never followed; one whose target resolves *inside* the source root is
      recreated with a relative target, any other (absolute, escaping, dangling) is skipped and
      recorded, so a copy can never reach host files through a link.
    * The copy is bounded (``max_mb``/``max_files``); exceeding either raises :class:`TreeCopyError`.
    * ``exclude`` names project-relative paths left out as well: what the application's adapter leaves out of its
      sandbox copies (an Odoo tree's translation catalogs, 900 of its 1,227 MB), which the replay of an exploit on
      the copy would leave out again.

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple, Union

IGNORE_DIRS = frozenset({
    ".git", ".hg", ".svn", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".nox",
    "node_modules", ".eggs", ".venv", "venv",
})
IGNORE_SUFFIXES = (".pyc", ".pyo")


class TreeCopyError(Exception):
    """The copy could not be made (limits exceeded, unreadable root...)."""


@dataclass
class CopyStats:
    files: int = 0
    dirs: int = 0
    symlinks: int = 0
    total_bytes: int = 0
    skipped: List[Tuple[str, str]] = field(default_factory=list)   # (relative path, reason)


def _is_venv(path: str) -> bool:
    return os.path.isfile(os.path.join(path, "pyvenv.cfg"))


def _inside(child: str, root: str) -> bool:
    child = os.path.realpath(child)
    return child == root or child.startswith(root + os.sep)


def _excluded(exclude: Iterable[str]) -> frozenset:
    """``exclude`` as project-relative POSIX paths (``.``, empty and absolute or escaping ones are ignored)."""
    kept = set()
    for path in exclude or ():
        rel = str(path).replace(os.sep, "/").strip("/")
        if rel and rel != "." and ".." not in rel.split("/"):
            kept.add(rel)
    return frozenset(kept)


def copy_tree(src: Union[str, Path], dst: Union[str, Path], *, max_mb: float = 500,
              max_files: int = 200_000, exclude: Iterable[str] = ()) -> CopyStats:
    """Copy ``src`` into the (new or empty) directory ``dst`` honouring the module invariants; the paths in
    ``exclude`` (project-relative) are left out."""
    src_root = os.path.realpath(os.fspath(src))
    dst_path = os.path.abspath(os.fspath(dst))
    if not os.path.isdir(src_root):
        raise TreeCopyError("not a directory: %s" % src)
    if os.path.lexists(dst_path) and os.listdir(dst_path):
        raise TreeCopyError("destination is not empty: %s" % dst)
    os.makedirs(dst_path, exist_ok=True)
    dst_real = os.path.realpath(dst_path)
    stats = CopyStats()
    excluded = _excluded(exclude)
    limit = int(max_mb * 1024 * 1024)
    for dirpath, dirnames, filenames in os.walk(src_root, topdown=True, followlinks=False):
        rel_dir = os.path.relpath(dirpath, src_root)
        rel_dir = "" if rel_dir == "." else rel_dir
        kept: List[str] = []
        for name in sorted(dirnames):
            full = os.path.join(dirpath, name)
            rel = os.path.join(rel_dir, name) if rel_dir else name
            rel_posix = rel.replace(os.sep, "/")
            if os.path.islink(full):
                _link(src_root, dst_path, full, rel, rel_posix, stats)
                continue
            if name in IGNORE_DIRS or _is_venv(full):
                stats.skipped.append((rel_posix, "ignored-directory"))
                continue
            if rel_posix in excluded:
                stats.skipped.append((rel_posix, "excluded"))
                continue
            if os.path.realpath(full) == dst_real or dst_real.startswith(os.path.realpath(full) + os.sep):
                stats.skipped.append((rel_posix, "destination"))
                continue
            kept.append(name)
            os.makedirs(os.path.join(dst_path, rel), exist_ok=True)
            stats.dirs += 1
        dirnames[:] = kept
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.join(rel_dir, name) if rel_dir else name
            rel_posix = rel.replace(os.sep, "/")
            if name.endswith(IGNORE_SUFFIXES):
                continue
            if rel_posix in excluded:
                stats.skipped.append((rel_posix, "excluded"))
                continue
            if os.path.islink(full):
                _link(src_root, dst_path, full, rel, rel_posix, stats)
                continue
            try:
                st = os.lstat(full)
            except OSError as exc:
                stats.skipped.append((rel_posix, "unreadable: %s" % exc.__class__.__name__))
                continue
            if not stat.S_ISREG(st.st_mode):
                stats.skipped.append((rel_posix, "special-file"))
                continue
            if stats.total_bytes + st.st_size > limit:
                raise TreeCopyError("project exceeds the %s MB copy limit" % max_mb)
            if stats.files >= max_files:
                raise TreeCopyError("project exceeds the %d file copy limit" % max_files)
            target = os.path.join(dst_path, rel)
            try:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                shutil.copy2(full, target, follow_symlinks=False)
                os.chmod(target, stat.S_IMODE(st.st_mode) | stat.S_IRUSR | stat.S_IWUSR)
            except OSError as exc:
                stats.skipped.append((rel_posix, "unreadable: %s" % exc.__class__.__name__))
                continue
            stats.files += 1
            stats.total_bytes += st.st_size
    return stats


def _link(src_root: str, dst_path: str, full: str, rel: str, rel_posix: str, stats: CopyStats) -> None:
    try:
        target_real = os.path.realpath(full)
    except OSError:
        stats.skipped.append((rel_posix, "symlink-unresolvable"))
        return
    if not _inside(target_real, src_root) or not os.path.exists(target_real):
        stats.skipped.append((rel_posix, "symlink-outside-or-dangling"))
        return
    parts = os.path.relpath(target_real, src_root).split(os.sep)
    if any(p in IGNORE_DIRS for p in parts) or any(p.endswith(IGNORE_SUFFIXES) for p in parts[-1:]):
        stats.skipped.append((rel_posix, "symlink-to-ignored"))
        return
    link_path = os.path.join(dst_path, rel)
    rel_target = os.path.relpath(os.path.join(dst_path, os.path.relpath(target_real, src_root)),
                                 os.path.dirname(link_path))
    try:
        os.makedirs(os.path.dirname(link_path), exist_ok=True)
        os.symlink(rel_target, link_path)
    except (OSError, NotImplementedError):
        stats.skipped.append((rel_posix, "symlink-unsupported"))
        return
    stats.symlinks += 1


def remove_tree(path: Union[str, Path]) -> None:
    """``rmtree`` that also removes read-only files and never raises."""
    def _onerror(func: object, p: str, _exc: object) -> None:
        try:
            os.chmod(p, stat.S_IRWXU)
            func(p)  # type: ignore[operator]
        except Exception:
            pass

    shutil.rmtree(os.fspath(path), onerror=_onerror)


class TreeCopy:
    """``with TreeCopy(project) as tc: tc.path`` - a private copy removed on exit."""

    def __init__(self, src: Union[str, Path], *, parent: Optional[Union[str, Path]] = None,
                 prefix: str = "pyspector-fix-", max_mb: float = 500, exclude: Iterable[str] = ()) -> None:
        self.src = Path(src)
        self._parent = os.fspath(parent) if parent is not None else None
        self._prefix = prefix
        self._max_mb = max_mb
        self._exclude = tuple(exclude or ())
        self._holder: Optional[str] = None
        self.path: Path = Path()
        self.stats = CopyStats()

    def __enter__(self) -> "TreeCopy":
        self._holder = tempfile.mkdtemp(prefix=self._prefix, dir=self._parent)
        self.path = Path(self._holder) / "tree"
        try:
            self.stats = copy_tree(self.src, self.path, max_mb=self._max_mb, exclude=self._exclude)
        except BaseException:
            self.cleanup()
            raise
        return self

    def cleanup(self) -> None:
        if self._holder:
            remove_tree(self._holder)
            self._holder = None

    def __exit__(self, *exc: object) -> None:
        self.cleanup()


# --------------------------------------------------------------------------------------------
# snapshots (restore step of the sandwich)
# --------------------------------------------------------------------------------------------

def _safe(root: Path, rel: str) -> Path:
    path = Path(os.path.realpath(str(root / rel)))
    base = Path(os.path.realpath(str(root)))
    try:
        path.relative_to(base)
    except ValueError:
        raise TreeCopyError("path escapes the tree: %s" % rel)
    return path


def snapshot_files(root: Union[str, Path], rels: Iterable[str]) -> Dict[str, Optional[bytes]]:
    """Bytes of each relative file (``None`` when it does not exist)."""
    base = Path(root)
    out: Dict[str, Optional[bytes]] = {}
    for rel in rels:
        p = _safe(base, rel)
        out[rel] = p.read_bytes() if p.is_file() else None
    return out


def write_file_atomic(path: Path, data: bytes) -> None:
    """Replace ``path`` with ``data`` via a temp file (breaks hard links; keeps the mode)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
    fd, tmp = tempfile.mkstemp(prefix=".pyspector-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, str(path))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def restore_files(root: Union[str, Path], snapshot: Dict[str, Optional[bytes]]) -> None:
    """Write a :func:`snapshot_files` result back (deleting files that did not exist)."""
    base = Path(root)
    for rel, data in snapshot.items():
        p = _safe(base, rel)
        if data is None:
            if p.exists():
                p.unlink()
        else:
            write_file_atomic(p, data)


def file_digests(root: Union[str, Path], rels: Iterable[str]) -> Dict[str, Optional[str]]:
    """sha256 hex of each relative file (``None`` when missing)."""
    return {rel: (hashlib.sha256(data).hexdigest() if data is not None else None)
            for rel, data in snapshot_files(root, rels).items()}
