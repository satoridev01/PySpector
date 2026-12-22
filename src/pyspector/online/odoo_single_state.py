"""Private state and corpus for one Odoo Apps artifact.

Each completed invocation gets a fresh attempt; an interrupted attempt keeps
its state for a replay.  The calling playbook supplies the ZIP separately.
"""
from __future__ import annotations

import os
import hashlib
import re
import secrets
import shutil
import tempfile
import time
from pathlib import Path

from pyspector.build_info import current_version
from pyspector.evolve.corpus import packaged_corpus_dir
from pyspector.online.odoo_apps import MAX_ARCHIVE_BYTES
from pyspector.online.state import InstanceLock, LockHeldError, atomic_write_json, read_json


_TOKEN = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$")


def default_root() -> Path:
    """User-private location, independent of the machine's checkout path."""
    data_home = os.environ.get("XDG_DATA_HOME")
    return (Path(data_home).expanduser() if data_home else Path.home() / ".local" / "share") / "pyspector" / "odoo-apps"


def build_key() -> str:
    package = Path(__file__).resolve().parent.parent
    try:
        recorded = (package / "BUILD").read_text(encoding="utf-8").strip()
    except OSError:
        recorded = ""
    value = recorded if re.fullmatch(r"[0-9a-f]{7,40}", recorded) else "version-" + current_version("dev")
    return re.sub(r"[^A-Za-z0-9._-]", "-", value)[:48]


def _locked(path: Path) -> InstanceLock:
    lock = InstanceLock(path)
    for _ in range(100):
        try:
            return lock.acquire()
        except LockHeldError:
            time.sleep(0.05)
    raise ValueError("another Odoo Apps invocation is choosing state for this module")


def archive_digest(path: Path) -> str:
    """Bind an attempt to the caller's bounded regular ZIP, without trusting its filename."""
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_ARCHIVE_BYTES:
        raise ValueError("the supplied Odoo ZIP is missing, a symlink or too large")
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def state_dir(listing, *, root: Path | None = None, allocate: bool = False, dry_run: bool = False,
              source_sha256: str | None = None) -> Path:
    """Read the current attempt or allocate a new one after a finished pass."""
    if source_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", source_sha256):
        raise ValueError("invalid Odoo ZIP digest")
    base = (Path(root) if root is not None else default_root()) / "state" / listing.series / listing.technical_name / build_key()
    pointer = base / "current.json"
    if dry_run:
        return base / "dry-run"
    if not allocate:
        current = read_json(pointer, {})
        token = current.get("token") if isinstance(current, dict) else None
        return base / "attempts" / token if isinstance(token, str) and _TOKEN.fullmatch(token) else base / "preview"

    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock = _locked(base / "selection.lock")
    try:
        current = read_json(pointer, {})
        token = current.get("token") if isinstance(current, dict) else None
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            token = None
        previous = base / "attempts" / token if token else None
        status = read_json(previous / "state.json", {}) if previous is not None else {}
        current_digest = current.get("sha256") if isinstance(current, dict) else None
        changed = source_sha256 is not None and current_digest != source_sha256
        if token is None or changed or (isinstance(status, dict) and status.get("status") in ("finished", "failed")):
            token = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(4)
            atomic_write_json(pointer, {"token": token, "sha256": source_sha256})
        return base / "attempts" / token
    finally:
        lock.release()


def corpus_dir(*, root: Path | None = None, create: bool = False) -> Path:
    """Seed a persistent writable corpus once, keeping packaged recipes intact."""
    base = Path(root) if root is not None else default_root()
    target = base / "corpus"
    if target.is_dir():
        if not (target / "manifest.json").is_file():
            raise ValueError("the persistent recipe corpus has no manifest")
        return target
    if not create:
        return target
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock = _locked(base / "corpus.lock")
    try:
        if target.is_dir():
            if not (target / "manifest.json").is_file():
                raise ValueError("the persistent recipe corpus has no manifest")
            return target
        source = packaged_corpus_dir()
        if not (source / "manifest.json").is_file():
            raise ValueError("the packaged recipe corpus has no manifest")
        with tempfile.TemporaryDirectory(prefix="odoo-corpus-", dir=base) as temporary:
            staged = Path(temporary) / "corpus"
            shutil.copytree(source, staged)
            staged.rename(target)
        return target
    finally:
        lock.release()


__all__ = ["archive_digest", "build_key", "corpus_dir", "default_root", "state_dir"]
