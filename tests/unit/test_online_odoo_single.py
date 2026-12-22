"""One Odoo Apps URL is one resumable online target with a supplied ZIP."""
from __future__ import annotations

import hashlib
import io
import json
import zipfile

import pytest
from click.testing import CliRunner

from pyspector.online import controller as ctl
from pyspector.online.cli import online_command
from pyspector.online.odoo_apps import AppsSourceError, acquire, parse_download_url
from pyspector.online.odoo_single_state import archive_digest, corpus_dir, state_dir
from pyspector.online.pipeline import OnlineOptions, OnlineOptionsError
from pyspector.online.queue import RepoQueue
from pyspector.online.resources import HostInfo


DIRECT = "https://apps.odoo.com/loempia/download/example_addon/20.0/example_addon.zip"
LISTING = "https://apps.odoo.com/apps/modules/20.0/example_addon"


def _zip() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("example_addon/__init__.py", "")
        archive.writestr("example_addon/__manifest__.py",
                         "{'name': 'Example', 'version': '20.0.1', 'author': 'security@example.test'}")
    return data.getvalue()


def test_direct_url_requires_one_supplied_zip_and_excludes_other_source_modes():
    with pytest.raises(OnlineOptionsError, match="needs --odoo-archive"):
        OnlineOptions(odoo_app_url=DIRECT).validate()
    with pytest.raises(OnlineOptionsError, match="conflicts"):
        OnlineOptions(odoo_app_url=DIRECT, odoo_archive="x", repos_file="repos.txt").validate()
    with pytest.raises(OnlineOptionsError, match="needs --odoo-app-url"):
        OnlineOptions(odoo_archive="x").validate()


def test_direct_url_dry_run_enqueues_exactly_one_pinned_artifact(tmp_path, monkeypatch):
    payload = _zip()
    supplied = tmp_path / "download.zip"
    supplied.write_bytes(payload)

    def supplied_acquire(listing, cache_root, *, archive_path=None):
        assert listing.url == LISTING
        assert archive_path == supplied

        def blocked(_url, _limit):
            raise AppsSourceError("HTTP 403", blocked=True)

        return acquire(listing, cache_root, archive_path=archive_path, fetch=blocked)

    monkeypatch.setattr(ctl, "acquire_odoo_app", supplied_acquire)
    options = OnlineOptions(state_dir=str(tmp_path / "state"), odoo_app_url=DIRECT,
                            odoo_archive=str(supplied), dry_run=True, skip_preflight=True,
                            no_evolve=True, ai_exploit=False, ai_fix=False, peer_review=False)
    summary = ctl.OnlineController(options, install_signals=False,
                                   host=HostInfo(cpus=4, memory_gib=8)).run()
    assert summary.status == "dry-run" and summary.counts["enqueued"] == 1
    with RepoQueue(tmp_path / "state" / "queue.sqlite") as queue:
        rows = queue.rows()
    assert len(rows) == 1
    assert rows[0].source_kind == "odoo_apps"
    assert rows[0].url == LISTING
    assert rows[0].revision == "sha256:" + hashlib.sha256(payload).hexdigest()


def test_archive_changed_after_state_selection_is_rejected(tmp_path, monkeypatch):
    supplied = tmp_path / "download.zip"
    supplied.write_bytes(_zip())

    def supplied_acquire(listing, cache_root, *, archive_path=None):
        def blocked(_url, _limit):
            raise AppsSourceError("HTTP 403", blocked=True)

        return acquire(listing, cache_root, archive_path=archive_path, fetch=blocked)

    monkeypatch.setattr(ctl, "acquire_odoo_app", supplied_acquire)
    options = OnlineOptions(state_dir=str(tmp_path / "state"), odoo_app_url=DIRECT,
                            odoo_archive=str(supplied), odoo_archive_sha256="0" * 64,
                            dry_run=True, skip_preflight=True, no_evolve=True,
                            ai_exploit=False, ai_fix=False, peer_review=False)
    with pytest.raises(OnlineOptionsError, match="changed"):
        ctl.OnlineController(options, install_signals=False,
                             host=HostInfo(cpus=4, memory_gib=8)).run()


def test_state_is_read_only_until_real_run_then_fresh_after_finished(tmp_path):
    listing = parse_download_url(DIRECT)
    preview = state_dir(listing, root=tmp_path)
    assert preview.name == "preview"
    assert not (tmp_path / "state").exists()
    first = state_dir(listing, root=tmp_path, allocate=True, source_sha256="a" * 64)
    assert first == state_dir(listing, root=tmp_path)
    first.mkdir(parents=True)
    (first / "state.json").write_text(json.dumps({"status": "stopped"}))
    assert state_dir(listing, root=tmp_path, allocate=True, source_sha256="a" * 64) == first
    second = state_dir(listing, root=tmp_path, allocate=True, source_sha256="b" * 64)
    assert second != first
    second.mkdir(parents=True)
    (second / "state.json").write_text(json.dumps({"status": "finished"}))
    third = state_dir(listing, root=tmp_path, allocate=True, source_sha256="b" * 64)
    assert third != second
    assert state_dir(listing, root=tmp_path, dry_run=True).name == "dry-run"


def test_archive_digest_rejects_symlinks_and_binds_file_bytes(tmp_path):
    archive = tmp_path / "module.zip"
    archive.write_bytes(_zip())
    assert archive_digest(archive) == hashlib.sha256(archive.read_bytes()).hexdigest()
    link = tmp_path / "link.zip"
    link.symlink_to(archive)
    with pytest.raises(ValueError, match="symlink"):
        archive_digest(link)


def test_persistent_corpus_is_seeded_once_without_changing_packaged_source(tmp_path, monkeypatch):
    from pyspector.online import odoo_single_state as state

    source = tmp_path / "source"
    source.mkdir()
    (source / "manifest.json").write_text("{}\n")
    monkeypatch.setattr(state, "packaged_corpus_dir", lambda: source)
    root = tmp_path / "private"
    target = corpus_dir(root=root)
    assert not target.exists()
    assert corpus_dir(root=root, create=True) == target
    (target / "manifest.json").write_text('{"learned": true}\n')
    assert corpus_dir(root=root, create=True) == target
    assert (source / "manifest.json").read_text() == "{}\n"


def test_cli_rejects_direct_url_without_zip_before_creating_private_state(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    result = CliRunner().invoke(online_command, ["--odoo-app-url", DIRECT])
    assert result.exit_code == 2
    assert "needs --odoo-archive" in result.output
    assert not (tmp_path / "pyspector" / "odoo-apps").exists()
    empty = CliRunner().invoke(online_command, ["--odoo-app-url", ""])
    assert empty.exit_code == 2 and "direct Odoo" in empty.output


def test_cli_dry_run_uses_one_private_preview_without_seeding_corpus(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "private"))
    supplied = tmp_path / "download.zip"
    supplied.write_bytes(_zip())

    def supplied_acquire(listing, cache_root, *, archive_path=None):
        def blocked(_url, _limit):
            raise AppsSourceError("HTTP 403", blocked=True)

        return acquire(listing, cache_root, archive_path=archive_path, fetch=blocked)

    monkeypatch.setattr(ctl, "acquire_odoo_app", supplied_acquire)
    result = CliRunner().invoke(online_command, ["--odoo-app-url", DIRECT,
                                                 "--odoo-archive", str(supplied),
                                                 "--dry-run", "--skip-preflight", "--no-evolve", "--json"])
    assert result.exit_code == 0, result.output
    summary = json.loads(result.stdout)
    assert summary["counts"]["enqueued"] == 1
    assert summary["state_dir"].endswith("/dry-run")
    assert not (tmp_path / "private" / "pyspector" / "odoo-apps" / "corpus").exists()
