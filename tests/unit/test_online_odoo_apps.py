"""Odoo Apps artifact intake: identity, safe extraction, and queue resumption."""
import hashlib
import io
import json
import sqlite3
import stat
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from pyspector.online.odoo_apps import (AppsSourceError, acquire, artifact_contacts, materialize,
                                         materialize_archive, parse_download_url, parse_listing_url)
from pyspector.online.pipeline import OnlineOptions
from pyspector.online.pipeline import repository_facts
from pyspector.online.pipeline import process_repo
from pyspector.online.pipeline import _odoo_target_issue
from pyspector.online.queue import RepoQueue
from pyspector.online.resources import HostInfo
from pyspector.online.report import RepoResult, read_repo_result, write_repo_result
from pyspector.online.state import RunDir
from test_online_pipeline import make_ctx, row


URL = "https://apps.odoo.com/apps/modules/20.0/example_addon"
DIRECT_URL = "https://apps.odoo.com/loempia/download/example_addon/20.0/example_addon.zip"


def archive(files=None, *, mode=None):
    data = io.BytesIO()
    contents = files or {
        "package/example_addon/__init__.py": b"",
        "package/example_addon/__manifest__.py":
            b"{'name': 'Example', 'version': '20.0.1.0', 'author': 'Seller <security@seller.test>'}",
        "package/example_addon/controllers/main.py": b"x = 1\n",
    }
    with zipfile.ZipFile(data, "w", compression=zipfile.ZIP_DEFLATED) as target:
        for name, body in contents.items():
            if mode is None:
                target.writestr(name, body)
            else:
                member = zipfile.ZipInfo(name)
                member.external_attr = mode << 16
                target.writestr(member, body)
    return data.getvalue()


def fake_fetch(payload):
    page = (b'<span itemprop="author"><span itemprop="name">Example Seller</span></span>'
            b'<a class="js_apps_download" href="/loempia/download/example_addon.zip">Download</a>'
            b'<a href="mailto:security@publisher.test">Contact</a>')

    def fetch(url, limit):
        return page if url == URL else payload

    return fetch


def test_listing_rejects_other_hosts_versions_and_url_params():
    assert parse_listing_url(URL + "/").url == URL
    for value in ("http://apps.odoo.com/apps/modules/20.0/example_addon",
                  "https://apps.odoo.com.evil.test/apps/modules/20.0/example_addon",
                  "https://apps.odoo.com/apps/modules/18.0/example_addon",
                  URL + "?redirect=evil", URL + "/../other"):
        with pytest.raises(AppsSourceError):
            parse_listing_url(value)


def test_direct_zip_url_maps_to_listing_and_rejects_other_sources():
    assert parse_download_url(DIRECT_URL) == parse_listing_url(URL)
    for value in ("http://apps.odoo.com/loempia/download/example_addon/20.0/example_addon.zip",
                  "https://apps.odoo.com.evil.test/loempia/download/example_addon/20.0/example_addon.zip",
                  "https://apps.odoo.com:444/loempia/download/example_addon/20.0/example_addon.zip",
                  "https://apps.odoo.com/loempia/download/example_addon/18.0/example_addon.zip",
                  "https://apps.odoo.com/loempia/download/example_addon/20.0/other_addon.zip",
                  DIRECT_URL + "?next=https://evil.test", DIRECT_URL + "#fragment"):
        with pytest.raises(AppsSourceError):
            parse_download_url(value)


def test_direct_zip_identity_accepts_a_local_archive_when_listing_page_is_blocked(tmp_path):
    payload = archive()
    local_zip = tmp_path / "download.zip"
    local_zip.write_bytes(payload)
    calls = []

    def fetch(url, limit):
        calls.append((url, limit))
        if url == URL:
            raise AppsSourceError("HTTP 403", blocked=True)
        pytest.fail("PySpector must use the local ZIP, not fetch a direct URL")

    listing = parse_download_url(DIRECT_URL)
    artifact = acquire(listing, tmp_path / "cache", archive_path=local_zip, fetch=fetch)
    assert calls == [(URL, 3 * 1024 * 1024)]
    assert artifact.sha256 == hashlib.sha256(payload).hexdigest()
    assert artifact.archive.read_bytes() == payload
    assert artifact.listing.url == URL
    dest = tmp_path / "scan"
    materialize(listing, artifact.sha256, tmp_path / "cache", dest)
    assert artifact_contacts(dest).reachable
    assert json.loads((dest / ".pyspector-odoo-source.json").read_text())["listing_url"] == URL


def test_local_archive_must_match_direct_zip_identity(tmp_path):
    wrong_module = tmp_path / "wrong-module.zip"
    wrong_module.write_bytes(archive({
        "other_addon/__init__.py": b"",
        "other_addon/__manifest__.py": b"{'version': '20.0.1'}",
    }))
    listing = parse_download_url(DIRECT_URL)
    with pytest.raises(AppsSourceError, match="exactly one addon"):
        acquire(listing, tmp_path / "cache", archive_path=wrong_module,
                fetch=lambda *_: b"")
    missing_init = tmp_path / "missing-init.zip"
    missing_init.write_bytes(archive({
        "example_addon/__manifest__.py": b"{'version': '20.0.1'}",
        "example_addon/views/form.xml": b"<odoo/>",
    }))
    with pytest.raises(AppsSourceError, match="missing __init__.py"):
        acquire(listing, tmp_path / "cache", archive_path=missing_init,
                fetch=lambda *_: b"")
    wrong_series = tmp_path / "wrong-series.zip"
    wrong_series.write_bytes(archive({
        "example_addon/__init__.py": b"",
        "example_addon/__manifest__.py": b"{'version': '19.0.1'}",
    }))
    with pytest.raises(AppsSourceError, match="series"):
        acquire(listing, tmp_path / "cache", archive_path=wrong_series,
                fetch=lambda *_: b"")
    symlink = tmp_path / "linked.zip"
    symlink.symlink_to(wrong_module)
    with pytest.raises(AppsSourceError, match="regular file"):
        acquire(listing, tmp_path / "cache", archive_path=symlink,
                fetch=lambda *_: pytest.fail("symlink must be rejected before network access"))


def test_direct_download_is_pinned_and_materialized_with_private_provenance(tmp_path):
    payload = archive()
    listing = parse_listing_url(URL)
    artifact = acquire(listing, tmp_path / "cache", fetch=fake_fetch(payload))
    assert artifact.sha256 == hashlib.sha256(payload).hexdigest()
    assert artifact.archive.read_bytes() == payload
    assert artifact.publisher_id.startswith("apps-author:")
    dest = tmp_path / "scan"
    materialize(listing, artifact.sha256, tmp_path / "cache", dest)
    info = json.loads((dest / ".pyspector-odoo-source.json").read_text())
    assert info["series"] == "20.0" and info["technical_name"] == "example_addon"
    assert info["sha256"] == artifact.sha256 and info["publisher_id"] == artifact.publisher_id
    assert info["contact_emails"] == ["security@publisher.test"]
    assert (dest / "example_addon" / "controllers" / "main.py").is_file()
    assert artifact_contacts(dest).reachable
    assert {item["email"] for item in artifact_contacts(dest).email_dicts()} == {
        "security@seller.test", "security@publisher.test"}


def test_authorized_zip_works_when_listing_network_is_unavailable(tmp_path):
    supplied = tmp_path / "supplied" / "20.0"
    supplied.mkdir(parents=True)
    (supplied / "example_addon.zip").write_bytes(archive())

    def offline(_url, _limit):
        raise AppsSourceError("offline")

    item = acquire(parse_listing_url(URL), tmp_path / "cache", archive_dir=tmp_path / "supplied", fetch=offline)
    assert item.publisher_id.startswith("apps-author:")
    dest = tmp_path / "case"
    assert materialize_archive(item.archive, URL, dest) == item.sha256
    assert (dest / "example_addon" / "__manifest__.py").is_file()
    scan = tmp_path / "scan"
    materialize(item.listing, item.sha256, tmp_path / "cache", scan)
    assert json.loads((scan / ".pyspector-odoo-source.json").read_text())["publisher_id"] == item.publisher_id


def test_missing_listing_uses_only_target_addon_author(tmp_path):
    files = {
        "bundle/example_addon/__init__.py": b"",
        "bundle/example_addon/__manifest__.py":
            b"{'name': 'Target', 'version': '20.0.1', 'author': '  Example  Seller  '}",
        "bundle/dependency_addon/__init__.py": b"",
        "bundle/dependency_addon/__manifest__.py":
            b"{'name': 'Dependency', 'version': '20.0.1', 'author': 'Another Seller'}",
    }
    supplied = tmp_path / "supplied" / "20.0"
    supplied.mkdir(parents=True)
    (supplied / "example_addon.zip").write_bytes(archive(files))

    def offline(_url, _limit):
        raise AppsSourceError("offline")

    item = acquire(parse_listing_url(URL), tmp_path / "cache", archive_dir=supplied.parent, fetch=offline)
    expected = hashlib.sha256("example seller".encode()).hexdigest()[:24]
    assert item.publisher_id == "apps-author:" + expected


def test_missing_listing_and_manifest_author_keeps_publisher_unknown(tmp_path):
    supplied = tmp_path / "supplied" / "20.0"
    supplied.mkdir(parents=True)
    (supplied / "example_addon.zip").write_bytes(archive({
        "example_addon/__init__.py": b"",
        "example_addon/__manifest__.py": b"{'version': '20.0.1'}",
    }))

    def offline(_url, _limit):
        raise AppsSourceError("offline")

    item = acquire(parse_listing_url(URL), tmp_path / "cache", archive_dir=supplied.parent, fetch=offline)
    assert item.publisher_id == ""


@pytest.mark.parametrize("files, mode", [
    ({"../escape.py": b"x", "example_addon/__manifest__.py": b"{}"}, None),
    ({"example_addon/__manifest__.py": b"{}"}, stat.S_IFLNK | 0o777),
    ({"example_addon/__init__.py": b"", "example_addon/__manifest__.py": b"{'version': '19.0.1'}"}, None),
])
def test_unsafe_or_wrong_series_archive_never_materializes(tmp_path, files, mode):
    supplied = tmp_path / "supplied" / "20.0"
    supplied.mkdir(parents=True)
    (supplied / "example_addon.zip").write_bytes(archive(files, mode=mode))
    with pytest.raises(AppsSourceError):
        acquire(parse_listing_url(URL), tmp_path / "cache", archive_dir=tmp_path / "supplied",
                fetch=lambda _u, _l: b'<a class="js_apps_download" href="#">Download</a>')


def test_queue_migrates_old_schema_and_persists_artifact_kind(tmp_path):
    path = tmp_path / "queue.sqlite"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE repos (id INTEGER PRIMARY KEY, full_name TEXT NOT NULL, url TEXT NOT NULL DEFAULT '', "
               "revision TEXT NOT NULL DEFAULT '', resolved_revision TEXT, language TEXT, stars INTEGER, "
               "size_kb INTEGER, pushed_at TEXT, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL "
               "DEFAULT 0, lease_owner TEXT, lease_until REAL, next_attempt_at REAL NOT NULL DEFAULT 0, "
               "last_error TEXT, result_path TEXT, shape_hint TEXT, created_at REAL NOT NULL, "
               "updated_at REAL NOT NULL, UNIQUE(full_name, revision))")
    db.commit()
    db.close()
    queue = RepoQueue(path)
    try:
        candidate = {"full_name": "odoo-apps-20/example_addon", "url": URL,
                     "revision": "sha256:" + "a" * 64, "source_kind": "odoo_apps"}
        assert queue.enqueue(candidate)
        row = queue.find(candidate["full_name"], candidate["revision"])
        assert row is not None and row.source_kind == "odoo_apps"
        assert not queue.enqueue(candidate)
    finally:
        queue.close()


def test_online_dry_run_enqueues_the_pinned_marketplace_artifact(tmp_path, monkeypatch):
    from pyspector.online import controller as ctl

    urls = tmp_path / "apps.txt"
    urls.write_text(URL + "\n")
    supplied = tmp_path / "supplied" / "20.0"
    supplied.mkdir(parents=True)
    payload = archive()
    (supplied / "example_addon.zip").write_bytes(payload)
    original = acquire
    monkeypatch.setattr(ctl, "acquire_odoo_app",
                        lambda listing, cache_root, archive_dir=None: original(
                            listing, cache_root, archive_dir=archive_dir, fetch=fake_fetch(payload)))
    options = OnlineOptions(state_dir=str(tmp_path / "state"), odoo_apps_file=str(urls),
                            odoo_archive_dir=str(supplied.parent), dry_run=True, skip_preflight=True,
                            no_evolve=True, ai_exploit=False, ai_fix=False, peer_review=False)
    summary = ctl.OnlineController(options, install_signals=False,
                                   host=HostInfo(cpus=4, memory_gib=8)).run()
    assert summary.status == "dry-run" and summary.counts["enqueued"] == 1
    with RepoQueue(tmp_path / "state" / "queue.sqlite") as queue:
        rows = queue.rows()
    assert len(rows) == 1
    assert rows[0].source_kind == "odoo_apps"
    assert rows[0].revision == "sha256:" + hashlib.sha256(payload).hexdigest()


def test_odoo_recipe_shape_uses_architecture_not_names_or_versions(tmp_path):
    from pyspector.evolve.anonymize import repository_shape

    first = tmp_path / "first_addon"
    other = tmp_path / "other_addon"
    for addon in (first, other):
        addon.mkdir()
        (addon / "__init__.py").write_text("")
    (first / "__manifest__.py").write_text("{'version': '20.0.1', 'depends': ['base', 'mail']}")
    (other / "__manifest__.py").write_text("{'version': '20.0.1'}")
    (first / "controllers").mkdir()
    route = first / "controllers" / "main.py"
    route.write_text("from odoo.addons.other_addon import helper\n"
                     "@http.route('/private/name', type='json')\n"
                     "def endpoint(): pass\n")
    (first / "models.py").write_text("class Record:\n    _inherit = 'private.model'\n")
    facts = repository_facts(tmp_path)
    assert {key: facts[key] for key in ("odoo_layout", "odoo_routes", "odoo_models",
                                           "odoo_cross_addon", "odoo_dependencies")} == {
        "odoo_layout": "bundle", "odoo_routes": "json", "odoo_models": "extension",
        "odoo_cross_addon": True, "odoo_dependencies": "few"}
    first_shape = repository_shape("odoo", facts)
    route.write_text(route.read_text().replace("type='json'", "type='http'"))
    assert repository_shape("odoo", repository_facts(tmp_path)) != first_shape
    assert "private" not in first_shape


def test_two_package_digests_keep_separate_private_evidence(tmp_path):
    run = RunDir(tmp_path / "state")
    name = "odoo-apps-20/example_addon"
    first = run.source_dir(name, "sha256:" + "a" * 64, "odoo_apps", create=True)
    second = run.source_dir(name, "sha256:" + "b" * 64, "odoo_apps", create=True)
    assert first != second and first.parent == second.parent
    write_repo_result(first, RepoResult(repo=name, revision="sha256:" + "a" * 64, source_kind="odoo_apps"))
    write_repo_result(second, RepoResult(repo=name, revision="sha256:" + "b" * 64, source_kind="odoo_apps"))
    assert read_repo_result(first).revision != read_repo_result(second).revision
    assert run.source_dir("owner/repo", "deadbeef", "git") == run.repo_dir("owner/repo")


def test_online_pipeline_materializes_archive_without_a_git_clone(tmp_path):
    from pyspector.online.pipeline import ScanOutcome

    source = tmp_path / "provided" / "20.0"
    source.mkdir(parents=True)
    payload = archive()
    (source / "example_addon.zip").write_bytes(payload)
    state = tmp_path / "state"
    item = acquire(parse_listing_url(URL), state / "artifacts" / "odoo-apps",
                   archive_dir=source.parent, fetch=fake_fetch(payload))

    def forbidden_clone(*_args, **_kwargs):
        raise AssertionError("marketplace source must not run git clone")

    def empty_scan(*_args, **_kwargs):
        return ScanOutcome(issues=[], files=1)

    ctx = make_ctx(tmp_path, clone=forbidden_clone, scan=empty_scan,
                   ai_exploit=False, ai_fix=False, peer_review=False)
    target = row(item.listing.full_name, url=URL, revision=item.revision, source_kind="odoo_apps")
    result = process_repo(target, ctx)
    assert result.outcome == "done" and result.source_kind == "odoo_apps"
    assert result.revision == item.revision and result.artifact_path == str(item.archive)
    assert result.publisher_id == item.publisher_id
    assert ctx.run_dir.source_dir(target.full_name, target.revision, "odoo_apps").is_dir()


@pytest.mark.parametrize("has_contact,analyze_contactable,expected", [
    (False, False, "done"),
    (False, True, "skipped"),
    (True, True, "done"),
])
def test_odoo_apps_contact_filter_is_opt_in(tmp_path, has_contact, analyze_contactable, expected):
    from pyspector.online.pipeline import ScanOutcome

    author = "Seller <security@seller.test>" if has_contact else "Seller"
    payload = archive({
        "example_addon/__init__.py": b"",
        "example_addon/__manifest__.py":
            ("{'name': 'Example', 'version': '20.0.1', 'author': %r}" % author).encode(),
    })
    source = tmp_path / "provided" / "20.0"
    source.mkdir(parents=True)
    (source / "example_addon.zip").write_bytes(payload)
    listing = (b'<a class="js_apps_download" href="/loempia/download/example_addon.zip">Download</a>')
    item = acquire(parse_listing_url(URL), tmp_path / "state" / "artifacts" / "odoo-apps",
                   archive_dir=source.parent,
                   fetch=lambda url, _limit: listing if url == URL else payload)
    scans = []

    def scan(*_args, **_kwargs):
        scans.append(True)
        return ScanOutcome(issues=[], files=1)

    ctx = make_ctx(tmp_path, clone=lambda *_args, **_kwargs: pytest.fail("Odoo Apps must not git clone"),
                   scan=scan, analyze_contactable=analyze_contactable,
                   ai_exploit=False, ai_fix=False, peer_review=False)
    ctx.github = object()  # a configured GitHub client must not apply the repository contact gate to an Apps ZIP
    target = row(item.listing.full_name, url=URL, revision=item.revision, source_kind="odoo_apps")
    result = process_repo(target, ctx)
    assert result.outcome == expected
    assert bool(scans) == (expected == "done")
    if expected == "skipped":
        assert result.reason == "no contact channel in the published addon archive"


def test_marketplace_finding_attribution_keeps_target_sink_and_excludes_sibling(tmp_path):
    target = tmp_path / "example_addon" / "controllers" / "main.py"
    sibling = tmp_path / "dependency_addon" / "controllers" / "main.py"
    target.parent.mkdir(parents=True)
    sibling.parent.mkdir(parents=True)
    target.write_text("x = 1\n")
    sibling.write_text("x = 2\n")
    issues = [SimpleNamespace(file_path=str(target)), SimpleNamespace(file_path=str(sibling)),
              SimpleNamespace(file_path="../outside.py")]
    owned = [issue for issue in issues if _odoo_target_issue(issue, tmp_path, "example_addon")]
    assert owned == issues[:1]
