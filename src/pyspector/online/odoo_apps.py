"""Pinned, non-Git source artifacts for Odoo Apps listings.

A canonical store ZIP URL identifies a module even when its listing page is
inaccessible; the archive itself can be supplied as a local path or through
``--odoo-archive-dir``. The acquired bytes are pinned in run state before a
queue row is created, so retries never silently scan a newer release.
"""
from __future__ import annotations

import ast
import hashlib
import html
import io
import json
import os
import re
import shutil
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from typing import Callable, List, Optional, Tuple

HOST = "apps.odoo.com"
SOURCE_KIND = "odoo_apps"
METADATA = ".pyspector-odoo-source.json"
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
MAX_LISTING_BYTES = 3 * 1024 * 1024
MAX_UNPACKED_BYTES = 600 * 1024 * 1024
MAX_MEMBERS = 20000
_PATH = re.compile(r"^/apps/modules/(19\.0|20\.0)/([A-Za-z][A-Za-z0-9_]*)/?$")
_DOWNLOAD_PATH = re.compile(r"^/loempia/download/([A-Za-z][A-Za-z0-9_]*)/(19\.0|20\.0)/\1\.zip$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_SERIES = re.compile(r"^(19\.0|20\.0)(?:\.|$)")


class AppsSourceError(ValueError):
    """An Apps listing or archive could not become a trustworthy source."""

    def __init__(self, reason: str, *, blocked: bool = False) -> None:
        super().__init__(reason)
        self.blocked = blocked


@dataclass(frozen=True)
class AppsListing:
    url: str
    series: str
    technical_name: str

    @property
    def full_name(self) -> str:
        return "odoo-apps-%s/%s" % (self.series[:2], self.technical_name)


@dataclass(frozen=True)
class AppsArtifact:
    listing: AppsListing
    sha256: str
    archive: Path
    size_kb: int
    publisher_id: str = ""

    @property
    def revision(self) -> str:
        return "sha256:" + self.sha256


def parse_listing_url(value: str) -> AppsListing:
    parsed = urllib.parse.urlsplit(value.strip())
    try:
        port = parsed.port
    except ValueError as exc:
        raise AppsSourceError("APP_URL has an invalid port") from exc
    if (parsed.scheme != "https" or parsed.hostname != HOST or parsed.username or parsed.password
            or port or parsed.query or parsed.fragment):
        raise AppsSourceError("APP_URL must be an HTTPS Odoo Apps module listing without query or fragment")
    found = _PATH.fullmatch(parsed.path)
    if not found:
        raise AppsSourceError("APP_URL must name an Odoo 19.0 or 20.0 module")
    series, technical_name = found.groups()
    return AppsListing("https://%s/apps/modules/%s/%s" % (HOST, series, technical_name),
                       series, technical_name)


def parse_download_url(value: str) -> AppsListing:
    """Map one direct store ZIP URL to the listing identity used by reports."""
    parsed = urllib.parse.urlsplit(value.strip())
    match = _DOWNLOAD_PATH.fullmatch(parsed.path)
    if (parsed.scheme != "https" or parsed.netloc != HOST or parsed.query or parsed.fragment
            or match is None):
        raise AppsSourceError("APP_URL must be a direct Odoo 19.0 or 20.0 module ZIP URL")
    technical_name, series = match.groups()
    return AppsListing("https://%s/apps/modules/%s/%s" % (HOST, series, technical_name),
                       series, technical_name)


def import_urls(path: Path) -> Tuple[List[AppsListing], List[Tuple[int, str]]]:
    listings: List[AppsListing] = []
    errors: List[Tuple[int, str]] = []
    seen = set()
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        value = raw.strip()
        if not value or value.startswith("#"):
            continue
        try:
            listing = parse_listing_url(value)
        except AppsSourceError as exc:
            errors.append((number, str(exc)))
            continue
        if listing.url not in seen:
            seen.add(listing.url)
            listings.append(listing)
    return listings, errors


class _ListingPage(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.href: Optional[str] = None
        self.publisher: str = ""
        self._author_depth = 0
        self._name_depth = 0
        self._name_parts: List[str] = []
        self._seen_download = False
        self._footer = False
        self.contact_emails: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag == "footer":
            self._footer = True
        if tag != "a":
            fields = dict(attrs)
            if tag == "span":
                if fields.get("itemprop") == "author":
                    self._author_depth = 1
                elif self._author_depth:
                    self._author_depth += 1
                    if fields.get("itemprop") == "name" and not self.publisher:
                        self._name_depth = self._author_depth
            return
        fields = dict(attrs)
        if "js_apps_download" in (fields.get("class") or "").split():
            self.href = fields.get("href")
            self._seen_download = True
        href = fields.get("href") or ""
        if self._seen_download and not self._footer and href.startswith("mailto:"):
            from pyspector.online.contacts import emails_in

            address = urllib.parse.unquote(urllib.parse.urlsplit(href).path)
            self.contact_emails.extend(email for email in emails_in(address)
                                       if email.casefold() not in {"apps@odoo.com", "info@odoo.com",
                                                                       "support@odoo.com"})

    def handle_data(self, data: str) -> None:
        if self._name_depth:
            self._name_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "span" and self._author_depth:
            if self._name_depth == self._author_depth:
                self.publisher = html.unescape("".join(self._name_parts)).strip()
                self._name_depth = 0
            self._author_depth -= 1


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname != HOST:
            raise AppsSourceError("store download redirected outside apps.odoo.com", blocked=True)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _get(url: str, limit: int) -> bytes:
    opener = urllib.request.build_opener(_SameHostRedirect)
    request = urllib.request.Request(url, headers={"User-Agent": "PySpector/odoo-apps"})
    try:
        with opener.open(request, timeout=30) as response:
            if urllib.parse.urlsplit(response.url).hostname != HOST:
                raise AppsSourceError("store response left apps.odoo.com", blocked=True)
            data = response.read(limit + 1)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 402, 403, 429):
            raise AppsSourceError("store download requires access or is rate limited (HTTP %d)" % exc.code,
                                  blocked=True) from exc
        raise AppsSourceError("store request failed (HTTP %d)" % exc.code) from exc
    except urllib.error.URLError as exc:
        raise AppsSourceError("store request failed: %s" % exc.reason) from exc
    if len(data) > limit:
        raise AppsSourceError("store response exceeds the size limit")
    return data


def _direct_download(listing: AppsListing, parser: _ListingPage,
                     fetch: Callable[[str, int], bytes]) -> bytes:
    href = parser.href
    if not href or href == "#":
        raise AppsSourceError("store download needs its browser/account flow; supply an authorized ZIP with "
                              "--odoo-archive-dir", blocked=True)
    url = urllib.parse.urljoin(listing.url, href)
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as exc:
        raise AppsSourceError("store download link has an invalid port", blocked=True) from exc
    if (parsed.scheme != "https" or parsed.hostname != HOST or parsed.username or parsed.password
            or port or parsed.fragment):
        raise AppsSourceError("store download link is not an allowed same-site URL", blocked=True)
    if not parsed.path.startswith("/loempia/download/"):
        raise AppsSourceError("store download link is not a module archive", blocked=True)
    return fetch(url, MAX_ARCHIVE_BYTES)


def _authorized_path(listing: AppsListing, archive_dir: Optional[Path]) -> Optional[Path]:
    if archive_dir is None:
        return None
    root = archive_dir.expanduser().resolve()
    choices = (root / listing.series / (listing.technical_name + ".zip"),
               root / (listing.technical_name + "-" + listing.series + ".zip"))
    return next((p for p in choices if p.is_file() and not p.is_symlink()), None)


def _check_members(archive: zipfile.ZipFile) -> None:
    members = archive.infolist()
    if not members or len(members) > MAX_MEMBERS:
        raise AppsSourceError("ZIP has no files or too many members")
    total = 0
    names = set()
    folded_names = set()
    for member in members:
        name = member.filename
        path = PurePosixPath(name)
        raw_parts = name.rstrip("/").split("/")
        mode = (member.external_attr >> 16) & 0xFFFF
        kind = stat.S_IFMT(mode)
        if (not name or len(name) > 512 or len(path.parts) > 24 or "\\" in name or "\x00" in name
                or name.startswith("/")
                or any(part in ("", ".", "..") for part in raw_parts)
                or re.match(r"^[A-Za-z]:", name) or kind not in (0, stat.S_IFREG, stat.S_IFDIR)):
            raise AppsSourceError("ZIP contains an unsafe path or file type")
        folded = name.rstrip("/").casefold()
        if name in names or folded in folded_names:
            raise AppsSourceError("ZIP contains duplicate or case-colliding paths")
        names.add(name)
        folded_names.add(folded)
        total += member.file_size
        if total > MAX_UNPACKED_BYTES:
            raise AppsSourceError("ZIP expands beyond the size limit")


def _manifest(path: Path) -> dict:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        body = tree.body[0].value if tree.body and isinstance(tree.body[0], ast.Expr) else None
        data = ast.literal_eval(body)
    except (OSError, SyntaxError, ValueError, TypeError, MemoryError) as exc:
        raise AppsSourceError("module manifest is not a literal dictionary") from exc
    if not isinstance(data, dict):
        raise AppsSourceError("module manifest is not a dictionary")
    return data


def _publisher_key(value: object) -> str:
    """Keep a stable private seller key without storing the published name."""
    if not isinstance(value, str):
        return ""
    name = " ".join(html.unescape(value).casefold().split())
    if not name or len(name) > 256:
        return ""
    return "apps-author:" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:24]


def _source_root(unpacked: Path, listing: AppsListing) -> Path:
    named = [p for p in unpacked.rglob("__manifest__.py") if p.parent.name == listing.technical_name]
    manifests = [p for p in named if (p.parent / "__init__.py").is_file()]
    if not manifests and (unpacked / "__manifest__.py").is_file() and (unpacked / "__init__.py").is_file():
        return unpacked
    if len(manifests) != 1:
        if len(named) == 1 and not manifests:
            raise AppsSourceError("ZIP addon %s is missing __init__.py" % listing.technical_name)
        raise AppsSourceError("ZIP must contain exactly one addon named %s" % listing.technical_name)
    return manifests[0].parent.parent


def _validate_zip(data: bytes, listing: AppsListing) -> None:
    if not data.startswith(b"PK\x03\x04"):
        raise AppsSourceError("store response is not a ZIP archive", blocked=True)
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            _check_members(archive)
            names = archive.namelist()
            if not any(PurePosixPath(n).name == "__manifest__.py" for n in names):
                raise AppsSourceError("ZIP has no Odoo module manifest")
    except zipfile.BadZipFile as exc:
        raise AppsSourceError("store response is not a valid ZIP archive") from exc


def acquire(listing: AppsListing, cache_root: Path, *, archive_dir: Optional[Path] = None,
            archive_path: Optional[Path] = None,
            fetch: Callable[[str, int], bytes] = _get) -> AppsArtifact:
    """Pin authorized bytes to ``cache_root/sha256/<digest>.zip`` before queueing."""
    if archive_path is not None and archive_dir is not None:
        raise AppsSourceError("supply one Odoo archive path or directory")
    source = Path(archive_path) if archive_path is not None else _authorized_path(listing, archive_dir)
    if archive_path is not None and (source.is_symlink() or not source.is_file()):
        raise AppsSourceError("supplied Odoo ZIP path must be a regular file")
    parser = _ListingPage()
    try:
        page = fetch(listing.url, MAX_LISTING_BYTES)
        parser.feed(page.decode("utf-8", "replace"))
    except AppsSourceError:
        if source is None:
            raise
    if source is not None:
        if source.stat().st_size > MAX_ARCHIVE_BYTES:
            raise AppsSourceError("authorized ZIP exceeds the size limit")
        data = source.read_bytes()
    else:
        data = _direct_download(listing, parser, fetch)
    _validate_zip(data, listing)
    digest = hashlib.sha256(data).hexdigest()
    target = cache_root / "sha256" / (digest + ".zip")
    target.parent.mkdir(parents=True, exist_ok=True)
    if (not target.exists() or target.stat().st_size != len(data)
            or hashlib.sha256(target.read_bytes()).hexdigest() != digest):
        fd, path = tempfile.mkstemp(prefix=".odoo-app-", dir=str(target.parent))
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            os.replace(path, target)
        finally:
            if os.path.exists(path):
                os.unlink(path)
    # The store presently exposes author names rather than stable numeric seller IDs.
    # Hash the publisher name for a private, cross-release independence key; an
    # unknown publisher stays unknown rather than counting each release independently.
    publisher_id = _publisher_key(parser.publisher)
    listing_record = cache_root / "listings" / listing.series / listing.technical_name / (digest + ".json")
    listing_record.parent.mkdir(parents=True, exist_ok=True)
    listing_record.write_text(json.dumps({"publisher_id": publisher_id,
                                          "contact_emails": sorted(set(parser.contact_emails))},
                                         sort_keys=True) + "\n", encoding="utf-8")
    # Fail before enqueueing if the archive does not in fact contain the named
    # module or its declared series conflicts with the listing.
    with tempfile.TemporaryDirectory(prefix="pyspector-apps-check-") as tmp:
        scan = Path(tmp) / "scan"
        materialize(listing, digest, cache_root, scan)
        if not publisher_id:
            # The store sometimes rejects a plain listing GET even when an operator
            # has supplied its free ZIP.  Use only the target addon's literal author;
            # a bundled dependency must never determine the seller holdout group.
            publisher_id = _publisher_key(_manifest(scan / listing.technical_name /
                                                    "__manifest__.py").get("author"))
            if publisher_id:
                listing_record.write_text(json.dumps({"publisher_id": publisher_id,
                                                      "contact_emails": sorted(set(parser.contact_emails))},
                                                     sort_keys=True) + "\n", encoding="utf-8")
    return AppsArtifact(listing, digest, target, max(1, (len(data) + 1023) // 1024), publisher_id)


def materialize(listing: AppsListing, digest: str, cache_root: Path, dest: Path) -> None:
    """Create a fresh scan tree from one pinned archive; never trust the listing URL as a path."""
    if not _DIGEST.fullmatch(digest):
        raise AppsSourceError("invalid pinned archive digest")
    archive_path = cache_root / "sha256" / (digest + ".zip")
    try:
        data = archive_path.read_bytes()
    except OSError as exc:
        raise AppsSourceError("pinned archive is missing") from exc
    if hashlib.sha256(data).hexdigest() != digest:
        raise AppsSourceError("pinned archive digest mismatch")
    _validate_zip(data, listing)
    listing_record = cache_root / "listings" / listing.series / listing.technical_name / (digest + ".json")
    try:
        private = json.loads(listing_record.read_text(encoding="utf-8"))
        publisher_id = str(private.get("publisher_id") or "")
        contact_emails = [str(email) for email in private.get("contact_emails") or []]
    except (OSError, ValueError, TypeError):
        publisher_id = ""
        contact_emails = []
    with tempfile.TemporaryDirectory(prefix="pyspector-apps-") as tmp:
        unpacked = Path(tmp)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            _check_members(archive)
            archive.extractall(unpacked)
        source = _source_root(unpacked, listing)
        addon = source / listing.technical_name if source is not unpacked or not (source / "__manifest__.py").is_file() else source
        manifest = _manifest(addon / "__manifest__.py")
        version = manifest.get("version")
        declared = _SERIES.match(version.strip()) if isinstance(version, str) else None
        if declared is not None and declared.group(1) != listing.series:
            raise AppsSourceError("ZIP manifest series conflicts with Apps listing")
        dest.mkdir(parents=True, exist_ok=False)
        if source is unpacked and (source / "__manifest__.py").is_file():
            shutil.copytree(source, dest / listing.technical_name, dirs_exist_ok=False, symlinks=False)
        else:
            for child in source.iterdir():
                if child.name.startswith("."):
                    continue
                to = dest / child.name
                if child.is_dir():
                    shutil.copytree(child, to, symlinks=False)
                elif child.is_file():
                    shutil.copy2(child, to)
        (dest / METADATA).write_text(json.dumps({"source_kind": SOURCE_KIND, "series": listing.series,
                                                 "listing_url": listing.url,
                                                 "technical_name": listing.technical_name,
                                                 "sha256": digest,
                                                 "publisher_id": publisher_id,
                                                 "contact_emails": contact_emails}, sort_keys=True) + "\n", encoding="utf-8")


def materialize_archive(archive_path: Path, listing_url: str, dest: Path) -> str:
    """Safely hydrate a pinned private benchmark case from a ZIP and listing URL.

    Returns the compressed archive's SHA-256.  No network or Git access occurs.
    """
    listing = parse_listing_url(listing_url)
    archive_path = Path(archive_path)
    if not archive_path.is_file() or archive_path.is_symlink() or archive_path.stat().st_size > MAX_ARCHIVE_BYTES:
        raise AppsSourceError("benchmark ZIP is missing, a symlink, or too large")
    data = archive_path.read_bytes()
    _validate_zip(data, listing)
    digest = hashlib.sha256(data).hexdigest()
    with tempfile.TemporaryDirectory(prefix="pyspector-apps-case-") as tmp:
        cache_root = Path(tmp)
        cached = cache_root / "sha256" / (digest + ".zip")
        cached.parent.mkdir(parents=True)
        cached.write_bytes(data)
        materialize(listing, digest, cache_root, dest)
    return digest


def artifact_contacts(checkout: Path):
    """Contact details the module publisher placed in its own archive metadata.

    Git's tracked-file contact scanner is inapplicable to an Apps ZIP.  Read only the
    selected addon's bounded manifest and description; bundled dependencies must not
    make their publishers count as the target addon's contacts.
    """
    from pyspector.online.contacts import RepositoryContacts, emails_in, merge

    try:
        info = json.loads((checkout / METADATA).read_text(encoding="utf-8"))
        addon = checkout / str(info["technical_name"])
    except (OSError, ValueError, KeyError, TypeError):
        return RepositoryContacts()
    entries = []
    entries.extend((email, "Odoo Apps listing", "general")
                   for email in emails_in(info.get("contact_emails") or []))
    for relative in ("__manifest__.py", "README.md", "README.rst", "README.txt",
                     "SECURITY.md", "static/description/index.html"):
        path = addon / relative
        try:
            if not path.is_file() or path.is_symlink() or path.stat().st_size > 256 * 1024:
                continue
            contents = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        # The archive names its own author/support channel here.  Security metadata
        # wins over general metadata when the same address appears twice.
        confidence = "security" if relative.startswith("SECURITY") else "general"
        entries.extend((email, "Odoo addon " + relative, confidence) for email in emails_in(contents))
    return RepositoryContacts(emails=merge(entries))
