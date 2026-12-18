"""How to reach a repository's maintainers about a verified vulnerability (as JSSpector's online controller).

An online run analyzes only repositories whose maintainers can be reached (:func:`contact_skip_reason`), and keeps
every channel of a repository with verified findings, so the maintainers of the ones synchronized to Satori can be
told privately how their software was built, shown vulnerable and fixed.  Sources, from most to least specific:

* GitHub private vulnerability reporting (``security_advisories``: ``enabled`` / ``disabled`` / ``unknown``);
* the security policy GitHub shows for the repository, a channel by itself: it says how the maintainers take reports,
  and a person reads it when no email is found (Satori links it on the issue; an advisory still needs private
  vulnerability reporting).  Its link is the ``SECURITY.md`` at the root of the default branch, else GitHub's policy
  page; the default SECURITY.md of the owner's ``.github`` repository is read for emails;
* tracked repository metadata in the checkout: ``SECURITY.md`` / ``security.txt``; ``pyproject.toml``, ``setup.cfg``
  and ``setup.py`` maintainer and author emails; ``CONTACT`` / ``MAINTAINERS`` / ``AUTHORS``; and lines of the root
  README / CONTRIBUTING that mention security or contact.  Vendored and build directories are ignored, since they
  name someone other than the repository owner;
* the owner's public GitHub email and the contact lines of the owner's profile README;
* the LinkedIn profile the owner published among the social accounts of their GitHub profile (never one inferred
  from a name, an email or a search), canonicalized under the rules Satori's web application and API apply again.

Each email keeps where it came from and a confidence (``security`` when a security source declared it, else
``general``).  Placeholder and no-reply addresses are dropped.  Nothing here contacts anyone: it records the
channels so a person can decide.

Python 3.9 compatible.
"""
from __future__ import annotations

import json
import re
import subprocess
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

Contact = Tuple[str, str, str]          # (email, source, confidence)
Social = Tuple[str, str, str]           # (provider, canonical URL, source)

EMAIL_RE = re.compile(r"(?<![A-Z0-9._%+-])([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63})(?![A-Z0-9._%+-])",
                      re.IGNORECASE)
MAX_CONTACTS = 20
_SECURITY_WORDS = ("security", "vulnerability", "vulnerabilities", "disclosure")
_GENERAL_WORDS = ("contact", "maintainer", "maintainers", "email")
_PROFILE_WORDS = ("connect", "contact", "email", "maintainer", "maintainers", "reach", "security")
VENDORED_DIRECTORIES = frozenset({
    "site-packages", "dist-packages", "node_modules", "bower_components", ".venv", "venv", "env", ".tox", ".nox",
    "vendor", "vendors", "third_party", "third-party", "_vendor", "deps", "dist", "build", "out", ".eggs",
})
_EXPLICIT_NAMES = frozenset({"contact", "contact.md", "maintainers", "maintainers.md", "authors", "authors.md",
                             "authors.txt"})
#: The social-contact contract shared with JSSpector and Satori: at most four contacts, a provenance of at most 80
#: characters, a ``repository_contact_socials`` tag of at most 8 KiB; LinkedIn is the only provider.
MAX_SOCIALS = 4
MAX_SOCIAL_TAG_BYTES = 8 * 1024
OWNER_SOCIAL_SOURCE = "GitHub owner social account"
_LINKEDIN_HOSTS = frozenset({"linkedin.com", "www.linkedin.com"})
_LINKEDIN_KINDS = frozenset({"in", "company", "school", "showcase"})


def usable_email(email: str) -> bool:
    folded = email.casefold()
    local = re.sub(r"[^a-z0-9]", "", folded.rsplit("@", 1)[0])
    return not (
        folded.endswith(("@users.noreply.github.com", "@example.com", "@example.org", "@example.net", "@localhost"))
        or ".invalid" in folded or "placeholder" in folded
        or local.startswith(("noreply", "donotreply", "youremail", "yourname"))
        or local in ("email", "user", "name", "you", "me", "test", "someone", "foo", "john", "johndoe", "jane")
        or folded.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp")))


def emails_in(value: Any) -> Tuple[str, ...]:
    if isinstance(value, str):
        return tuple(m.group(1) for m in EMAIL_RE.finditer(value) if usable_email(m.group(1)))
    if isinstance(value, dict):
        return tuple(e for item in value.values() for e in emails_in(item))
    if isinstance(value, (list, tuple)):
        return tuple(e for item in value for e in emails_in(item))
    return ()


def merge(contacts: Iterable[Contact]) -> Tuple[Contact, ...]:
    """Deduplicate (case-insensitively), keep every source and let a security source win; security first."""
    merged: Dict[str, Tuple[str, List[str], str]] = {}
    for email, source, confidence in contacts:
        key = email.casefold()
        if key not in merged:
            merged[key] = (email, [source], confidence)
            continue
        display, sources, old = merged[key]
        if source not in sources:
            sources.append(source)
        merged[key] = (display, sources, "security" if "security" in (old, confidence) else "general")
    ranked = sorted(merged.values(), key=lambda item: (item[2] != "security", item[0].casefold()))
    return tuple((email, ", ".join(sources)[:80], confidence) for email, sources, confidence in ranked[:MAX_CONTACTS])


def _read(path: Path, limit: int) -> Optional[str]:
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > limit:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _tracked(checkout: Path) -> List[Path]:
    try:
        listed = subprocess.run(["git", "-C", str(checkout), "ls-files", "-z"], capture_output=True, check=False,
                                timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return []
    if listed.returncode:
        return []
    paths = [Path(raw.decode("utf-8", errors="surrogateescape")) for raw in (listed.stdout or b"").split(b"\0")
             if raw]
    return [p for p in paths if not any(part.casefold() in VENDORED_DIRECTORIES for part in p.parts[:-1])]


def _lines_with_context(text: str, source: str, words: Sequence[str], *, need_words: bool) -> List[Contact]:
    out: List[Contact] = []
    heading = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            heading = stripped.lstrip("#").strip()
        found = emails_in(line)
        if not found:
            continue
        context = ("%s %s" % (heading, line)).casefold()
        if any(w in context for w in _SECURITY_WORDS):
            confidence = "security"
        elif not need_words or any(w in context for w in words):
            confidence = "general"
        else:
            continue
        out.extend((e, source if not heading else "%s: %s" % (source, heading[:40]), confidence) for e in found)
    return out


_PY_FIELDS = re.compile(r"^\s*(author_email|maintainer_email)\s*[=:]\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_SETUP_PY = re.compile(r"\b(author_email|maintainer_email)\s*=\s*(['\"])(.+?)\2")


def contacts_from_checkout(checkout: Path) -> Tuple[Contact, ...]:
    """Declared contacts in tracked, bounded text metadata of the checkout."""
    paths = _tracked(checkout)
    contacts: List[Contact] = []
    security = sorted((p for p in paths if p.name.casefold() in ("security.md", "security.txt", "security.rst")),
                      key=lambda p: (p.name.casefold() != "security.txt", len(p.parts), str(p).casefold()))
    for rel in security[:20]:
        text = _read(checkout / rel, 256 * 1024)
        if text:
            contacts.extend((e, str(rel), "security") for e in emails_in(text))
    packaging = sorted((p for p in paths if p.name in ("pyproject.toml", "setup.cfg", "setup.py") and len(p.parts) <= 2),
                       key=lambda p: (len(p.parts), str(p)))
    for rel in packaging[:10]:
        text = _read(checkout / rel, 256 * 1024)
        if not text:
            continue
        if rel.name == "pyproject.toml":
            # [project] authors / maintainers = [{name = "...", email = "..."}] (and Poetry's "Name <email>")
            for match in re.finditer(r"^\s*(authors|maintainers)\s*=\s*\[(.*?)\]", text, re.MULTILINE | re.DOTALL):
                contacts.extend((e, "%s: %s" % (rel, match.group(1)), "general") for e in emails_in(match.group(2)))
        else:
            pattern = _SETUP_PY if rel.name == "setup.py" else _PY_FIELDS
            for match in pattern.finditer(text):
                contacts.extend((e, "%s: %s" % (rel, match.group(1)), "general") for e in emails_in(match.group(0)))
    for rel in sorted(paths, key=lambda p: (len(p.parts), str(p).casefold())):
        if len(rel.parts) > 3 or rel.name.casefold() not in _EXPLICIT_NAMES:
            continue
        text = _read(checkout / rel, 128 * 1024)
        if text:
            contacts.extend((e, str(rel), "general") for e in emails_in(text))
    # only root documentation: nested READMEs belong to examples and embedded components
    docs = sorted((p for p in paths if len(p.parts) == 1 and p.name.casefold().startswith(("readme", "contributing"))),
                  key=lambda p: str(p).casefold())
    for rel in docs[:10]:
        text = _read(checkout / rel, 256 * 1024)
        if text:
            contacts.extend(_lines_with_context(text, str(rel), _GENERAL_WORDS, need_words=True))
    return merge(contacts)


def contacts_from_profile(content: str) -> Tuple[Contact, ...]:
    """Explicitly presented contacts of a GitHub owner profile README."""
    return merge(_lines_with_context(content, "GitHub owner profile README", _PROFILE_WORDS, need_words=True))


# --------------------------------------------------------------------------------------------- social contacts

def public_linkedin_url(value: Any) -> Optional[str]:
    """``https://www.linkedin.com/<in|company|school|showcase>/<name>`` for one published LinkedIn profile URL, else
    ``None``: https only, the LinkedIn host itself (no look-alike, credentials or port), at least two path segments
    none of which decodes to a traversal, a separator, whitespace or a control character; query and fragment go."""
    if not isinstance(value, str) or not value or len(value) > 2048:
        return None
    try:
        parsed = urllib.parse.urlsplit(value.strip())
        port = parsed.port
    except (TypeError, ValueError):
        return None
    if (parsed.scheme != "https" or (parsed.hostname or "").casefold() not in _LINKEDIN_HOSTS
            or parsed.username is not None or parsed.password is not None or port is not None):
        return None
    segments = [segment for segment in parsed.path.split("/") if segment]
    decoded = [urllib.parse.unquote(segment) for segment in segments]
    if (len(segments) < 2 or segments[0].casefold() not in _LINKEDIN_KINDS
            or any(not part or part in (".", "..") or "/" in part or "\\" in part
                   or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in part) for part in decoded)):
        return None
    return urllib.parse.urlunsplit(("https", "www.linkedin.com", "/" + "/".join(segments), "", ""))


def merge_socials(socials: Iterable[Tuple[Any, Any, Any]]) -> Tuple[Social, ...]:
    """Canonical social contacts, deduplicated case-insensitively, with a bounded provenance; at most four."""
    merged: Dict[Tuple[str, str], Social] = {}
    for provider, url, source in socials:
        provider = str(provider or "").casefold().strip()
        canonical = public_linkedin_url(url) if provider == "linkedin" else None
        if canonical is None or not isinstance(source, str) or not source:
            continue
        merged.setdefault((provider, canonical.casefold()), (provider, canonical, source[:80]))
    return tuple(merged[key] for key in sorted(merged)[:MAX_SOCIALS])


def stored_socials(value: Any) -> Tuple[Social, ...]:
    """The social contacts of a stored ``contact_socials`` list (``contacts.json``, a resumed result), validated
    again as they were when found."""
    items = value if isinstance(value, list) else []
    return merge_socials((item.get("provider"), item.get("url"), item.get("source"))
                         for item in items if isinstance(item, dict))


def socials_for_satori(value: Any) -> List[Dict[str, str]]:
    """The ``repository_contact_socials`` array of the report and of its Satori tag: the stored contacts validated
    again, the last ones left out while the compact JSON would exceed Satori's 8 KiB tag limit."""
    out = [{"provider": p, "url": u, "source": s} for p, u, s in stored_socials(value)]
    while out and len(json.dumps(out, separators=(",", ":")).encode("utf-8")) > MAX_SOCIAL_TAG_BYTES:
        out.pop()
    return out


# --------------------------------------------------------------------------------------------- GitHub lookups

def _get(client: Any, path: str, params: Optional[Dict[str, Any]] = None) -> Tuple[int, Any]:
    """``(status, payload)``; status 0 when GitHub did not answer."""
    from pyspector.online.github import GitHubError, RateLimitExceeded

    try:
        return 200, (client.get_json(path, params) if params else client.get_json(path))
    except RateLimitExceeded:
        raise                            # the budget is spent: not an answer about the repository
    except GitHubError as err:
        return int(err.status or 0), None
    except OSError:
        return 0, None


def has_pvr(client: Any, repository: str) -> Optional[bool]:
    """Whether the repository takes private vulnerability reports; ``None`` when GitHub did not answer.  422 is
    GitHub's "Repository must be public and not archived": an archived repository takes none (run43-30d failed 200
    such repositories in two hours as "GitHub did not answer", and their retries failed the same way)."""
    status, payload = _get(client, "/repos/%s/private-vulnerability-reporting" % repository)
    if status == 200:
        return bool((payload or {}).get("enabled")) if isinstance(payload, dict) else None
    return False if status in (403, 404, 422, 451) else None


#: Every owner and policy source in one GraphQL query (one point of the 5,000 an hour, where the REST lookups took up
#: to six requests of the core budget): whether GitHub shows the repository a security policy, the owner's public
#: email and the LinkedIn among their social accounts, their profile README, and the default SECURITY.md of their
#: ``.github`` repository in each place GitHub reads it.  Private vulnerability reporting has no GraphQL field.
OWNER_QUERY = """query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    isSecurityPolicyEnabled
    securityPolicyUrl
    defaultBranchRef { name }
    securityPolicyFile: object(expression: "HEAD:SECURITY.md") { __typename }
    owner {
      __typename
      ... on User { email socialAccounts(first: 100) { nodes { provider url } } }
      ... on Organization { email }
    }
  }
  profile: repository(owner: $owner, name: $owner) {
    readme: object(expression: "HEAD:README.md") { ... on Blob { text isTruncated } }
  }
  policies: repository(owner: $owner, name: ".github") {
    github: object(expression: "HEAD:.github/SECURITY.md") { ... on Blob { text isTruncated } }
    root: object(expression: "HEAD:SECURITY.md") { ... on Blob { text isTruncated } }
    docs: object(expression: "HEAD:docs/SECURITY.md") { ... on Blob { text isTruncated } }
  }
}"""
_ABSENT_PARTS = frozenset({"profile", "policies"})       # the owner may have no profile or .github repository


def _blob_text(blob: Any) -> Optional[str]:
    if not isinstance(blob, dict) or blob.get("isTruncated") or not isinstance(blob.get("text"), str):
        return None
    return blob["text"] if len(blob["text"]) <= 256 * 1024 else None


def _policy_url(value: Any, repository: str) -> Optional[str]:
    if not isinstance(value, str):
        return None
    parsed = urllib.parse.urlparse(value)
    owner, _, name = repository.partition("/")
    parts = [p for p in parsed.path.split("/") if p]
    if (parsed.scheme != "https" or parsed.hostname != "github.com" or len(parts) < 2
            or parts[0].casefold() != owner.casefold() or parts[1].casefold() != name.casefold()):
        return None
    return value


def _policy_file_url(repo: Dict[str, Any], repository: str) -> Optional[str]:
    """The ``SECURITY.md`` at the root of the default branch, as GitHub shows the file (``/blob/<branch>/SECURITY.md``),
    when the repository has one there; ``None`` otherwise (the policy lives elsewhere, e.g. in the owner's ``.github``
    repository, and GitHub's policy page shows it)."""
    blob = repo.get("securityPolicyFile")
    branch = repo.get("defaultBranchRef")
    name = branch.get("name") if isinstance(branch, dict) else None
    if not (isinstance(blob, dict) and blob.get("__typename") == "Blob" and isinstance(name, str) and name.strip()):
        return None
    return _policy_url("https://github.com/%s/blob/%s/SECURITY.md" % (repository, urllib.parse.quote(name, safe="/")),
                       repository)


def owner_contacts(client: Any, repository: str, found: "RepositoryContacts") -> List[Contact]:
    """The owner and policy contacts of ``repository`` (:data:`OWNER_QUERY`): its emails are returned, its LinkedIn
    profiles and security policy URL go to ``found``; a lookup GitHub did not answer is added to ``found.errors``."""
    owner, _, name = repository.partition("/")
    from pyspector.online.github import GitHubError, RateLimitExceeded

    try:
        data, errors = client.graphql(OWNER_QUERY, {"owner": owner, "name": name})
    except (GitHubError, OSError) as exc:
        if isinstance(exc, RateLimitExceeded):
            found.retry_after = max(found.retry_after, exc.wait)
        found.errors.append("owner and policy lookup: %s" % str(exc)[:200])
        return []
    for error in errors:
        path = error.get("path") if isinstance(error.get("path"), list) else []
        if not (error.get("type") == "NOT_FOUND" and path and path[0] in _ABSENT_PARTS):
            found.errors.append("owner and policy lookup: %s" % str(error.get("message") or error.get("type"))[:200])
    repo = data.get("repository")
    if not isinstance(repo, dict) or not isinstance(repo.get("owner"), dict):
        if not found.errors:
            found.errors.append("owner and policy lookup: GitHub returned no repository")
        return []
    contacts: List[Contact] = []
    if repo.get("isSecurityPolicyEnabled"):
        found.security_policy_url = (_policy_file_url(repo, repository)
                                     or _policy_url(repo.get("securityPolicyUrl"), repository))
    policies = data.get("policies") if isinstance(data.get("policies"), dict) else {}
    for place in ("github", "root", "docs"):
        text = _blob_text(policies.get(place))
        if text:
            contacts.extend((e, "owner's default SECURITY.md (.github)", "security") for e in emails_in(text))
    holder = repo["owner"]
    email = emails_in(holder.get("email"))
    if email:
        contacts.append((email[0], "GitHub owner/org public email", "general"))
    profile = data.get("profile") if isinstance(data.get("profile"), dict) else {}
    readme = _blob_text(profile.get("readme"))
    if readme:
        contacts.extend(contacts_from_profile(readme))
    accounts = holder.get("socialAccounts") if isinstance(holder.get("socialAccounts"), dict) else {}
    found.socials = merge_socials((item.get("provider"), item.get("url"), OWNER_SOCIAL_SOURCE)
                                  for item in accounts.get("nodes") or [] if isinstance(item, dict))
    return contacts


@dataclass
class RepositoryContacts:
    security_advisories: str = "unknown"          # GitHub private vulnerability reporting: enabled/disabled/unknown
    security_policy_url: Optional[str] = None
    emails: Tuple[Contact, ...] = ()
    socials: Tuple[Social, ...] = ()
    errors: List[str] = field(default_factory=list)  # the lookups GitHub did not answer
    retry_after: float = 0.0                         # seconds until GitHub answers again, when its budget is spent

    @property
    def reachable(self) -> bool:
        """Private vulnerability reporting, an email, a LinkedIn profile or a security policy reach the
        maintainers."""
        return (self.security_advisories == "enabled" or bool(self.emails) or bool(self.socials)
                or bool(self.security_policy_url))

    def email_dicts(self) -> List[Dict[str, str]]:
        return [{"email": e, "source": s, "confidence": c} for e, s, c in self.emails]

    def social_dicts(self) -> List[Dict[str, str]]:
        return [{"provider": p, "url": u, "source": s} for p, u, s in self.socials]

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"security_advisories": self.security_advisories, "reachable": self.reachable,
                               "contact_emails": self.email_dicts(), "contact_socials": self.social_dicts()}
        if self.security_policy_url:
            out["security_policy_url"] = self.security_policy_url
        return out

    def merged_with(self, earlier: "RepositoryContacts") -> "RepositoryContacts":
        """These channels together with those an earlier lookup of the same repository found: a channel stays known
        when GitHub did not answer this lookup (its hourly budget spent), and a definite answer on private
        vulnerability reporting wins over ``unknown``."""
        return RepositoryContacts(
            security_advisories=(self.security_advisories if self.security_advisories != "unknown"
                                 else earlier.security_advisories),
            security_policy_url=self.security_policy_url or earlier.security_policy_url,
            emails=merge(list(self.emails) + list(earlier.emails)),
            socials=merge_socials(list(self.socials) + list(earlier.socials)),
            errors=list(self.errors))


def repository_contacts(repository: str, checkout: Optional[Path], client: Any = None, *,
                        first_channel: bool = False) -> RepositoryContacts:
    """Every channel to reach ``repository``'s maintainers (GitHub lookups only when ``client`` is given), or with
    ``first_channel`` only until one is found: enough to know whether they can be reached, without spending GitHub
    requests on the rest (the checkout first, then :data:`OWNER_QUERY`, then private vulnerability reporting)."""
    from pyspector.online.github import RateLimitExceeded

    found = RepositoryContacts()
    contacts: List[Contact] = list(contacts_from_checkout(checkout)) if checkout is not None else []
    if client is not None and not (first_channel and contacts):
        contacts.extend(owner_contacts(client, repository, found))
        if not (first_channel and (contacts or found.socials or found.security_policy_url)):
            try:
                pvr = has_pvr(client, repository)
            except RateLimitExceeded as exc:
                pvr, found.retry_after = None, max(found.retry_after, exc.wait)
            found.security_advisories = "enabled" if pvr is True else "disabled" if pvr is False else "unknown"
            if pvr is None:
                found.errors.append("private vulnerability reporting: GitHub did not answer")
    found.emails = merge(contacts)
    return found


def contact_skip_reason(found: RepositoryContacts) -> Optional[str]:
    """Why an online run does not analyze a repository (as JSSpector's ``contact_skip_reason``): ``None`` when its
    maintainers can be reached (an email, a LinkedIn profile, private vulnerability reporting or a security policy);
    ``contactability-unknown`` when a lookup GitHub did not answer might have found one; else
    ``no-contact-channel``."""
    if found.reachable:
        return None
    return "contactability-unknown" if found.errors else "no-contact-channel"


__all__ = ["OWNER_QUERY", "RepositoryContacts", "contact_skip_reason", "contacts_from_checkout",
           "contacts_from_profile", "emails_in", "merge", "merge_socials", "owner_contacts", "public_linkedin_url",
           "repository_contacts", "socials_for_satori", "stored_socials", "usable_email"]
