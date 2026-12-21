"""The AI lane's help with an environment the sandbox cannot build from what the repository declares: where an Odoo
addon lives that an addon of the repository depends on, when the repository does not hold it (Odoo refuses the
install: ``You try to install module "a" that depends on module "b". But the latter module is not available in your
system.``).  The repository's manifests name the dependency; only something outside it (an app store listing, the
author's other repositories) says where its code is.

The model only names candidate sources, from what it knows; nothing it says is executed.  A candidate is a public
GitHub repository, a branch and the directory of the addon in it: the Odoo adapter clones it without credentials and
uses it only when the addon's manifest is there, declares the same Odoo series and the start then succeeds
(``adapters.odoo.OdooAdapter.repair_start``).

Python 3.9 compatible.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

#: The most candidate sources one answer may name.
MAX_SOURCES = 3
#: A public GitHub repository as the model must name it.
GITHUB_REPOSITORY = re.compile(r"^https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})/?$")
#: A branch name, and the directory of an addon in a repository (relative, no ``..``).
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
_PATH = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
#: An Odoo addon's technical name.
ADDON_NAME = re.compile(r"^[A-Za-z0-9_]{1,100}$")

SYSTEM_PROMPT = (
    "You help a security scanner start Odoo addons in a disposable sandbox, so that its findings can be verified "
    "against a running server. You answer with exactly one JSON object and nothing else. Every source you name is "
    "cloned and checked before it is used (the addon's manifest must be there, installable, for the same series), so "
    "a wrong one costs nothing: name the most plausible sources even when you are not certain, and leave the list "
    "empty only when nothing plausible comes to mind."
)


@dataclass(frozen=True)
class AddonSource:
    """Where the model says an addon lives: ``repository`` (``https://github.com/OWNER/REPO``), ``branch`` (empty:
    the Odoo series' branch, then the repository's default one) and ``path`` (the addon's directory in the repository,
    empty when the repository itself is the addon)."""

    repository: str
    branch: str = ""
    path: str = ""

    def describe(self) -> str:
        where = "%s, branch %s" % (self.repository, self.branch or "of the series")
        return where + (", directory %s" % self.path if self.path else "")


def public_repository(url: Optional[str]) -> Optional[str]:
    """``https://github.com/OWNER/REPO`` for a GitHub remote URL (any credentials it carries dropped), else None: the
    only form of the repository's own location a prompt carries."""
    if not url:
        return None
    found = re.match(r"^(?:https?://(?:[^@/]+@)?github\.com/|git@github\.com:)([A-Za-z0-9][A-Za-z0-9-]{0,38})/"
                     r"([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$", url.strip())
    return "https://github.com/%s/%s" % (found.group(1), found.group(2)) if found else None


def build_prompt(missing: str, needed_by: str, series: Optional[str], repository: Optional[str],
                 manifest: Dict[str, Any], refusal: Optional[str] = None) -> str:
    """The user prompt (one JSON document): Odoo's refusal as its log says it, the addon Odoo lacks, the addon that
    depends on it with what its manifest says about its origin, the repository being verified and the series."""
    facts = {key: manifest[key] for key in ("name", "version", "author", "website", "depends", "license")
             if isinstance(manifest.get(key), (str, list))}
    return json.dumps({
        "task": ("Odoo refused to install the addon `%s` because it depends on the addon `%s`, which is not in the "
                 "repository being verified. Name the public GitHub repositories that hold the addon `%s` "
                 "(a directory with this exact name and its __manifest__.py) for Odoo %s."
                 % (needed_by, missing, missing, series or "of the same series")),
        "odoo_log": refusal,
        "missing_addon": missing,
        "needed_by": {"addon": needed_by, "manifest": facts},
        "repository_being_verified": repository,
        "odoo_series": series,
        "answer_format": {"sources": [{"repository": "https://github.com/OWNER/REPO",
                                       "branch": "the branch holding that series (for example %s), or empty"
                                                 % (series or "19.0"),
                                       "path": "the addon's directory inside the repository, empty when the "
                                               "repository root is the addon"}]},
        "rules": [
            "At most %d sources, the most likely first." % MAX_SOURCES,
            "The author of the addon that depends on it often publishes the dependency in another repository of "
            "theirs, named after the addon (the owner of the repository being verified, the author or website its "
            "manifest names).",
            "Each source is cloned without credentials and used only when the addon's manifest is there, declares "
            "the same series, and Odoo then starts; an empty list makes the scanner report that the addon does not "
            "install.",
        ],
    }, indent=1, sort_keys=True)


def validate_sources(value: Any, missing: str) -> Tuple[List[AddonSource], List[str]]:
    """The well-formed sources of the model's answer (at most :data:`MAX_SOURCES`), and a note per one refused."""
    notes: List[str] = []
    raw = value.get("sources") if isinstance(value, dict) else None
    if not isinstance(raw, list):
        return [], ["the answer names no list of sources"]
    out: List[AddonSource] = []
    for item in raw:
        if len(out) >= MAX_SOURCES:
            notes.append("sources past the first %d left out" % MAX_SOURCES)
            break
        if not isinstance(item, dict):
            notes.append("a source that is no object refused")
            continue
        repository = str(item.get("repository") or "").strip()
        branch = str(item.get("branch") or "").strip()
        path = str(item.get("path") or "").strip().strip("/")
        if not GITHUB_REPOSITORY.match(repository):
            notes.append("a source outside public GitHub refused: %r" % repository[:120])
            continue
        if branch and not _BRANCH.match(branch):
            notes.append("a branch name refused: %r" % branch[:60])
            continue
        if path and (not _PATH.match(path) or ".." in path.split("/")):
            notes.append("a directory refused: %r" % path[:120])
            continue
        if path and path.split("/")[-1] != missing:
            notes.append("a directory not named %s refused: %r" % (missing, path[:120]))
            continue
        source = AddonSource(repository=repository.rstrip("/"), branch=branch, path=path)
        if source not in out:
            out.append(source)
    return out, notes
