"""How to reach the maintainers of a repository, and whether an online run analyzes it (``online.contacts``)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from pyspector.online.contacts import (contact_skip_reason, contacts_from_checkout, contacts_from_profile, emails_in,
                                       merge, repository_contacts)
from pyspector.online.github import GitHubError


def _repo(tmp_path: Path, files) -> Path:
    root = tmp_path / "checkout"
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    return root


def test_placeholders_and_noreply_addresses_are_dropped():
    text = ("a@users.noreply.github.com noreply@corp.io you@example.com email@corp.io "
            "logo@2x.png real.person@corp.io security@corp.io")
    assert emails_in(text) == ("real.person@corp.io", "security@corp.io")


def test_merge_keeps_sources_lets_security_win_and_ranks_security_first():
    merged = merge([("Dev@corp.io", "README.md", "general"), ("a@corp.io", "AUTHORS", "general"),
                    ("dev@corp.io", "SECURITY.md", "security")])
    assert merged[0] == ("Dev@corp.io", "README.md, SECURITY.md", "security")
    assert merged[1] == ("a@corp.io", "AUTHORS", "general")


def test_checkout_metadata_is_read_from_tracked_files_and_vendored_dirs_are_ignored(tmp_path):
    root = _repo(tmp_path, {
        "SECURITY.md": "Report vulnerabilities to sec@corp.io\n",
        "pyproject.toml": '[project]\nname = "x"\nauthors = [{name = "A", email = "author@corp.io"}]\n',
        "setup.py": "setup(name='x', maintainer_email='maint@corp.io')\n",
        "README.md": "# Usage\nmail bob@corp.io for nothing\n## Contact\nWrite to team@corp.io\n",
        "examples/README.md": "## Contact\nexample-owner@corp.io\n",
        "vendor/pkg/SECURITY.md": "other@vendor.io\n",
        "AUTHORS": "Carol <carol@corp.io>\n",
    })
    found = {e: (s, c) for e, s, c in contacts_from_checkout(root)}
    assert found["sec@corp.io"] == ("SECURITY.md", "security")
    assert found["author@corp.io"][1] == "general" and found["maint@corp.io"][1] == "general"
    assert found["team@corp.io"] == ("README.md: Contact", "general") and found["carol@corp.io"][1] == "general"
    assert "bob@corp.io" not in found and "example-owner@corp.io" not in found and "other@vendor.io" not in found
    assert list(found)[0] == "sec@corp.io"


def test_profile_readme_keeps_only_presented_contacts():
    text = "# Hi\nI like bikes ann@corp.io\n## Reach me\nann.work@corp.io\n### Security disclosure\nsec@ann.dev\n"
    assert contacts_from_profile(text) == (("sec@ann.dev", "GitHub owner profile README: Security disclosure",
                                            "security"),
                                           ("ann.work@corp.io", "GitHub owner profile README: Reach me", "general"))


def owner_answer(*, owner_type="User", email="", socials=(), policy_url=None, profile=None, policies=None,
                 errors=(), default_branch="main", root_policy=False):
    """GitHub's answer to ``OWNER_QUERY`` (as observed: a missing profile or ``.github`` repository is a NOT_FOUND
    error on that part, the others still answered; a path missing from the default branch is ``null``)."""
    holder = {"__typename": owner_type, "email": email}
    if owner_type == "User":
        holder["socialAccounts"] = {"nodes": [{"provider": p, "url": u} for p, u in socials]}
    data = {"repository": {"isSecurityPolicyEnabled": policy_url is not None, "securityPolicyUrl": policy_url,
                           "defaultBranchRef": {"name": default_branch},
                           "securityPolicyFile": {"__typename": "Blob"} if root_policy else None,
                           "owner": holder},
            "profile": {"readme": {"text": profile, "isTruncated": False}} if profile is not None else None,
            "policies": {place: {"text": text, "isTruncated": False} if text else None
                         for place, text in (policies or {}).items()} if policies is not None else None}
    found = list(errors)
    for part, name in (("profile", "acme/acme"), ("policies", "acme/.github")):
        if data[part] is None:
            found.append({"type": "NOT_FOUND", "path": [part],
                          "message": "Could not resolve to a Repository with the name '%s'." % name})
    return data, found


class FakeGitHub:
    def __init__(self, answers, graphql=None):
        self.answers = answers
        self.graphql_answer = graphql if graphql is not None else owner_answer()
        self.paths = []
        self.queries = []

    def get_json(self, path, params=None, *, bucket="core"):
        self.paths.append(path)
        value = self.answers.get(path, 404)
        if isinstance(value, Exception):
            raise value
        if isinstance(value, int):
            raise GitHubError("GitHub API %d" % value, value)
        return value

    def graphql(self, query, variables):
        self.queries.append(dict(variables))
        if isinstance(self.graphql_answer, Exception):
            raise self.graphql_answer
        return self.graphql_answer


def test_github_lookups_pvr_policy_owner_email_and_profile():
    gh = FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": {"enabled": True}},
                    owner_answer(owner_type="Organization", email="hello@acme.io",
                                 policy_url="https://github.com/acme/app/security/policy",
                                 policies={"github": None, "root": "Email security@acme.io", "docs": None},
                                 profile="## Contact\nowner@acme.io\n"))
    found = repository_contacts("acme/app", None, gh)
    assert gh.queries == [{"owner": "acme", "name": "app"}] and not found.errors
    assert found.security_advisories == "enabled" and found.reachable
    assert found.security_policy_url == "https://github.com/acme/app/security/policy"
    assert found.emails[0] == ("security@acme.io", "owner's default SECURITY.md (.github)", "security")
    assert {e for e, _, _ in found.emails} == {"security@acme.io", "hello@acme.io", "owner@acme.io"}
    data = found.to_dict()
    assert data["contact_emails"][0] == {"email": "security@acme.io", "source": "owner's default SECURITY.md (.github)",
                                         "confidence": "security"}
    json.dumps(data)


def test_a_foreign_policy_url_is_refused_and_unanswered_pvr_is_unknown():
    gh = FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": 500},
                    owner_answer(policy_url="https://github.com/evil/app/security/policy"))
    found = repository_contacts("acme/app", None, gh)
    assert found.security_advisories == "unknown" and found.security_policy_url is None
    assert not found.reachable and contact_skip_reason(found) == "contactability-unknown"
    nobody = repository_contacts("acme/app", None, FakeGitHub({}))
    assert nobody.security_advisories == "disabled" and not nobody.errors      # no profile, no .github: nothing failed
    assert contact_skip_reason(nobody) == "no-contact-channel"


def test_a_security_policy_is_a_channel_linked_as_the_security_md_of_the_default_branch():
    # as observed: GitHub shows the repository a policy, its SECURITY.md (at the root) points to a web page and names
    # no email, and the repository takes no private reports
    gh = FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": {"enabled": False}},
                    owner_answer(owner_type="Organization", policy_url="https://github.com/acme/app/security/policy",
                                 default_branch="20.0", root_policy=True))
    found = repository_contacts("acme/app", None, gh, first_channel=True)
    assert found.security_policy_url == "https://github.com/acme/app/blob/20.0/SECURITY.md"
    assert found.reachable and contact_skip_reason(found) is None and not found.emails
    assert gh.paths == []                                                     # no private reporting request
    full = repository_contacts("acme/app", None, gh)
    assert full.security_advisories == "disabled" and full.reachable
    assert full.to_dict()["security_policy_url"] == "https://github.com/acme/app/blob/20.0/SECURITY.md"
    # a policy outside the root of the default branch: GitHub's policy page
    elsewhere = FakeGitHub({}, owner_answer(policy_url="https://github.com/acme/app/security/policy"))
    assert repository_contacts("acme/app", None, elsewhere).security_policy_url == \
        "https://github.com/acme/app/security/policy"


def test_an_archived_repository_takes_no_private_reports_rather_than_failing_unknown():
    # GitHub answers 422 "Repository must be public and not archived" (two archived repositories): every retry of the
    # repository failed the same way
    found = repository_contacts("acme/app", None, FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": 422}))
    assert found.security_advisories == "disabled" and not found.errors
    assert contact_skip_reason(found) == "no-contact-channel"


def test_the_first_channel_found_is_enough_to_analyze_a_repository(tmp_path):
    root = _repo(tmp_path, {"pyproject.toml": '[project]\nauthors = [{name = "Ann", email = "ann@corp.io"}]\n'})
    gh = FakeGitHub({})
    assert contact_skip_reason(repository_contacts("acme/app", root, gh, first_channel=True)) is None
    assert gh.paths == [] and gh.queries == []                                # the checkout answered
    linked = FakeGitHub({}, owner_answer(socials=[("LINKEDIN", "https://www.linkedin.com/in/ann-owner")]))
    assert contact_skip_reason(repository_contacts("acme/app", None, linked, first_channel=True)) is None
    assert linked.queries and linked.paths == []                              # no private reporting request
    reporting = FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": {"enabled": True}})
    assert contact_skip_reason(repository_contacts("acme/app", None, reporting, first_channel=True)) is None
    assert reporting.paths == ["/repos/acme/app/private-vulnerability-reporting"]


def test_a_lookup_github_did_not_answer_leaves_the_contactability_unknown():
    disabled = {"/repos/acme/app/private-vulnerability-reporting": {"enabled": False}}
    down = FakeGitHub(disabled, GitHubError("GitHub API failed after 5 attempts (server error 502)"))
    found = repository_contacts("acme/app", None, down, first_channel=True)
    assert contact_skip_reason(found) == "contactability-unknown" and "server error 502" in found.errors[0]
    gone = FakeGitHub(disabled, ({"repository": None, "profile": None, "policies": None},
                                 [{"type": "NOT_FOUND", "path": ["repository"],
                                   "message": "Could not resolve to a Repository with the name 'acme/app'."}]))
    found = repository_contacts("acme/app", None, gone, first_channel=True)
    assert contact_skip_reason(found) == "contactability-unknown" and "acme/app" in found.errors[0]


def test_a_spent_github_budget_is_kept_with_its_reset_not_as_an_unanswered_repository():
    from pyspector.online.github import RateLimitExceeded

    spent = FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": RateLimitExceeded(1500.0)})
    found = repository_contacts("acme/app", None, spent, first_channel=True)
    assert contact_skip_reason(found) == "contactability-unknown" and found.retry_after == 1500.0
    graphql_spent = FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": {"enabled": False}},
                               RateLimitExceeded(1200.0))
    found = repository_contacts("acme/app", None, graphql_spent, first_channel=True)
    assert contact_skip_reason(found) == "contactability-unknown" and found.retry_after == 1200.0


def test_the_pipeline_keeps_the_contacts_of_a_repository(tmp_path):
    from types import SimpleNamespace

    from pyspector.online.pipeline import _record_contacts
    from pyspector.online.report import RepoResult

    root = _repo(tmp_path, {"SECURITY.md": "sec@corp.io\n"})
    gh = FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": {"enabled": False}})
    result = RepoResult(repo="acme/app")
    _record_contacts(SimpleNamespace(github=gh), tmp_path, root, "acme/app", result)
    assert result.contacts["security_advisories"] == "disabled" and result.contacts["reachable"]
    assert json.loads((tmp_path / "contacts.json").read_text()) == result.contacts
    assert RepoResult.from_dict(result.to_dict()).contacts == result.contacts
    # a local repository: no GitHub lookup at all
    local = FakeGitHub({})
    _record_contacts(SimpleNamespace(github=local), tmp_path, root, "local:/x", RepoResult(repo="local:/x"))
    assert local.paths == [] and local.queries == []


def test_a_channel_the_contact_check_found_stays_when_github_does_not_answer_the_later_lookup(tmp_path):
    from types import SimpleNamespace

    from pyspector.online.pipeline import _record_contacts
    from pyspector.online.report import RepoResult

    # a repository of the online run: the contact check found the owner's public email, and when its finding was
    # verified GitHub's hourly budget was spent
    gate = repository_contacts("acme/app", None, FakeGitHub({}, owner_answer(email="owner@acme.io")),
                               first_channel=True)
    assert gate.reachable
    spent = FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": 0},
                       GitHubError("GitHub GraphQL answered no data (API rate limit already exceeded for user ID "
                                   "89515805.)"))
    result = RepoResult(repo="acme/app")
    _record_contacts(SimpleNamespace(github=spent), tmp_path, tmp_path, "acme/app", result, known=gate)
    assert result.contacts["reachable"] and result.contacts["security_advisories"] == "unknown"
    assert [c["email"] for c in result.contacts["contact_emails"]] == ["owner@acme.io"]
    # a lookup that answers keeps what it finds, and a definite answer on private reporting wins
    answered = FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": {"enabled": False}},
                          owner_answer(email="owner@acme.io"))
    result = RepoResult(repo="acme/app")
    _record_contacts(SimpleNamespace(github=answered), tmp_path, tmp_path, "acme/app", result, known=gate)
    assert result.contacts["security_advisories"] == "disabled"
    assert [c["email"] for c in result.contacts["contact_emails"]] == ["owner@acme.io"]


def test_the_satori_sync_carries_the_contacts_as_tags_and_report_fields(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import threading

    import pyspector.online.satori as satori_mod
    from pyspector.online.pipeline import _satori_sync
    from pyspector.online.report import RepoResult

    seen = {}

    def fake_sync(document, approved, **kw):
        seen.update(document=document, tags=kw["extra_tags"])
        return satori_mod.SyncResult(success=True)

    monkeypatch.setattr(satori_mod, "synchronize", fake_sync)
    result = RepoResult(repo="acme/app", revision="a" * 40)
    result.contacts = {"security_advisories": "enabled", "reachable": True,
                       "security_policy_url": "https://github.com/acme/app/blob/main/SECURITY.md",
                       "contact_emails": [{"email": "sec@acme.io", "source": "SECURITY.md", "confidence": "security"}]}
    ctx = SimpleNamespace(satori_refused=threading.Event(), options=SimpleNamespace(satori=lambda: object()),
                          run_dir=SimpleNamespace(root=tmp_path), cancelled=lambda: False)
    _satori_sync(ctx, tmp_path, tmp_path, "acme/app", result, {"issues": []}, [])
    tags = dict(seen["tags"])
    assert tags["security_advisories"] == "enabled"
    assert json.loads(tags["repository_contact_emails"])[0]["email"] == "sec@acme.io"
    assert seen["document"]["security_policy_url"].endswith("SECURITY.md") and result.satori["success"]


# --------------------------------------------------------------------------------------------- LinkedIn contacts

@pytest.mark.parametrize("value,canonical", [
    ("https://linkedin.com/in/owner/?trk=github#profile", "https://www.linkedin.com/in/owner"),
    ("https://www.linkedin.com/company/acme", "https://www.linkedin.com/company/acme"),
    ("https://LinkedIn.com/IN/Owner", "https://www.linkedin.com/IN/Owner"),
    ("https://linkedin.com.attacker.invalid/in/owner", None),
    ("https://owner@linkedin.com/in/owner", None),
    ("https://linkedin.com:444/in/owner", None),
    ("https://linkedin.com/feed", None),
    ("https://linkedin.com/in/%2e%2e/feed", None),
    ("https://linkedin.com/in/a%2Fb", None),
    ("https://linkedin.com/in/a%5Cb", None),
    ("https://linkedin.com/in/a%20b", None),
    ("https://linkedin.com/in/a%0Ab", None),
    ("https://linkedin.com/in/a%7Fb", None),
    ("https://linkedin.com/posts/owner", None),
    ("http://linkedin.com/in/owner", None),
    ("https://linkedin.com/in/" + "a" * 2040, None),
    (None, None),
])
def test_linkedin_profile_urls_are_canonicalized_and_hostile_ones_refused(value, canonical):
    from pyspector.online.contacts import public_linkedin_url

    assert public_linkedin_url(value) == canonical


def test_the_owner_linkedin_comes_only_from_the_social_accounts_published_on_github():
    gh = FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": {"enabled": False}}, owner_answer(socials=[
        ("LINKEDIN", "https://linkedin.com/in/ann-owner/?trk=github"),
        ("LINKEDIN", "https://www.LinkedIn.com/in/ann-owner"),                  # the same profile
        ("TWITTER", "https://twitter.com/ann"),
        ("GENERIC", "https://www.linkedin.com/in/someone-else"),                # not published as LinkedIn
        ("LINKEDIN", "https://linkedin.com.attacker.invalid/in/ann"),
    ]))
    found = repository_contacts("acme/app", None, gh)
    assert found.socials == (("linkedin", "https://www.linkedin.com/in/ann-owner", "GitHub owner social account"),)
    assert found.reachable and not found.emails and found.security_advisories == "disabled"
    assert found.to_dict()["contact_socials"] == [{"provider": "linkedin", "url": "https://www.linkedin.com/in/ann-owner",
                                                   "source": "GitHub owner social account"}]


def test_at_most_four_profiles_are_kept_and_an_unanswered_lookup_finds_none():
    many = [("LINKEDIN", "https://www.linkedin.com/in/owner-%d" % i) for i in range(6)]
    assert len(repository_contacts("acme/app", None, FakeGitHub({}, owner_answer(socials=many))).socials) == 4
    down = repository_contacts("acme/app", None, FakeGitHub({}, GitHubError("GitHub API failed after 5 attempts")))
    assert down.socials == () and down.errors
    assert not repository_contacts("acme/app", None, FakeGitHub({})).socials


def test_stored_socials_are_validated_again_and_survive_a_resumed_result(tmp_path):
    from types import SimpleNamespace

    from pyspector.online.contacts import stored_socials
    from pyspector.online.pipeline import _record_contacts
    from pyspector.online.report import RepoResult

    stored = [{"provider": "linkedin", "url": "https://linkedin.com/in/ann", "source": "x" * 200},
              {"provider": "linkedin", "url": "https://owner@linkedin.com/in/ann", "source": "tampered"},
              {"provider": "linkedin", "url": "https://www.linkedin.com/in/ann"},             # no provenance
              "not a contact"]
    assert stored_socials(stored) == (("linkedin", "https://www.linkedin.com/in/ann", "x" * 80),)
    gh = FakeGitHub({}, owner_answer(socials=[("LINKEDIN", "https://linkedin.com/in/ann")]))
    result = RepoResult(repo="acme/app")
    _record_contacts(SimpleNamespace(github=gh), tmp_path, tmp_path, "acme/app", result)
    assert json.loads((tmp_path / "contacts.json").read_text())["contact_socials"][0]["url"] == \
        "https://www.linkedin.com/in/ann"
    assert RepoResult.from_dict(result.to_dict()).contacts["contact_socials"] == result.contacts["contact_socials"]


def test_the_satori_sync_carries_the_linkedin_contacts_as_a_tag_within_its_limit(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import threading

    import pyspector.online.satori as satori_mod
    from pyspector.online.contacts import MAX_SOCIAL_TAG_BYTES
    from pyspector.online.pipeline import _satori_sync
    from pyspector.online.report import RepoResult

    seen = {}

    def fake_sync(document, approved, **kw):
        seen.update(document=document, tags=kw["extra_tags"])
        return satori_mod.SyncResult(success=True)

    monkeypatch.setattr(satori_mod, "synchronize", fake_sync)
    ctx = SimpleNamespace(satori_refused=threading.Event(), options=SimpleNamespace(satori=lambda: object()),
                          run_dir=SimpleNamespace(root=tmp_path), cancelled=lambda: False)
    result = RepoResult(repo="acme/app", revision="a" * 40)
    result.contacts = {"security_advisories": "disabled", "reachable": True, "contact_emails": [],
                       "contact_socials": [{"provider": "linkedin", "url": "https://www.linkedin.com/in/ann",
                                            "source": "GitHub owner social account"},
                                           {"provider": "linkedin", "url": "https://linkedin.com:444/in/eve",
                                            "source": "GitHub owner social account"}]}
    _satori_sync(ctx, tmp_path, tmp_path, "acme/app", result, {"issues": []}, [])
    tags = dict(seen["tags"])
    assert tags["repository_contact_socials"] == ('[{"provider":"linkedin","url":"https://www.linkedin.com/in/ann",'
                                                  '"source":"GitHub owner social account"}]')
    assert seen["document"]["repository_contact_socials"] == json.loads(tags["repository_contact_socials"])
    assert "repository_contact_emails" not in tags
    # four profiles at the URL length limit would exceed the tag limit: the last ones give way
    result.contacts["contact_socials"] = [{"provider": "linkedin", "source": "GitHub owner social account",
                                           "url": "https://www.linkedin.com/in/%s%s" % (c, "a" * 2000)}
                                          for c in "abcd"]
    _satori_sync(ctx, tmp_path, tmp_path, "acme/app", result, {"issues": []}, [])
    tag = dict(seen["tags"])["repository_contact_socials"]
    assert len(tag.encode("utf-8")) <= MAX_SOCIAL_TAG_BYTES and len(json.loads(tag)) == 3
    # no profile: no tag
    result.contacts["contact_socials"] = []
    _satori_sync(ctx, tmp_path, tmp_path, "acme/app", result, {"issues": []}, [])
    assert "repository_contact_socials" not in dict(seen["tags"])


def test_an_online_run_skips_a_repository_nobody_can_be_told_about_before_scanning_it(tmp_path):
    from test_online_pipeline import make_ctx, row, verified_pipeline

    from pyspector.online.pipeline import process_repo

    scanned = []

    def scan(root, **kw):
        scanned.append(root)
        raise RuntimeError("scanned")

    def run(name, github, **opts):
        ctx = make_ctx(tmp_path / name, scan=scan, **opts)
        ctx.github = github
        return process_repo(row("acme/app"), ctx)

    nobody = FakeGitHub({})
    r = run("nobody", nobody)
    assert (r.outcome, r.retryable) == ("skipped", False) and "no contact channel" in r.reason and not scanned
    r = run("unknown", FakeGitHub({}, GitHubError("GitHub API failed after 5 attempts (server error 502)")))
    assert (r.outcome, r.retryable) == ("failed", True) and "server error 502" in r.reason and not scanned
    assert r.retry_after_s == 0
    from pyspector.online.github import RateLimitExceeded
    r = run("spent", FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": RateLimitExceeded(1500.0)}))
    assert (r.outcome, r.retryable, r.retry_after_s) == ("failed", True, 1500.0) and not scanned
    assert "GitHub's API budget is spent" in r.reason
    r = run("reporting", FakeGitHub({"/repos/acme/app/private-vulnerability-reporting": {"enabled": True}}))
    assert "scan failed: RuntimeError: scanned" in r.reason and len(scanned) == 1
    r = run("policy", FakeGitHub({}, owner_answer(policy_url="https://github.com/acme/app/security/policy",
                                                  root_policy=True)))
    assert "scan failed: RuntimeError: scanned" in r.reason and len(scanned) == 2
    unchecked = FakeGitHub({})
    r = run("unchecked", unchecked, analyze_uncontactable=True)
    assert len(scanned) == 3 and unchecked.paths == [] and unchecked.queries == []
    # a reachable repository that verifies keeps every channel for its synchronization
    ctx = make_ctx(tmp_path / "verified", pipeline=verified_pipeline())
    ctx.github = FakeGitHub({}, owner_answer(email="ann@corp.io"))
    r = process_repo(row("acme/app"), ctx)
    assert r.verified and r.contacts["contact_emails"][0]["email"] == "ann@corp.io"
