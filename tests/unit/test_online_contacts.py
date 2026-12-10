"""How to reach the maintainers of a repository with a verified high/critical finding (``online.contacts``)."""
from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path

import pytest

from pyspector.online.contacts import (contacts_from_checkout, contacts_from_profile, emails_in, merge,
                                       repository_contacts)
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


class FakeGitHub:
    def __init__(self, answers):
        self.answers = answers
        self.paths = []

    def get_json(self, path, params=None, *, bucket="core"):
        self.paths.append(path)
        value = self.answers.get(path, 404)
        if isinstance(value, int):
            raise GitHubError("GitHub API %d" % value, value)
        return value


def _b64(text):
    return base64.b64encode(text.encode()).decode()


def test_github_lookups_pvr_policy_owner_email_and_profile(tmp_path):
    gh = FakeGitHub({
        "/repos/acme/app/private-vulnerability-reporting": {"enabled": True},
        "/repos/acme/app/community/profile": {"files": {"security": {
            "html_url": "https://github.com/acme/.github/blob/main/SECURITY.md",
            "url": "https://api.github.com/repos/acme/.github/contents/SECURITY.md"}}},
        "/repos/acme/.github/contents/SECURITY.md": {"content": _b64("Email security@acme.io")},
        "/users/acme": {"type": "Organization", "email": None},
        "/orgs/acme": {"email": "hello@acme.io"},
        "/repos/acme/acme/readme": {"content": _b64("## Contact\nowner@acme.io\n")},
    })
    found = repository_contacts("acme/app", None, gh)
    assert found.security_advisories == "enabled" and found.reachable
    assert found.security_policy_url == "https://github.com/acme/.github/blob/main/SECURITY.md"
    assert found.emails[0] == ("security@acme.io", "effective SECURITY.md", "security")
    assert {e for e, _, _ in found.emails} == {"security@acme.io", "hello@acme.io", "owner@acme.io"}
    data = found.to_dict()
    assert data["contact_emails"][0] == {"email": "security@acme.io", "source": "effective SECURITY.md",
                                         "confidence": "security"}
    json.dumps(data)


def test_a_foreign_policy_url_is_refused_and_unanswered_pvr_is_unknown():
    gh = FakeGitHub({
        "/repos/acme/app/private-vulnerability-reporting": 500,
        "/repos/acme/app/community/profile": {"files": {"security": {
            "html_url": "https://github.com/evil/app/blob/main/SECURITY.md"}}},
    })
    found = repository_contacts("acme/app", None, gh)
    assert found.security_advisories == "unknown" and found.security_policy_url is None
    assert not found.reachable
    assert repository_contacts("acme/app", None, FakeGitHub({})).security_advisories == "disabled"


def test_the_pipeline_records_contacts_only_for_verified_severe_findings(tmp_path):
    from types import SimpleNamespace

    from pyspector.online.pipeline import _record_contacts, _verified_severe
    from pyspector.online.report import RepoResult

    report = tmp_path / "report.json"
    report.write_text(json.dumps({"issues": [{"severity": "MEDIUM", "exploitation": {"outcome": "verified"}},
                                             {"severity": "HIGH", "exploitation": {"outcome": "not-reproduced"}}]}))
    assert not _verified_severe(report)
    report.write_text(json.dumps({"issues": [{"severity": "Critical", "exploitation": {"outcome": "verified"}}]}))
    assert _verified_severe(report)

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
    assert local.paths == []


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
    gh = FakeGitHub({
        "/repos/acme/app/private-vulnerability-reporting": {"enabled": False},
        "/users/acme/social_accounts": [
            {"provider": "linkedin", "url": "https://linkedin.com/in/ann-owner/?trk=github"},
            {"provider": "linkedin", "url": "https://www.LinkedIn.com/in/ann-owner"},           # the same profile
            {"provider": "twitter", "url": "https://twitter.com/ann"},
            {"provider": "generic", "url": "https://www.linkedin.com/in/someone-else"},       # not published as LinkedIn
            {"provider": "linkedin", "url": "https://linkedin.com.attacker.invalid/in/ann"},
        ],
    })
    found = repository_contacts("acme/app", None, gh)
    assert "/users/acme/social_accounts" in gh.paths
    assert found.socials == (("linkedin", "https://www.linkedin.com/in/ann-owner", "GitHub owner social account"),)
    assert found.reachable and not found.emails and found.security_advisories == "disabled"
    assert found.to_dict()["contact_socials"] == [{"provider": "linkedin", "url": "https://www.linkedin.com/in/ann-owner",
                                                   "source": "GitHub owner social account"}]


def test_at_most_four_profiles_are_kept_and_an_unanswered_lookup_finds_none():
    from pyspector.online.contacts import public_owner_socials

    many = [{"provider": "linkedin", "url": "https://www.linkedin.com/in/owner-%d" % i} for i in range(6)]
    assert len(public_owner_socials(FakeGitHub({"/users/acme/social_accounts": many}), "acme/app")) == 4
    assert public_owner_socials(FakeGitHub({"/users/acme/social_accounts": 500}), "acme/app") == ()
    assert public_owner_socials(FakeGitHub({"/users/acme/social_accounts": {"message": "x"}}), "acme/app") == ()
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
    gh = FakeGitHub({"/users/acme/social_accounts": [{"provider": "linkedin", "url": "https://linkedin.com/in/ann"}]})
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
