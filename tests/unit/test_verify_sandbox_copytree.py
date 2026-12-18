"""safe_copy_project: secret scrubbing, symlink containment, size cap."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from pyspector.verify.sandbox.base import StartError
from pyspector.verify.sandbox.copytree import safe_copy_project


def _w(root: Path, rel: str, text: str = "x") -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    _w(root, "app.py", "print('hi')")
    _w(root, "pkg/__init__.py")
    _w(root, "pkg/credentials.py", "# source file named credentials must survive")
    _w(root, "requirements.txt", "flask")
    _w(root, ".env", "SECRET=1")
    _w(root, ".env.production", "SECRET=2")
    _w(root, ".env.example", "SECRET=")
    _w(root, ".env.sample", "SECRET=")
    _w(root, ".env.template", "SECRET=")
    _w(root, "server.pem")
    _w(root, "tls/private.key")
    _w(root, "id_rsa")
    _w(root, "id_ed25519.pub")
    _w(root, ".npmrc", "//registry:_authToken=abc")
    _w(root, ".pypirc")
    _w(root, ".netrc")
    _w(root, "credentials.json")
    _w(root, ".aws/credentials")
    _w(root, ".ssh/config")
    _w(root, ".git/config")
    _w(root, "node_modules/x/index.js")
    _w(root, "__pycache__/a.pyc")
    _w(root, "myenv/pyvenv.cfg")
    _w(root, "myenv/lib/site.py")
    _w(root, "templates/index.html", "<p>ok</p>")
    return root


def test_scrubs_secrets_and_junk(project: Path, tmp_path: Path) -> None:
    dst = tmp_path / "out"
    manifest = safe_copy_project(project, dst, max_mb=5)
    copied = set(manifest.files)
    assert {"app.py", "pkg/__init__.py", "pkg/credentials.py", "requirements.txt", "templates/index.html",
            ".env.example", ".env.sample", ".env.template"} <= copied
    for gone in (".env", ".env.production", "server.pem", "tls/private.key", "id_rsa", "id_ed25519.pub", ".npmrc",
                 ".pypirc", ".netrc", "credentials.json", ".aws/credentials", ".ssh/config", ".git/config",
                 "node_modules/x/index.js", "__pycache__/a.pyc", "myenv/pyvenv.cfg", "myenv/lib/site.py"):
        assert gone not in copied
        assert not (dst / gone).exists(), gone
    reasons = dict(manifest.skipped)
    assert reasons[".env"] == "env-file"
    assert reasons["server.pem"] == "secret-file"
    assert reasons["myenv"] == "virtualenv"
    assert reasons[".git"] == "excluded-dir"
    assert reasons[".aws"] == "credential-dir" or reasons[".aws"] == "excluded-dir"
    assert (dst / "app.py").read_text() == "print('hi')"


def test_symlink_escape_is_skipped_and_recorded(project: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "host-secret.txt").write_text("TOP SECRET")
    os.symlink(outside / "host-secret.txt", project / "leak.txt")
    os.symlink(outside, project / "leakdir")
    os.symlink("../../etc/passwd", project / "pkg" / "rel-escape")
    dst = tmp_path / "out"
    manifest = safe_copy_project(project, dst, max_mb=5)
    reasons = dict(manifest.skipped)
    assert reasons["leak.txt"] == "symlink-outside-root"
    assert reasons["leakdir"] == "symlink-outside-root"
    assert reasons["pkg/rel-escape"].startswith("symlink-")
    for name in ("leak.txt", "leakdir", "pkg/rel-escape"):
        assert not os.path.lexists(dst / name)
    # nothing in the copy resolves outside the copy
    root = os.path.realpath(dst)
    for dirpath, dirs, files in os.walk(dst):
        for n in dirs + files:
            assert os.path.realpath(os.path.join(dirpath, n)).startswith(root)


def test_internal_symlinks_are_reproduced_relative(project: Path, tmp_path: Path) -> None:
    os.symlink("app.py", project / "alias.py")
    os.symlink("pkg", project / "pkglink")
    os.symlink(".env", project / "env-alias")        # points at a skipped file -> must not be copied
    dst = tmp_path / "out"
    manifest = safe_copy_project(project, dst, max_mb=5)
    assert set(manifest.symlinks) == {"alias.py", "pkglink"}
    assert os.readlink(dst / "alias.py") == "app.py"
    assert (dst / "pkglink" / "__init__.py").exists()
    assert "env-alias" in dict(manifest.skipped)
    assert dict(manifest.skipped)["env-alias"].startswith("symlink-to-skipped")
    assert not os.path.lexists(dst / "env-alias")
    os.symlink("nowhere.txt", project / "dangling")
    manifest2 = safe_copy_project(project, tmp_path / "out2", max_mb=5)
    assert dict(manifest2.skipped)["dangling"] == "symlink-broken"


def test_size_cap_raises_copy_failed(tmp_path: Path) -> None:
    root = tmp_path / "big"
    root.mkdir()
    (root / "blob.bin").write_bytes(b"0" * (2 * 1024 * 1024))
    with pytest.raises(StartError) as exc:
        safe_copy_project(root, tmp_path / "out", max_mb=1)
    assert exc.value.reason == "copy-failed"
    ok = safe_copy_project(root, tmp_path / "out2", max_mb=3)
    assert ok.total_bytes == 2 * 1024 * 1024


def test_file_count_cap_and_missing_source_and_nonempty_dst(tmp_path: Path) -> None:
    root = tmp_path / "many"
    root.mkdir()
    for i in range(5):
        (root / ("f%d.txt" % i)).write_text("x")
    with pytest.raises(StartError) as exc:
        safe_copy_project(root, tmp_path / "o1", max_mb=5, max_files=3)
    assert exc.value.reason == "copy-failed"
    with pytest.raises(StartError):
        safe_copy_project(tmp_path / "does-not-exist", tmp_path / "o2", max_mb=5)
    busy = tmp_path / "busy"
    busy.mkdir()
    (busy / "x").write_text("1")
    with pytest.raises(StartError):
        safe_copy_project(root, busy, max_mb=5)


def test_destination_inside_source_is_not_recursed(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("1")
    dst = root / ".work" / "copy"
    manifest = safe_copy_project(root, dst, max_mb=5)
    assert manifest.files == ["a.py"]
    assert not (dst / ".work").exists()


def test_original_tree_untouched(project: Path, tmp_path: Path) -> None:
    before = sorted(str(p.relative_to(project)) for p in project.rglob("*"))
    safe_copy_project(project, tmp_path / "out", max_mb=5)
    after = sorted(str(p.relative_to(project)) for p in project.rglob("*"))
    assert before == after


def test_include_copies_the_paths_and_the_files_a_pattern_matches_and_still_scrubs_them(tmp_path: Path):
    root = tmp_path / "tree"
    for rel in ("run.py", "core/a.py", "core/sub/b.txt", "addons/one/__init__.py", "addons/one/data/d.xml",
                "addons/one/.env", "addons/two/__init__.py", "addons/two/lib/c.py", "addons/two/data/e.xml",
                "other/x.py"):
        _w(root, rel)
    manifest = safe_copy_project(root, tmp_path / "copy", include=["run.py", "core", "addons/one", "addons/*.py"])
    assert sorted(manifest.files) == ["addons/one/__init__.py", "addons/one/data/d.xml", "addons/two/__init__.py",
                                      "addons/two/lib/c.py", "core/a.py", "core/sub/b.txt", "run.py"]
    assert not (tmp_path / "copy" / "other").exists()


def test_exclude_leaves_out_directories_even_inside_an_included_path(tmp_path: Path):
    root = tmp_path / "tree"
    for rel in ("run.py", "core/a.py", "core/i18n/fr.po", "addons/one/__init__.py", "addons/one/i18n/fr.po",
                "addons/one/i18nx/keep.txt", "addons/two/i18n/x.py"):
        _w(root, rel)
    manifest = safe_copy_project(root, tmp_path / "copy", include=["run.py", "core", "addons/one", "addons/*.py"],
                                 exclude=["core/i18n", "addons/one/i18n/", "addons/two/i18n"])
    assert sorted(manifest.files) == ["addons/one/__init__.py", "addons/one/i18nx/keep.txt", "core/a.py", "run.py"]
    assert not (tmp_path / "copy" / "core" / "i18n").exists()
    # without include, the rest of the tree is copied
    manifest = safe_copy_project(root, tmp_path / "all", exclude=["addons/one"])
    assert "addons/two/i18n/x.py" in manifest.files and not any(f.startswith("addons/one") for f in manifest.files)
