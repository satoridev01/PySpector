"""Whole stable diffs, tree copies (symlink safe, mode preserving) and snapshot/restore."""
from __future__ import annotations

import os
import stat

import pytest

from pyspector.fix import diffing
from pyspector.fix.treecopy import (
    TreeCopy,
    TreeCopyError,
    copy_tree,
    file_digests,
    remove_tree,
    restore_files,
    snapshot_files,
    write_file_atomic,
)
from test_fix_support import apply_unified_diff

pytestmark_posix = pytest.mark.skipif(os.name != "posix", reason="POSIX modes/symlinks")


# -- diffing ---------------------------------------------------------------------------------

def test_unified_diff_headers_are_stable_and_posix():
    d = diffing.unified_diff("a\nb\n", "a\nc\n", "./pkg\\mod.py")
    assert d.splitlines()[:2] == ["--- a/pkg/mod.py", "+++ b/pkg/mod.py"]
    assert "\t" not in d.splitlines()[0]
    assert d == diffing.unified_diff("a\nb\n", "a\nc\n", "pkg/mod.py")
    assert diffing.unified_diff("same\n", "same\n", "x.py") == ""


def test_diff_roundtrips_for_many_shapes():
    cases = [
        ("a\nb\nc\n", "a\nB\nc\n"),
        ("a\nb\nc", "a\nb\nc\nd"),              # missing EOL becomes present
        ("a\nb\nc\n", "a\nb\nc"),               # present EOL becomes missing
        ("a\r\nb\r\n", "a\r\nX\r\n"),           # CRLF
        ("", "new\n"),
        ("gone\n", ""),
        ("\n".join(str(i) for i in range(200)) + "\n", "\n".join(str(i) if i % 37 else "x" for i in range(200)) + "\n"),
        ("l1\x0cformfeed\nl2\n", "l1\x0cformfeed\nL2\n"),   # form feed is not a line break
        ("a b\nc\n", "a b\nC\n"),                 # nor is U+2028
    ]
    for old, new in cases:
        diff = diffing.unified_diff(old, new, "f.py")
        assert diff and diff.endswith("\n")
        assert apply_unified_diff(old, diff) == new, (old, new, diff)


def test_no_newline_marker_and_crlf_preserved():
    d = diffing.unified_diff("a\nb", "a\nc", "f.py")
    assert d.count("\\ No newline at end of file") == 2
    crlf = diffing.unified_diff("a\r\nb\r\n", "a\r\nc\r\n", "f.py")
    assert "-b\r\n" in crlf and "+c\r\n" in crlf


def test_diff_is_never_truncated():
    old = "".join("line %d\n" % i for i in range(20000))
    new = "".join("LINE %d\n" % i for i in range(20000))
    d = diffing.unified_diff(old, new, "big.py")
    assert d.count("\n+LINE ") + (1 if d.startswith("+LINE") else 0) >= 20000 - 1
    assert apply_unified_diff(old, d) == new
    assert diffing.diff_stats(d) == (1, 20000, 20000)


def test_new_and_deleted_file_headers_and_multi_file_order():
    new_file = diffing.unified_diff(None, "x\n", "n.py")
    assert new_file.startswith("--- /dev/null\n+++ b/n.py\n@@ -0,0 +1 @@")
    deleted = diffing.unified_diff("x\n", None, "d.py")
    assert deleted.startswith("--- a/d.py\n+++ /dev/null\n")
    multi = diffing.multi_file_diff([("z.py", "a\n", "b\n"), ("a.py", "a\n", "b\n"), ("m.py", "q\n", "q\n")])
    assert diffing.diff_paths(multi) == ["a.py", "z.py"]
    assert diffing.diff_stats(multi) == (2, 2, 2)


def test_changed_ranges_and_touches_lines():
    old = "a\nb\nc\nd\n"
    new = "a\nB\nc\nd\ne\n"
    assert diffing.changed_ranges(old, new) == [(2, 2), (5, 4)]
    assert diffing.touches_lines(old, new, 2, 2)
    assert not diffing.touches_lines(old, new, 3, 4)
    assert not diffing.touches_lines(old, old, 1, 4)
    assert diffing.touches_lines("a\n", "", 1, 1)
    assert diffing.split_lines("a\r\nb\rc\nd") == ["a\r\n", "b\r", "c\n", "d"]


# -- treecopy --------------------------------------------------------------------------------

def make_tree(root):
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "mod.py").write_text("x = 1\n")
    (root / "run.sh").write_text("#!/bin/sh\necho hi\n")
    os.chmod(root / "run.sh", 0o755)
    (root / ".env").write_text("A=1\n")
    (root / "module.pyc").write_bytes(b"\x00")
    for ignored in (".git", "__pycache__", "node_modules", ".pytest_cache", "venv", ".venv"):
        (root / ignored).mkdir()
        (root / ignored / "junk.txt").write_text("junk")
    (root / "myenv").mkdir()
    (root / "myenv" / "pyvenv.cfg").write_text("home = /usr\n")
    (root / "myenv" / "lib.py").write_text("y = 1\n")
    (root / "pkg" / "__pycache__").mkdir()
    (root / "pkg" / "__pycache__" / "mod.cpython-311.pyc").write_bytes(b"\x00")


@pytestmark_posix
def test_copy_tree_ignores_vcs_venv_and_pycache_but_keeps_modes_and_dotenv(tmp_path):
    src = tmp_path / "src"
    make_tree(src)
    dst = tmp_path / "dst"
    stats = copy_tree(src, dst)
    names = sorted(p.relative_to(dst).as_posix() for p in dst.rglob("*") if p.is_file())
    assert names == [".env", "pkg/mod.py", "run.sh"]
    assert stat.S_IMODE((dst / "run.sh").stat().st_mode) & 0o111
    assert (dst / "pkg" / "mod.py").read_text() == "x = 1\n"
    skipped = {rel for rel, _ in stats.skipped}
    assert {".git", "venv", ".venv", "myenv", "node_modules"} <= skipped
    assert stats.files == 3


@pytestmark_posix
def test_symlinks_inside_are_relative_outside_and_dangling_are_skipped(tmp_path):
    src = tmp_path / "src"
    (src / "d").mkdir(parents=True)
    (src / "real.py").write_text("v = 1\n")
    (src / "d" / "inside.py").symlink_to("../real.py")
    (src / "dirlink").symlink_to("d")
    outside = tmp_path / "secret.txt"
    outside.write_text("secret")
    (src / "escape.txt").symlink_to(outside)
    (src / "abs.txt").symlink_to(str(outside))
    (src / "dangling").symlink_to("nowhere")
    (src / "tolink").symlink_to(src / ".git")
    dst = tmp_path / "dst"
    stats = copy_tree(src, dst)
    assert os.path.islink(dst / "d" / "inside.py") and not os.path.isabs(os.readlink(dst / "d" / "inside.py"))
    assert (dst / "d" / "inside.py").read_text() == "v = 1\n"
    assert os.path.islink(dst / "dirlink") and (dst / "dirlink" / "inside.py").read_text() == "v = 1\n"
    for name in ("escape.txt", "abs.txt", "dangling", "tolink"):
        assert not os.path.lexists(dst / name), name
    assert {r for r, _ in stats.skipped} >= {"escape.txt", "abs.txt", "dangling"}
    # nothing in the copy resolves outside the copy
    for p in dst.rglob("*"):
        assert str(p.resolve()).startswith(str(dst.resolve()))


def test_copy_tree_leaves_out_the_excluded_paths(tmp_path):
    src = tmp_path / "src"
    for rel in ("addon/i18n/fr.po", "addon/models.py", "notes.txt"):
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_text("x\n")
    stats = copy_tree(src, tmp_path / "dst", exclude=["addon/i18n", "notes.txt", "..", "/", "."])
    copied = sorted(p.relative_to(tmp_path / "dst").as_posix() for p in (tmp_path / "dst").rglob("*") if p.is_file())
    assert copied == ["addon/models.py"]
    assert ("addon/i18n", "excluded") in stats.skipped and ("notes.txt", "excluded") in stats.skipped


def test_copy_tree_errors(tmp_path):
    with pytest.raises(TreeCopyError, match="not a directory"):
        copy_tree(tmp_path / "missing", tmp_path / "d")
    src = tmp_path / "s"
    src.mkdir()
    (src / "a.txt").write_text("x" * 2048)
    busy = tmp_path / "busy"
    busy.mkdir()
    (busy / "f").write_text("")
    with pytest.raises(TreeCopyError, match="not empty"):
        copy_tree(src, busy)
    with pytest.raises(TreeCopyError, match="MB copy limit"):
        copy_tree(src, tmp_path / "small", max_mb=0.001)
    with pytest.raises(TreeCopyError, match="file copy limit"):
        (src / "b.txt").write_text("y")
        copy_tree(src, tmp_path / "few", max_files=1)


def test_destination_inside_source_is_not_recursed(tmp_path):
    src = tmp_path / "s"
    src.mkdir()
    (src / "a.py").write_text("1\n")
    dst = src / "inner_copy"
    stats = copy_tree(src, dst)
    assert (dst / "a.py").exists() and not (dst / "inner_copy").exists()
    assert ("inner_copy", "destination") in stats.skipped


def test_treecopy_context_manager_cleans_up(tmp_path):
    src = tmp_path / "s"
    src.mkdir()
    (src / "a.py").write_text("1\n")
    parent = tmp_path / "work"
    parent.mkdir()
    with TreeCopy(src, parent=parent) as tc:
        assert (tc.path / "a.py").read_text() == "1\n"
        (tc.path / "a.py").write_text("changed\n")
        os.chmod(tc.path / "a.py", 0o444)         # read-only files are still removed
        holder = tc.path.parent
        assert holder.exists()
    assert not holder.exists() and list(parent.iterdir()) == []
    assert (src / "a.py").read_text() == "1\n"    # the source is never modified


def test_treecopy_failure_cleans_up(tmp_path):
    parent = tmp_path / "work"
    parent.mkdir()
    with pytest.raises(TreeCopyError):
        with TreeCopy(tmp_path / "missing", parent=parent):
            pass
    assert list(parent.iterdir()) == []


def test_snapshot_restore_and_digests(tmp_path):
    (tmp_path / "a.py").write_bytes(b"one")
    snap = snapshot_files(tmp_path, ["a.py", "missing.py"])
    assert snap == {"a.py": b"one", "missing.py": None}
    (tmp_path / "a.py").write_bytes(b"two")
    (tmp_path / "missing.py").write_bytes(b"created")
    restore_files(tmp_path, snap)
    assert (tmp_path / "a.py").read_bytes() == b"one" and not (tmp_path / "missing.py").exists()
    digests = file_digests(tmp_path, ["a.py", "missing.py"])
    assert digests["missing.py"] is None and len(digests["a.py"]) == 64
    with pytest.raises(TreeCopyError, match="escapes"):
        snapshot_files(tmp_path, ["../x"])


@pytestmark_posix
def test_write_file_atomic_keeps_mode_and_breaks_hardlinks(tmp_path):
    a = tmp_path / "a.sh"
    a.write_text("old")
    os.chmod(a, 0o755)
    link = tmp_path / "link.sh"
    os.link(a, link)
    write_file_atomic(a, b"new")
    assert a.read_bytes() == b"new" and link.read_bytes() == b"old"       # the hard link kept the old content
    assert stat.S_IMODE(a.stat().st_mode) == 0o755
    write_file_atomic(tmp_path / "sub" / "n.py", b"x")
    assert (tmp_path / "sub" / "n.py").read_bytes() == b"x"
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".pyspector-")]


def test_remove_tree_never_raises(tmp_path):
    remove_tree(tmp_path / "does-not-exist")
