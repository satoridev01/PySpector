"""Work images (project, probe, service, oracle, browser) are removed when the run that used them exits."""
from __future__ import annotations

import stat
from pathlib import Path

from pyspector.verify.sandbox import image as I


def fake_docker(tmp_path: Path, in_use: str = "") -> Path:
    """A ``docker`` that answers ``rmi`` like the real one (an image a container uses is refused)."""
    script = tmp_path / "docker"
    script.write_text("#!/bin/sh\n[ \"$1\" = rmi ] || exit 2\nshift\nfor t in \"$@\"; do\n"
                      "  if [ \"$t\" = \"%s\" ]; then echo \"Error: image is being used\" >&2; else echo \"Untagged: $t\"; fi\n"
                      "done\n" % in_use)
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    (tmp_path / "calls").write_text("")
    return script


def test_the_work_images_of_a_run_are_removed_at_its_end(tmp_path):
    I._WORK_IMAGES.clear()
    for tag in ("pyspector-verify:aa", "pyspector-probe:bb", "pyspector-svc:cc", "pyspector-oracle:dd",
                "pyspector-browser:ee", "python:3.12-slim", "postgres:16-alpine"):
        assert I.note_work_image(tag) == tag
    # official base images are not work images: they stay
    assert sorted(I._WORK_IMAGES) == ["pyspector-browser:ee", "pyspector-oracle:dd", "pyspector-probe:bb",
                                      "pyspector-svc:cc", "pyspector-verify:aa"]
    removed = I.remove_work_images(str(fake_docker(tmp_path, in_use="pyspector-oracle:dd")))
    # an image another live run still uses is not forced out
    assert removed == ["pyspector-browser:ee", "pyspector-probe:bb", "pyspector-svc:cc", "pyspector-verify:aa"]
    assert I._WORK_IMAGES == set() and I.remove_work_images(str(fake_docker(tmp_path))) == []
