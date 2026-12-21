"""Official Odoo work images retain the base image they actually use."""

import json
from types import SimpleNamespace

import pytest

from pyspector.telemetry import NullEventLog
from pyspector.verify.sandbox.base import LaunchSpec, StartError
from pyspector.verify.sandbox.docker import DockerPreparedApp
from pyspector.verify.sandbox.image import ensure_project_image
from pyspector.verify.sandbox.limits import ResourceLimits


def _result(*, stdout=b"", returncode=0, err=""):
    return SimpleNamespace(stdout=stdout, returncode=returncode, err=err)


class _Docker:
    def __init__(self, digest, *, needs_pull=False, pull_ok=True):
        self.digest = digest
        self.needs_pull = needs_pull
        self.pull_ok = pull_ok
        self.pulled = False
        self.calls = []

    def run(self, args, **_kwargs):
        self.calls.append(tuple(args))
        if args[:3] == ["image", "inspect", "--format"] and args[-1] == "odoo:20.0":
            value = ["odoo@sha256:" + self.digest] if not self.needs_pull or self.pulled else []
            return _result(stdout=json.dumps(value).encode())
        if args[:3] == ["image", "inspect", "--format"] and args[-1].startswith("pyspector-verify:"):
            return _result(stdout=b"image-id")
        if args == ["pull", "--quiet", "odoo:20.0"]:
            self.pulled = self.pull_ok
            return _result(returncode=0 if self.pull_ok else 1, err="pull failed")
        raise AssertionError(args)


def test_odoo_work_image_cache_changes_with_base_digest_and_evidence_uses_that_digest(tmp_path, monkeypatch):
    monkeypatch.setattr("pyspector.verify.sandbox.image.note_work_image", lambda tag: tag)
    context = tmp_path / "context"
    (context / "app").mkdir(parents=True)
    (context / "app" / "__init__.py").write_text("", encoding="utf-8")
    launch = LaunchSpec(command=["odoo"], base_image="odoo:20.0")
    first_digest, second_digest = "a" * 64, "b" * 64
    first_cli, second_cli = _Docker(first_digest), _Docker(second_digest)

    first = ensure_project_image(first_cli, context, launch, ResourceLimits(), "run", NullEventLog())
    first_dockerfile = (context / "Dockerfile").read_text(encoding="utf-8")
    second = ensure_project_image(second_cli, context, launch, ResourceLimits(), "run", NullEventLog())

    assert first_dockerfile.startswith("FROM odoo@sha256:" + first_digest + "\n")
    assert (context / "Dockerfile").read_text(encoding="utf-8").startswith(
        "FROM odoo@sha256:" + second_digest + "\n")
    assert first.tag != second.tag and first.content_hash != second.content_hash
    assert first.base_image == "odoo@sha256:" + first_digest

    prepared = DockerPreparedApp(first_cli, "run", tmp_path, tmp_path, launch, ResourceLimits(), NullEventLog(),
                                 probe_dir=None, probe_env={}, cancelled=None)
    prepared.image = first
    assert prepared.environment()["base_image_digest"] == first.base_image
    assert prepared.environment()["base_image"] == "odoo:20.0"
    assert sum(call[-1] == "odoo:20.0" for call in first_cli.calls) == 1


def test_odoo_base_without_digest_is_pulled_or_refused(tmp_path, monkeypatch):
    monkeypatch.setattr("pyspector.verify.sandbox.image.note_work_image", lambda tag: tag)
    context = tmp_path / "context"
    (context / "app").mkdir(parents=True)
    launch = LaunchSpec(command=["odoo"], base_image="odoo:20.0")
    cli = _Docker("c" * 64, needs_pull=True)

    image = ensure_project_image(cli, context, launch, ResourceLimits(), "run", NullEventLog())
    assert image.base_image == "odoo@sha256:" + "c" * 64
    assert cli.pulled

    failed = _Docker("d" * 64, needs_pull=True, pull_ok=False)
    with pytest.raises(StartError, match="cannot pull official Odoo image"):
        ensure_project_image(failed, context, launch, ResourceLimits(), "run", NullEventLog())
