"""Suite-wide setup: the checkout root for non-editable installs, and a guard so no test reaches a real model.

The online pipeline turns the AI lanes and the peer review on whenever the ``claude`` CLI is installed, so a test
that drives it on a developer machine would otherwise call Claude for real (cost, network, nondeterminism).  The
CLI's process runner is replaced by one that refuses; tests that exercise the client inject their own runner.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

# The suite always runs from a source checkout; a non-editable install (CI, the release gates) cannot find the
# checkout's ``corpus/regressions`` and ``tests/fixtures`` from the installed package, so name it explicitly.
os.environ.setdefault("PYSPECTOR_REPO_ROOT", str(Path(__file__).resolve().parents[1]))


@pytest.fixture(autouse=True)
def _no_real_model_calls(monkeypatch):
    from pyspector.llm import claude

    def refuse(argv, prompt, env, cwd, timeout_s):
        raise OSError("real model calls are disabled in the test suite")

    monkeypatch.setattr(claude, "_run", refuse)
    claude.reset_gate()
    yield
    claude.reset_gate()


@pytest.fixture(autouse=True)
def _isolated_peer_precedents(tmp_path_factory, monkeypatch):
    """Peer-review precedents (``online.peer_review.PrecedentStore``) default to ``~/.cache``: nothing a test runs
    may write to the developer's home directory, so each test gets a temporary file instead."""
    monkeypatch.setenv("PYSPECTOR_PEER_PRECEDENTS", str(tmp_path_factory.mktemp("precedents") / "peer-precedents.json"))
