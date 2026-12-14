"""The sandbox's ordinary account in a Django app (``_django_launch.account_code``): run43-30d's Django apps whose
sign-up is for staff only (``@login_required`` and ``is_staff`` on ``register_user``) or that have none had no
account the sandbox could log in with."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("django")

SETTINGS = """
SECRET_KEY = "test-only"
INSTALLED_APPS = ["django.contrib.auth", "django.contrib.contenttypes"]
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": %r}}
USE_TZ = True
"""

MANAGE = """
import os
import sys

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "proj_settings")
from django.core.management import execute_from_command_line

execute_from_command_line(sys.argv)
"""


def _manage(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "manage.py", *args], cwd=str(root), capture_output=True, text=True,
                          timeout=120)


def test_the_sandbox_account_is_an_ordinary_user_of_the_projects_user_model(tmp_path: Path):
    from pyspector.verify.adapters._django_launch import account_code
    from pyspector.verify.recipes_runtime import SANDBOX_PASSWORD, SANDBOX_USERNAME

    (tmp_path / "proj_settings.py").write_text(SETTINGS % str(tmp_path / "db.sqlite3"))
    (tmp_path / "manage.py").write_text(MANAGE)
    assert _manage(tmp_path, "migrate", "--noinput").returncode == 0
    for _ in range(2):                                   # a second run finds the account and leaves it as it is
        done = _manage(tmp_path, "shell", "-c", account_code())
        assert done.returncode == 0 and "no sandbox account" not in done.stderr, done.stderr
    check = _manage(tmp_path, "shell", "-c", (
        "from django.contrib.auth import authenticate, get_user_model; "
        "u = authenticate(username=%r, password=%r); "
        "print(u is not None, u.is_staff, u.is_superuser, get_user_model().objects.count())")
        % (SANDBOX_USERNAME, SANDBOX_PASSWORD))
    # (Django 5.2+'s shell first says how many objects it imported)
    assert check.stdout.strip().splitlines()[-1].split() == ["True", "False", "False", "1"], check.stderr


def test_a_schema_without_the_user_table_leaves_the_build_going(tmp_path: Path):
    from pyspector.verify.adapters._django_launch import account_code

    (tmp_path / "proj_settings.py").write_text(SETTINGS % str(tmp_path / "db.sqlite3"))
    (tmp_path / "manage.py").write_text(MANAGE)
    done = _manage(tmp_path, "shell", "-c", account_code())     # no migrate: no auth_user table
    assert done.returncode == 0 and "no sandbox account" in done.stderr
