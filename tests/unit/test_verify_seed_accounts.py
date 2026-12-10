"""The account an application seeds from its own settings signs in with the sandbox's throw-away credentials."""
from __future__ import annotations

import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from pyspector.verify.adapters.base import RouteSpec
from pyspector.verify.models import RequestSpec
from pyspector.verify.recipes_runtime import SANDBOX_EMAIL, SANDBOX_PASSWORD, SANDBOX_USERNAME
from pyspector.verify.sandbox.base import LaunchSpec
from pyspector.verify.seed_accounts import account_value, apply_seeded_accounts, read_settings, seeded_accounts
from pyspector.verify.session import email_identity, login_steps
from pyspector.findings.model import InputSpec


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")


@pytest.mark.parametrize("settings,expected", [
    ({"ADMIN_USERNAME": "ops", "ADMIN_PASSWORD": None}, [("ADMIN_USERNAME", "ADMIN_PASSWORD", False)]),
    ({"FIRST_SUPERUSER": "root@example.org", "FIRST_SUPERUSER_PASSWORD": "x"},
     [("FIRST_SUPERUSER", "FIRST_SUPERUSER_PASSWORD", True)]),
    ({"PORTAL_ADMIN_EMAIL": None, "PORTAL_ADMIN_PASSWORD": None},
     [("PORTAL_ADMIN_EMAIL", "PORTAL_ADMIN_PASSWORD", True)]),
    # another service's credentials, a password without its identity, a token: nothing
    ({"DB_ADMIN_USER": "x", "DB_ADMIN_PASSWORD": "x", "KEYCLOAK_ADMIN": "x", "KEYCLOAK_ADMIN_PASSWORD": "x"}, []),
    ({"ADMIN_PASSWORD": "x", "ADMIN_TOKEN": "x"}, []),
    # numbered accounts
    ({"ADMIN_1_USERNAME": None, "ADMIN_1_PASSWORD": None}, [("ADMIN_1_USERNAME", "ADMIN_1_PASSWORD", False)]),
])
def test_seeded_account_pairs(settings, expected):
    assert seeded_accounts(settings) == expected


def test_a_setting_shaped_like_a_seeded_accounts_gets_the_sandbox_credential():
    # the numbered admin account an app read from its .env (ADMIN_1_USERNAME / _PASSWORD / _EMAIL)
    assert account_value("ADMIN_1_USERNAME") == SANDBOX_USERNAME and account_value("ADMIN_1_PASSWORD") == SANDBOX_PASSWORD
    assert account_value("ADMIN_1_EMAIL") == SANDBOX_EMAIL
    # the cases above that are no login of the app: another service's credential, a token, a bare identity
    assert account_value("DB_ADMIN_PASSWORD") is None and account_value("ADMIN_TOKEN") is None
    assert account_value("FIRST_SUPERUSER") is None


def test_settings_are_read_from_code_settings_classes_and_env_templates(tmp_path):
    write(tmp_path, "svc/config.py", '''
        import os
        from pydantic_settings import BaseSettings


        class Settings(BaseSettings):
            model_config = {"env_prefix": "PORTAL_"}
            admin_email: str = "owner@example.org"
            admin_password: str


        LEGACY = os.getenv("SUPERUSER_NAME", "root")
    ''')
    write(tmp_path, "svc/.env.example", "SUPERUSER_PASSWORD=change-me  # first login\nOTHER=1\n")
    settings = read_settings(tmp_path)
    assert settings["PORTAL_ADMIN_EMAIL"] == "owner@example.org" and "PORTAL_ADMIN_PASSWORD" in settings
    assert settings["SUPERUSER_PASSWORD"] == "change-me" and "SUPERUSER_NAME" in settings
    assert seeded_accounts(settings) == [("PORTAL_ADMIN_EMAIL", "PORTAL_ADMIN_PASSWORD", True),
                                         ("SUPERUSER_NAME", "SUPERUSER_PASSWORD", False)]


def test_every_launch_seeds_the_sandbox_account(tmp_path):
    write(tmp_path, "app.py", 'import os\nUSER = os.getenv("ADMIN_USERNAME")\nPASSWORD = os.getenv("ADMIN_PASSWORD")\n')
    app = SimpleNamespace(launch=LaunchSpec(command=["x"], env={"ADMIN_PASSWORD": "declared"}),
                          alt_launches=[LaunchSpec(command=["y"])], notes=[])
    assert apply_seeded_accounts(app, tmp_path) == ["ADMIN_USERNAME", "ADMIN_PASSWORD"]
    for launch in (app.launch, app.alt_launches[0]):
        assert launch.env["ADMIN_USERNAME"] == SANDBOX_USERNAME and launch.env["ADMIN_PASSWORD"] == SANDBOX_PASSWORD
    assert any("seeds its own account" in n for n in app.notes)
    bare = SimpleNamespace(launch=LaunchSpec(command=["x"]), alt_launches=[], notes=[])
    write(tmp_path, "app.py", "x = 1\n")
    assert apply_seeded_accounts(bare, tmp_path) == [] and bare.launch.env == {}


def _route(path, fields, body_kind="form"):
    return RouteSpec(path=path, methods=["POST"], handler="h", handler_qualname="h", body_kind=body_kind,
                     params=[InputSpec(name=f, location="form" if body_kind == "form" else "json") for f in fields])


def test_a_username_form_also_signs_in_with_the_email():
    app = SimpleNamespace(routes=[_route("/auth/token", ["username", "password"])])
    steps = login_steps(app)
    assert [s.form["username"] for s in steps] == [[SANDBOX_USERNAME], [SANDBOX_EMAIL]]
    emailed = SimpleNamespace(routes=[_route("/auth/login", ["email", "password"], "json")])
    assert [s.json["email"] for s in login_steps(emailed)] == [SANDBOX_EMAIL]
    assert email_identity(RequestSpec(method="POST", path="/x", json={"email": SANDBOX_EMAIL})) is None
