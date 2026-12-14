"""A monorepo's own packages are installed from where the project declares them, not looked up on the package
index (which has none of them): uv workspace members (``{ workspace = true }``), uv and Poetry ``path`` sources -
the forms 15 of 20 run43-30d repositories sampled whose install failed with ``No matching distribution`` declare."""
from __future__ import annotations

import textwrap
from pathlib import Path

from pyspector.verify.adapters import common as C


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text))


def synthesized(root: Path, app_dir: str) -> list:
    return C.synthesize_requirements(C.collect_dependencies(root, app_dir)).split()


def workspace(root: Path) -> None:
    write(root, "pyproject.toml", '''
        [tool.uv.workspace]
        members = ["core", "api", "packages/*"]
        exclude = ["packages/scratch"]
    ''')
    write(root, "core/pyproject.toml", '''
        [project]
        name = "fact-core"
        dependencies = ["pydantic>=2", "fact-shared"]

        [tool.uv.sources]
        fact-shared = { workspace = true }
    ''')
    write(root, "packages/shared/pyproject.toml", '''
        [project]
        name = "fact_shared"
        dependencies = ["httpx"]
    ''')
    write(root, "packages/scratch/pyproject.toml", '''
        [project]
        name = "fact-scratch"
    ''')


def test_a_workspace_member_and_the_members_it_needs_install_from_the_checkout(tmp_path):
    workspace(tmp_path)
    write(tmp_path, "api/pyproject.toml", '''
        [project]
        name = "fact-api"
        dependencies = ["fact-core", "fastapi[standard]"]

        [tool.uv.sources]
        fact-core = { workspace = true }
    ''')
    lines = synthesized(tmp_path, "api")
    assert "../core" in lines and "../packages/shared" in lines and "fastapi[standard]" in lines
    assert not {"fact-core", "fact-shared"} & set(lines)


def test_the_workspace_roots_sources_apply_to_a_member(tmp_path):
    workspace(tmp_path)
    write(tmp_path, "pyproject.toml", '''
        [tool.uv.workspace]
        members = ["core", "api", "packages/*"]
        exclude = ["packages/scratch"]

        [tool.uv.sources]
        fact-core = { workspace = true }
    ''')
    write(tmp_path, "api/pyproject.toml", '''
        [project]
        name = "fact-api"
        dependencies = ["fact-core"]
    ''')
    assert "../core" in synthesized(tmp_path, "api")


def test_a_uv_path_source_installs_from_that_directory(tmp_path):
    write(tmp_path, "ai/pyproject.toml", '''
        [project]
        name = "cqa-ai"
    ''')
    write(tmp_path, "backend/pyproject.toml", '''
        [project]
        name = "cqa-backend"
        dependencies = ["cqa-ai", "flask"]

        [tool.uv.sources]
        cqa-ai = { path = "../ai", editable = true }
    ''')
    assert synthesized(tmp_path, "backend") == ["../ai", "flask"]


def test_a_poetry_path_dependency_installs_the_pep621_requirement_with_its_extras(tmp_path):
    write(tmp_path, "clients/python/pyproject.toml", '''
        [project]
        name = "relay-client"
    ''')
    write(tmp_path, "pyproject.toml", '''
        [project]
        name = "relay"
        dependencies = ["relay-client[ws]>=0.7.0,<0.8", "flask>=3"]

        [tool.poetry.dependencies]
        relay-client = { path = "clients/python", develop = true }
    ''')
    lines = synthesized(tmp_path, ".")
    assert "./clients/python[ws]" in lines and "flask>=3" in lines
    assert not any(line.startswith("relay-client") for line in lines)


def test_a_path_outside_the_checkout_is_left_out_and_an_unknown_member_stays_a_name(tmp_path):
    write(tmp_path, "pyproject.toml", '''
        [project]
        name = "app"
        dependencies = ["sibling", "ghost", "flask"]

        [tool.uv.workspace]
        members = []

        [tool.uv.sources]
        sibling = { path = "../sibling-repo" }
        ghost = { workspace = true }
    ''')
    assert synthesized(tmp_path, ".") == ["ghost", "flask"]


def test_a_local_reference_keeps_the_requirements_out_of_the_early_layer(tmp_path):
    from pyspector.verify.sandbox.image import _requirements_can_be_layered

    workspace(tmp_path)
    write(tmp_path, "api/pyproject.toml", '''
        [project]
        name = "fact-api"
        dependencies = ["fact-core"]

        [tool.uv.sources]
        fact-core = { workspace = true }
    ''')
    (tmp_path / "api/pyspector_requirements.txt").write_text(
        C.synthesize_requirements(C.collect_dependencies(tmp_path, "api")))
    assert not _requirements_can_be_layered(tmp_path, ["api/pyspector_requirements.txt"])


def test_a_path_source_with_nothing_pip_can_install_is_left_out(tmp_path):
    (tmp_path / "vendor/billing-api").mkdir(parents=True)            # a submodule the clone left empty
    write(tmp_path, "pyproject.toml", '''
        [project]
        name = "billing-server"
        dependencies = ["billing-api", "fastapi"]

        [tool.uv.sources]
        billing-api = { path = "vendor/billing-api" }
    ''')
    assert synthesized(tmp_path, ".") == ["fastapi"]
