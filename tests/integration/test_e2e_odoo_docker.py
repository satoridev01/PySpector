"""End to end in Docker: a search domain an Odoo model's ``_search`` override evaluates as superuser (``ORM_SUDO001``),
from the real scanner through the Odoo adapter, the official ``odoo:20.0`` image, the sandbox's PostgreSQL service and
the probe at the superuser search.

The scanned tree is an Odoo source tree assembled at test time from the official image (nothing of Odoo is
committed): the core and its launcher, the Python files of every addon the image ships, and in full the addons the
install brings, around an invented addon (``x_rental``, ``tests/fixtures/apps/odoo``): a lease whose current terms (a many2one
that bypasses search access) hold a monthly rent only the settings group reads, users reaching their leases through an
x2many, and the lease's ``_search`` override that rewrites the caller's conditions on the terms with a local callback
searching them as superuser.  The sandbox hides the image's own Odoo: the server runs the tree's code.

The finding is ``verified``: an internal user with nothing but the base user group counts the users whose leases'
terms have a rent above a threshold just below the canary the administrator stored (positive), above it (zero, the
negative control), and is refused the direct search of the rent (``AccessError``).  The same finding on a twin that
searches the terms with the caller's own rights is ``not-reproduced``.

Needs Docker and the ``odoo:20.0`` and ``postgres:16-alpine`` images.
"""
from __future__ import annotations

import ast
import io
import json
import shutil
import subprocess
import tarfile
import warnings
from pathlib import Path

import pytest

from pyspector.findings import enrich
from pyspector.satori_format import jsspector_findings
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.options import VerifyOptions
from pyspector.verify.sandbox.limits import ResourceLimits
from pyspector.verify.sandbox.network import DockerCLI, docker_available

CLI = DockerCLI()
IMAGE = "odoo:20.0"
ADDON = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "odoo" / "x_rental"
SITE = "/usr/lib/python3/dist-packages"
#: what a source checkout without assets and translations holds (the server needs neither to serve JSON-RPC)
EXCLUDE = ["--exclude=*/static/src", "--exclude=*/static/lib", "--exclude=*/static/tests", "--exclude=*/i18n",
           "--exclude=__pycache__"]


def _ready() -> bool:
    try:
        return docker_available(CLI) and all(
            CLI.run(["image", "inspect", image], timeout=30, check=False).returncode == 0
            for image in (IMAGE, "postgres:16-alpine"))
    except Exception:  # pragma: no cover
        return False


pytestmark = pytest.mark.skipif(not _ready(), reason="Docker or the odoo:20.0 / postgres:16-alpine images are missing")


def _untar(root: Path, argv: list) -> None:
    out = subprocess.run(["docker", "run", "--rm"] + argv, capture_output=True, timeout=300, check=True).stdout

    def inside(member: tarfile.TarInfo, path: str):
        try:
            return tarfile.data_filter(member, path)
        except tarfile.FilterError:            # a link to a system file (the image's shared fonts): left out
            return None

    with tarfile.open(fileobj=io.BytesIO(out)) as archive:
        archive.extractall(root, filter=inside)


def _extract(root: Path, members: list, *exclude: str) -> None:
    _untar(root, ["--entrypoint", "tar", IMAGE, "-C", SITE, "-c"] + list(exclude) + EXCLUDE + members)


def odoo_tree(root: Path) -> Path:
    """An Odoo source tree from the official image: the core and ``odoo-bin``, the Python files (manifests included) of
    every addon the image ships (a new database lists them all, and addons import each other's modules), the invented
    addon under ``addons``, and in full the addons its install brings (the adapter's ``install_set``)."""
    from pyspector.verify.adapters.odoo import install_set, scan_tree

    _extract(root, ["odoo"], "--exclude=odoo/addons/*")
    _untar(root, ["--entrypoint", "sh", IMAGE, "-c", "cd %s && find odoo/addons -name '*.py' | tar -c -T -" % SITE])
    launcher = subprocess.run(["docker", "run", "--rm", "--entrypoint", "cat", IMAGE, "/usr/bin/odoo"],
                              capture_output=True, timeout=120, check=True).stdout
    (root / "odoo-bin").write_bytes(launcher)
    (root / "odoo-bin").chmod(0o755)
    shutil.copytree(ADDON, root / "addons" / "x_rental")
    tree = scan_tree(root)
    _extract(root, [tree.addons[m].path for m in install_set(tree, "x_rental")
                    if tree.addons[m].path.startswith("odoo/addons/")])
    return root


def scan_addon(root: Path):
    """The real scanner over the addon's files (paths relative to the tree's root)."""
    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules

    files = []
    for path in sorted((root / "addons").rglob("*.py")):
        code = path.read_text(encoding="utf-8")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            files.append({"file_path": path.relative_to(root).as_posix(), "content": code,
                          "ast_json": json.dumps(ast.parse(code), cls=AstEncoder)})
    issues = list(run_scan(str(root), get_default_rules(), {"exclude": []}, files))
    return enrich.descriptors_from_issues(issues, str(root))


def verify(root: Path, finding):
    options = VerifyOptions(runtime="docker", oracle_wait_s=1.5, max_attempts=4,
                            limits=ResourceLimits(build_timeout_s=900, start_timeout_s=300, request_timeout_s=60))
    return VerificationEngine(root, options).verify([finding])[finding.finding_id]


@pytest.fixture(scope="module")
def tree(tmp_path_factory) -> Path:
    return odoo_tree(tmp_path_factory.mktemp("odoo") / "tree")


@pytest.fixture(scope="module")
def finding(tree):
    found = [d for d in scan_addon(tree) if d.rule_id == "ORM_SUDO001"]
    assert len(found) == 1, [(d.rule_id, d.file_path, d.line_number) for d in scan_addon(tree)]
    return found[0]


def test_the_superuser_search_of_the_callers_domain_is_verified(tree, finding, monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")
    assert finding.classification == "causal" and finding.verifier == "orm"
    assert finding.source.kind == "odoo-rpc" and finding.entry.odoo.model == "x_rental.lease"
    result = verify(tree, finding)
    assert result.outcome == "verified", (result.reason, [a.diagnostic() for a in result.attempts])
    assert result.is_verified() and not result.proof_errors()
    assert result.framework == "odoo" and result.oracle.kind == "protected-field-differential"
    so = result.sink_observation
    assert so.matched_planned_sink and so.carries_canary and so.line == finding.line_number
    params = result.plan.oracle.params
    assert (params["comodel"], params["protected"], params["hop"]["model"], params["hop"]["field"]) == (
        "x_rental.lease.terms", "monthly_rent", "res.users", "x_lease_ids")
    assert result.oracle.data["count"] > 0 and params["above"] < params["canary"] < params["below"]
    controls = {c.name: c for c in result.controls}
    assert controls["negative"].passed and not controls["negative"].effect_observed
    assert controls["direct"].passed and "AccessError" in controls["direct"].detail
    assert any(a.authenticated for a in result.attempts)
    fields = result.to_report_fields("http://app:8069")
    assert fields["exploitation"]["odoo"]["protected_field"] == "monthly_rent"
    script = fields["poc"]["command"]
    assert "/web/session/authenticate" in script and "user.jar" in script and "search_count" in script
    issue = {"rule_id": finding.rule_id, "family": finding.family, "sink_family": finding.sink_family,
             "file_path": finding.file_path, "line_number": finding.line_number, "severity": finding.severity,
             "description": finding.description, "entry": finding.entry.to_dict(), "sink": finding.sink.to_dict()}
    issue.update(fields)
    (published,) = jsspector_findings({"issues": [issue]})
    assert published["title"] == ("Search domain evaluated as superuser (Odoo ORM access bypass) in `_search` of "
                                  "Odoo model `x_rental.lease`")
    assert "/PR:L/" in published["cvss_vector"] and "/VC:H/VI:N/" in published["cvss_vector"]


def test_the_same_search_with_the_callers_rights_is_not_reproduced(tree, finding, tmp_path, monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")
    twin = tmp_path / "tree"
    shutil.copytree(tree, twin)
    lease = twin / "addons" / "x_rental" / "models" / "lease.py"
    text = lease.read_text(encoding="utf-8")
    vulnerable = "].sudo()._search(Domain('id', 'any!', cond.value), active_test=False)"
    # the same search with the caller's rights, spaced so that the call keeps its span (the probe binds the planned
    # call by its position)
    patched = "]._search(Domain('id', 'any!', cond.value),        active_test=False)"
    assert text.count(vulnerable) == 1 and len(patched) == len(vulnerable)
    lease.write_text(text.replace(vulnerable, patched), encoding="utf-8")
    assert not [d for d in scan_addon(twin) if d.rule_id == "ORM_SUDO001"]
    result = verify(twin, finding)
    assert result.outcome == "not-reproduced", (result.outcome, result.reason,
                                                [a.diagnostic() for a in result.attempts])
