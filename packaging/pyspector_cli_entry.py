"""Entry point of the PyInstaller one-file ``pyspector`` binary.

Invariants:
* ``multiprocessing.freeze_support()`` runs first, so a spawned child of the frozen binary never
  re-enters the CLI.
* ``pyspector --version`` / ``-V`` (the only argument) works without importing the heavy CLI and
  prints ``pyspector <version>``; the version baked at build time (``_build_info.json``) wins over
  installed-package metadata, which a frozen app usually lacks; the banner and the JSON report's ``tool.version``
  name it too.
* ``pyspector --self-test`` (the only argument) verifies that the bundle carries what the sandbox,
  verification and report code load at run time (Rust core, rules, schemas, probe runtime, LibCST,
  jsonschema) and prints one JSON object; exit code 1 when any check fails.
* Everything else is delegated unchanged to ``pyspector.cli:cli``.
"""
from __future__ import annotations

import json
import multiprocessing
import os
import sys
from typing import Optional

BUILD_INFO_NAME = "_build_info.json"


def baked_version() -> Optional[str]:
    """Version recorded by scripts/release/build_binary.py inside the bundle, if any."""
    base = getattr(sys, "_MEIPASS", None) or os.path.dirname(os.path.abspath(__file__))
    try:
        with open(os.path.join(base, BUILD_INFO_NAME), encoding="utf-8") as handle:
            value = json.load(handle).get("version")
    except (OSError, ValueError, AttributeError):
        return None
    return value if isinstance(value, str) and value else None


def resolved_version() -> str:
    """Baked version, else installed metadata, else ``unknown``."""
    found = baked_version()
    if found:
        return found
    try:
        from importlib.metadata import PackageNotFoundError, version

        try:
            return version("pyspector")
        except PackageNotFoundError:
            return "unknown"
    except ImportError:  # pragma: no cover - importlib.metadata exists on 3.8+
        return "unknown"


def apply_baked_version(found: str) -> None:
    """Make the banner and the JSON report name the baked version: both read installed metadata, which a frozen
    app lacks, and the report's ``tool.version`` must be the release Satori installed."""
    import pyspector.cli as cli_module
    import pyspector.reporting as reporting

    cli_module._get_version = lambda: found  # type: ignore[attr-defined]
    reporting._PYSPECTOR_VERSION = found  # type: ignore[attr-defined]


def self_test() -> dict:
    """Run the bundle self checks; returns ``{"ok": bool, "checks": {name: "ok"|error}}``."""
    checks: dict = {}

    def run(name: str, fn) -> None:
        try:
            fn()
            checks[name] = "ok"
        except Exception as exc:  # report every failing check, not just the first
            checks[name] = "%s: %s" % (type(exc).__name__, exc)

    def rust() -> None:
        import pyspector._rust_core as core  # noqa: F401

    def rules() -> None:
        import importlib.resources as res

        text = res.files("pyspector.rules").joinpath("built-in-rules.toml").read_text(encoding="utf-8")
        if "[[rule]]" not in text:
            raise ValueError("rules file has no [[rule]]")

    def schemas() -> None:
        import importlib.resources as res
        import jsonschema

        raw = res.files("pyspector.schemas").joinpath("report-v2.schema.json").read_text(encoding="utf-8")
        jsonschema.Draft202012Validator.check_schema(json.loads(raw))

    def probe() -> None:
        from pyspector.verify.instrument import prepare

        if "def " not in prepare._runtime_source():
            raise ValueError("probe runtime is empty")

    def libcst_rewrite() -> None:
        import libcst

        libcst.parse_module("x = f(1)\n").code

    def registries() -> None:
        """The pkgutil-discovered registries and the data files they need (a frozen app can silently miss them:
        every verifier/recipe would then degrade to inconclusive/ignored while --version still passes)."""
        import importlib.resources as res

        from pyspector.fix import registry as fix_registry
        from pyspector.verify.adapters.detect import all_adapters
        from pyspector.verify.families.base import all_verifiers, registry_errors

        if len(fix_registry.ids()) < 15:
            raise ValueError("only %d fix operators were discovered" % len(fix_registry.ids()))
        if len(all_verifiers()) < 16 or registry_errors():
            raise ValueError("verifier discovery is incomplete: %s" % (registry_errors() or len(all_verifiers())))
        if len(list(all_adapters())) < 4:
            raise ValueError("framework adapters were not discovered")
        for name in ("attestation-v1", "recipe-exploit-v2", "recipe-fix-v2", "recipe-detection-v2", "finding-v2"):
            json.loads(res.files("pyspector.schemas").joinpath(name + ".schema.json").read_text(encoding="utf-8"))
        for rel in ("server.py", "client.py"):
            if not res.files("pyspector.verify.oracle").joinpath(rel).read_text(encoding="utf-8"):
                raise ValueError("oracle %s is missing" % rel)

    def corpus() -> None:
        from pyspector.evolve import corpus as corpus_mod

        loaded = corpus_mod.load_corpus()
        problems = loaded.validate()
        if problems:
            raise ValueError("the packaged corpus is inconsistent (%d file(s))" % len(problems))
        if not any(r.effective_maturity == "stable" for kind in loaded.recipes.values() for r in kind.values()):
            raise ValueError("the packaged corpus has no stable recipe")

    run("rust_core", rust)
    run("rules", rules)
    run("schemas", schemas)
    run("probe_runtime", probe)
    run("libcst", libcst_rewrite)
    run("registries", registries)
    run("corpus", corpus)
    return {"ok": all(v == "ok" for v in checks.values()), "checks": checks}


def main(argv: Optional[list] = None) -> int:
    """Run the CLI; returns the process exit code."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args in (["--version"], ["-V"]):
        sys.stdout.write("pyspector %s\n" % resolved_version())
        return 0
    if args == ["--self-test"]:
        result = self_test()
        sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
        return 0 if result["ok"] else 1
    from pyspector.cli import cli

    found = baked_version()
    if found:
        apply_baked_version(found)
    cli.main(args=args, prog_name="pyspector", standalone_mode=True)
    return 0


if __name__ == "__main__":
    multiprocessing.freeze_support()
    sys.exit(main())
