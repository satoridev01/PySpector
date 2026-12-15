"""Rule catalog: completeness over every rule and taint sink, verifier/reason invariants, downgrades."""
import importlib
from pathlib import Path

import pytest
import toml

from pyspector.findings import catalog as cat
from pyspector.findings.model import CAUSAL_FAMILIES, CLASSIFICATIONS

RULES_DIR = Path(cat.__file__).resolve().parent.parent / "rules"


def _rule_and_sink_ids():
    rules, sinks = [], []
    for name in ("built-in-rules.toml", "built-in-rules-ai.toml"):
        data = toml.load(str(RULES_DIR / name))
        rules += [r["id"] for r in data["rule"]]
        sinks += [s["vulnerability_id"] for s in data["taint_sink"]]
    return rules, sinks


def test_catalog_covers_every_rule_and_every_taint_sink():
    rules, sinks = _rule_and_sink_ids()
    assert len(rules) >= 190 and len(sinks) >= 80  # guards against reading the wrong files
    catalog = cat.load_catalog()
    assert [i for i in rules if i not in catalog] == []
    assert sorted({i for i in sinks if i not in catalog}) == []
    report = cat.coverage_report()
    assert report.ok, report
    assert report.missing == [] and report.extra == []
    assert report.total_ids == len(set(rules) | set(sinks))


def test_catalog_has_no_entries_for_unknown_ids():
    rules, sinks = _rule_and_sink_ids()
    assert set(cat.load_catalog()) == set(rules) | set(sinks)


def test_every_causal_verifier_is_in_the_allowed_list_and_serves_the_family():
    for entry in cat.load_catalog().values():
        if entry.classification != "causal":
            continue
        assert entry.verifier in cat.ALLOWED_VERIFIERS, entry
        assert entry.family in CAUSAL_FAMILIES, entry
        assert cat.FAMILY_VERIFIERS[entry.family] == entry.verifier, entry


def test_allowed_verifiers_are_exactly_the_contract_set():
    assert set(cat.ALLOWED_VERIFIERS) == {
        "command", "code", "ssti", "deserialization", "dynamic_import", "sql", "orm", "path", "fileops",
        "ssrf", "redirect", "xss", "log", "attribute", "fmt", "password", "xxe", "redos", "nosql", "jwt", "zipslip",
        "cors", "upload",
        "mass_assignment",
    }
    assert set(cat.FAMILY_VERIFIERS) == set(CAUSAL_FAMILIES)


def test_every_static_only_entry_has_a_documented_reason():
    for entry in cat.load_catalog().values():
        assert entry.classification in CLASSIFICATIONS
        assert entry.reason.strip(), entry.id
        if entry.classification != "causal":
            assert len(entry.reason) > 25, entry.id
            assert entry.verifier is None


def test_every_entry_has_family_and_sink_family():
    for entry in cat.load_catalog().values():
        assert entry.family and entry.sink_family
        assert entry.family in CAUSAL_FAMILIES or entry.family in cat.NON_CAUSAL_FAMILIES, entry.id


@pytest.mark.parametrize("rule_id,family,verifier", [
    ("PY102", "command-injection", "command"),
    ("PY103", "command-injection", "command"),
    ("PY001", "code-injection", "code"),
    ("SSTI001", "ssti", "ssti"),
    ("PY107", "deserialization", "deserialization"),
    ("IMPORT825", "dynamic-import", "dynamic_import"),
    ("PY101", "sql-injection", "sql"),
    ("ORM002", "orm-injection", "orm"),
    ("OPEN1149", "path-traversal", "path"),
    ("SYMLINK816", "symlink", "fileops"),
    ("COOKIE_FILE001", "cookie-file", "fileops"),
    ("SSRF_001", "ssrf", "ssrf"),
    ("OPEN_REDIRECT001", "open-redirect", "redirect"),
    ("PY105", "xss", "xss"),
    ("LOG741", "log-injection", "log"),
    ("GETATTR828", "dynamic-attribute", "attribute"),
    ("HASATTR837", "dynamic-attribute", "attribute"),
    ("VARS840", "dynamic-attribute", "attribute"),
    ("DIR849", "dynamic-attribute", "attribute"),
    ("FORMAT864", "unsafe-format", "fmt"),
    ("REPLACE879", "unsafe-format", "fmt"),
    ("TRANSLATE912", "unsafe-format", "fmt"),
    ("PLAIN_PWD001", "plaintext-password", "password"),
    ("REDOS001", "redos", "redos"),
    ("NOSQL001", "nosql-injection", "nosql"),
    ("JWT001", "jwt-forgery", "jwt"),
    ("ZIPSLIP002", "zip-slip", "zipslip"),
    ("ZIPSLIP001", "zip-slip", "zipslip"),
    ("REGEX870", "redos", "redos"),
    ("CORS001", "cross-origin-access", "cors"),
    ("UPLOAD001", "unrestricted-upload", "upload"),
    ("MASS_ASSIGN001", "mass-assignment", "mass_assignment"),
])
def test_causal_mappings_required_by_the_plan(rule_id, family, verifier):
    entry = cat.classify(rule_id)
    assert (entry.classification, entry.family, entry.verifier) == ("causal", family, verifier)


@pytest.mark.parametrize("rule_id", [
    "G101", "G110", "G117", "AI404", "PY201", "PY202", "HASH807", "PY203", "TLS001", "G405", "DJANGO_DEBUG001",
    "G403", "CORS780", "DKR001", "K8S001", "AI101", "AI103", "AI503", "AI904", "RAND810", "ORD1014", "CHR1017",
    "CENTER927", "LJUST930", "RJUST933", "BYTEARRAY1008", "PY104", "ENV_URL001",
    "SER522", "DESER723", "UPLOAD753",
])
def test_known_static_only_rules(rule_id):
    entry = cat.classify(rule_id)
    assert entry.classification == "static-only", rule_id
    assert entry.verifier is None


def test_classify_unknown_rule_is_static_only_and_never_raises():
    entry = cat.classify("NOPE999")
    assert entry.classification == "static-only" and entry.family == "unclassified"
    assert "not present" in entry.reason
    assert cat.get_entry("NOPE999") is None


def test_catalog_is_cached():
    assert cat.load_catalog() is cat.load_catalog()


def test_every_verifier_module_name_is_a_valid_identifier():
    for v in cat.ALLOWED_VERIFIERS:
        assert v.isidentifier(), v


def test_verifier_modules_exist_when_the_families_package_is_present():
    """Cross-package check that only bites once the verify families land (B3)."""
    try:
        pkg = importlib.import_module("pyspector.verify.families")
    except ImportError:
        pytest.skip("pyspector.verify.families not present yet")
    present = {p.stem for p in Path(pkg.__file__).parent.glob("*.py")}
    if not (present & set(cat.ALLOWED_VERIFIERS)):
        pytest.skip("no family verifier modules yet")
    # Once any family module exists, every missing one must be reported rather than silently ignored.
    assert set(cat.ALLOWED_VERIFIERS) <= present | {"base", "__init__"}


# ---- coverage_report on synthetic catalogs --------------------------------------------------

def _synthetic_rules(tmp_path):
    f = tmp_path / "rules.toml"
    f.write_text(
        '[[rule]]\nid = "R1"\n[[rule]]\nid = "R2"\n'
        '[[taint_sink]]\nid = "S1"\nvulnerability_id = "SINKONLY"\nfunction_call = "x"\n')
    return f


def test_coverage_report_flags_missing_bad_verifier_and_missing_reason(tmp_path):
    rules = _synthetic_rules(tmp_path)
    catalog = {
        "R1": cat.CatalogEntry("R1", "command-injection", "s", "causal", "bogus", "r"),
        "R2": cat.CatalogEntry("R2", "hardcoded-secret", "s", "static-only", None, "  "),
        "ZZ": cat.CatalogEntry("ZZ", "ssrf", "s", "causal", "ssrf", "r"),
    }
    report = cat.coverage_report(catalog, [rules])
    assert report.missing == ["SINKONLY"]
    assert report.unknown_verifier == ["R1"]
    assert report.missing_reason == ["R2"]
    assert report.extra == ["ZZ"]
    assert not report.ok


def test_coverage_report_flags_family_verifier_mismatch_and_bad_classification(tmp_path):
    rules = _synthetic_rules(tmp_path)
    catalog = {
        "R1": cat.CatalogEntry("R1", "command-injection", "s", "causal", "sql", "r"),
        "R2": cat.CatalogEntry("R2", "hardcoded-secret", "s", "maybe", None, "r"),
        "SINKONLY": cat.CatalogEntry("SINKONLY", "ssrf", "s", "static-only", "ssrf", "reason"),
    }
    report = cat.coverage_report(catalog, [rules])
    assert len(report.invalid) == 3
    assert not report.ok


def test_coverage_report_honours_a_restricted_allowed_list(tmp_path):
    rules = _synthetic_rules(tmp_path)
    catalog = {
        "R1": cat.CatalogEntry("R1", "command-injection", "s", "causal", "command", "r"),
        "R2": cat.CatalogEntry("R2", "ssti", "s", "causal", "ssti", "r"),
        "SINKONLY": cat.CatalogEntry("SINKONLY", "dos", "s", "static-only", None, "reason"),
    }
    assert cat.coverage_report(catalog, [rules]).ok
    assert cat.coverage_report(catalog, [rules], allowed_verifiers=["command"]).unknown_verifier == ["R2"]


def test_malformed_catalog_raises_a_typed_error(tmp_path):
    bad = tmp_path / "bad.toml"
    bad.write_text("[[entry]]\nid = \n")
    with pytest.raises(cat.CatalogError):
        cat.load_catalog(bad)
    dup = tmp_path / "dup.toml"
    dup.write_text('[[entry]]\nid = "A"\n[[entry]]\nid = "A"\n')
    with pytest.raises(cat.CatalogError):
        cat.load_catalog(dup)
    with pytest.raises(cat.CatalogError):
        cat.load_catalog(tmp_path / "missing.toml")


# ---- finding-level classification --------------------------------------------------------------

CAUSAL = cat.classify("PY103")
STATIC = cat.classify("G101")


@pytest.mark.parametrize("kind", ["http-query", "http-form", "http-json", "http-body", "http-header",
                                  "http-cookie", "http-path", "http-file", "http-any"])
@pytest.mark.parametrize("framework", ["flask", "fastapi", "starlette", "django", "drf", "aiohttp", None, "Flask"])
def test_request_driven_supported_framework_stays_causal(kind, framework):
    res = cat.finding_classification(CAUSAL, kind, framework)
    assert res.classification == "causal" and res.verifier == "command"


@pytest.mark.parametrize("kind", ["cli", "env", "file", "network", "unknown", None, "", "weird"])
def test_non_request_or_missing_source_downgrades_to_static_only(kind):
    res = cat.finding_classification(CAUSAL, kind, "flask")
    assert res.classification == "static-only"
    assert res.verifier is None and res.reason


@pytest.mark.parametrize("framework", ["tornado", "bottle", "pyramid", "sanic", "falcon"])
def test_unsupported_framework_downgrade(framework):
    res = cat.finding_classification(CAUSAL, "http-query", framework)
    assert res.classification == "unsupported-framework"
    assert framework in res.reason and res.verifier is None


def test_non_http_source_wins_over_framework():
    assert cat.finding_classification(CAUSAL, "cli", "tornado").classification == "static-only"


@pytest.mark.parametrize("kind", ["http-query", "cli", None])
@pytest.mark.parametrize("framework", ["flask", "tornado", None])
def test_static_only_is_never_upgraded(kind, framework):
    res = cat.finding_classification(STATIC, kind, framework)
    assert res.classification == "static-only"
    assert res.reason == STATIC.reason
    assert res.verifier is None


def test_unsupported_framework_entry_is_not_upgraded_and_can_still_be_downgraded():
    entry = cat.CatalogEntry("X", "ssrf", "s", "unsupported-framework", None, "needs a tornado adapter")
    assert cat.finding_classification(entry, "http-query", "flask").classification == "unsupported-framework"
    assert cat.finding_classification(entry, "cli", "flask").classification == "static-only"


def test_invalid_catalog_classification_is_treated_as_static_only():
    entry = cat.CatalogEntry("X", "ssrf", "s", "bogus", None, "")
    assert cat.finding_classification(entry, "http-query", "flask").classification == "static-only"


def test_normalize_framework_aliases():
    assert cat.normalize_framework("Starlette") == "fastapi"
    assert cat.normalize_framework("DRF") == "django"
    assert cat.normalize_framework("djangorestframework") == "django"
    assert cat.normalize_framework(" ") is None
    assert cat.normalize_framework(None) is None
    assert cat.normalize_framework("tornado") == "tornado"
