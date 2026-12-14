"""Completeness of the fix-operator registry against the closed vocabularies.

* ``fix.registry.ids()`` must equal ``evolve.operator_ids.FIX_OPERATORS`` exactly once every operator module
  exists (the work packages land independently, so a *missing* operator skips with a message naming it - but an
  operator that is registered and NOT in the allowlist always fails: recipes could never select it);
* every operator declares the vulnerability classes ``evolve.operator_ids.FIX_OPERATOR_CLASSES`` lists for it;
* every causal family in ``findings.model.CAUSAL_FAMILIES`` has at least one registered operator listing it.
"""
from __future__ import annotations

import re
from typing import List

import pytest

from pyspector.evolve.operator_ids import FIX_OPERATOR_CLASSES, FIX_OPERATORS
from pyspector.findings.model import CAUSAL_FAMILIES
from pyspector.fix import registry

KEBAB = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")


def missing_operators() -> List[str]:
    return sorted(set(FIX_OPERATORS) - set(registry.ids()))


def test_allowlist_and_class_table_are_consistent():
    assert len(set(FIX_OPERATORS)) == len(FIX_OPERATORS)
    assert set(FIX_OPERATOR_CLASSES) == set(FIX_OPERATORS)
    for operator, classes in FIX_OPERATOR_CLASSES.items():
        assert KEBAB.match(operator) and classes and set(classes) <= set(CAUSAL_FAMILIES), operator


def test_no_registered_operator_is_outside_the_allowlist():
    unknown = sorted(set(registry.ids()) - set(FIX_OPERATORS))
    assert unknown == [], "registered fix operators missing from evolve.operator_ids.FIX_OPERATORS: %s" % unknown


def test_registered_operators_declare_the_classes_the_vocabulary_lists():
    for op_id in registry.ids():
        op = registry.get(op_id)
        assert KEBAB.match(op.id)
        assert tuple(sorted(op.families)) == tuple(sorted(FIX_OPERATOR_CLASSES[op.id])), (
            "%s declares %s but evolve.operator_ids lists %s" % (op.id, op.families, FIX_OPERATOR_CLASSES[op.id]))
        assert op.describe(), op.id


def test_registry_ids_equal_the_fix_operator_allowlist_exactly():
    missing = missing_operators()
    if missing:
        pytest.skip("fix operator modules not present yet (work in progress): %s" % ", ".join(missing))
    assert sorted(registry.ids()) == sorted(FIX_OPERATORS)
    assert len(registry.ids()) == len(set(registry.ids()))


def test_every_causal_family_has_a_registered_operator():
    missing = missing_operators()
    if missing:
        pytest.skip("fix operator modules not present yet (work in progress): %s" % ", ".join(missing))
    covered = [f for f in CAUSAL_FAMILIES if f not in registry.AI_FIX_FAMILIES]
    uncovered = [f for f in covered if not any(f in op.families for op in map(registry.get, registry.ids()))]
    assert uncovered == [], "causal families without a fix operator: %s" % uncovered
    for family in covered:
        assert registry.for_family(family), family
    assert set(registry.AI_FIX_FAMILIES) <= set(CAUSAL_FAMILIES)


def test_operators_of_the_families_handled_so_far_are_registered():
    """Independent of the other work packages: the families whose operators exist must resolve."""
    for op_id in registry.ids():
        for family in registry.get(op_id).families:
            assert registry.get(op_id) in registry.for_family(family)
