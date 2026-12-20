"""Data-guided scheduling: which applicable recipes to try first, and how many attempts each gets.

Ranking uses :func:`pyspector.evolve.stats.expected_utility` - *smoothed success rate x applicability
confidence / expected cost* - so a recipe with two lucky successes can never dominate and an untried
recipe is neither ignored nor trusted blindly.

Invariants

* Deterministic: ties are broken by recipe id; the same inputs always give the same plan.
* **Native fallback**: the returned plan always ends with the native plan (id ``native``); the budget
  limits recipes only, never the native strategies.
* **Cold start**: a recipe without recorded attempts is scored with the neutral prior success rate and
  the *native* cost (not the pessimistic stats default), discounted by ``cold_start_discount`` so
  proven recipes outrank untried ones of equal confidence.
* **Family diversity**: slots are reserved per applicability group (class + entry shape + flow shape)
  before the remaining slots go to the best of everything, so a popular generic recipe cannot crowd out
  a rarer, semantically more precise one.
* ``allocate_attempts`` splits an attempt budget proportionally to utility (largest remainder), always
  leaving the native plan a reserve.

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from pyspector.evolve import stats as stats_mod
from pyspector.evolve.stats import RecipeStats

NATIVE_ID = "native"
DEFAULT_NATIVE_COST_S = 120.0

__all__ = ["RankedItem", "SchedulePlan", "rank_recipes", "allocate_attempts", "applicability_confidence", "group_key",
           "NATIVE_ID"]


@dataclass(frozen=True)
class RankedItem:
    recipe_id: str
    kind: str
    group: str
    utility: float
    confidence: float
    cost_s: float
    success_rate: float
    cold_start: bool
    reason: str                  # top-utility | diversity-reserve | native-fallback

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class SchedulePlan:
    items: List[RankedItem] = field(default_factory=list)          # recipes in order, native plan last
    dropped: List[Tuple[str, str]] = field(default_factory=list)   # (recipe id, reason)
    budget: int = 0

    @property
    def native(self) -> RankedItem:
        return self.items[-1]

    @property
    def recipes(self) -> List[RankedItem]:
        return self.items[:-1]

    def ids(self) -> List[str]:
        return [i.recipe_id for i in self.items]

    def to_dict(self) -> Dict[str, Any]:
        return {"items": [i.to_dict() for i in self.items], "dropped": [list(d) for d in self.dropped], "budget": self.budget}


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def group_key(recipe: Mapping[str, Any]) -> str:
    app = recipe.get("applicability") if isinstance(recipe.get("applicability"), Mapping) else {}
    return "|".join(str(app.get(k) or "*") for k in ("class", "entry_shape", "flow_shape"))


def applicability_confidence(recipe: Mapping[str, Any], match: Any = None) -> float:
    """Confidence in [0.1, 1.0] that the recipe applies: grows with specificity; ambiguous or
    unresolved targets and deferred (unverified) constraints reduce it.  ``match`` may be a
    :class:`pyspector.evolve.matching.MatchResult`, a number in [0, 1] or ``None``."""
    if isinstance(match, (int, float)) and not isinstance(match, bool):
        return max(0.1, min(1.0, float(match)))
    specificity = getattr(match, "specificity", None)
    if specificity is None:
        from pyspector.evolve import matching

        try:
            specificity = matching.specificity(recipe)
        except Exception:
            specificity = 0
    confidence = min(1.0, 0.4 + 0.1 * int(specificity))
    if match is not None:
        if not getattr(match, "materializable", True):
            confidence *= 0.75
        deferred = len(getattr(match, "deferred_preconditions", ())) + len(getattr(match, "deferred_negative_constraints", ()))
        confidence *= max(0.5, 1.0 - 0.05 * deferred)
    return max(0.1, min(1.0, confidence))


def _as_stats(raw: Any, kind: str) -> Optional[RecipeStats]:
    if raw is None:
        return None
    if isinstance(raw, RecipeStats):
        return raw
    if isinstance(raw, Mapping):
        rs = RecipeStats(kind=kind)
        for name in ("matched", "attempted", "sink_reached", "oracle_verified", "accelerated", "fix_materialized",
                     "fix_proven", "detected", "timed_out", "regressions", "false_matches", "independent_shapes"):
            try:
                setattr(rs, name, max(0, int(raw.get(name, 0) or 0)))
            except (TypeError, ValueError):
                pass
        try:
            rs.duration_s = max(0.0, float(raw.get("duration_s", 0.0) or 0.0))
        except (TypeError, ValueError):
            pass
        return rs
    raise TypeError("stats values must be RecipeStats or mappings")


def _normalise(applicable: Iterable[Any]) -> List[Tuple[Mapping[str, Any], float]]:
    out: List[Tuple[Mapping[str, Any], float]] = []
    seen = set()
    for item in applicable:
        if isinstance(item, tuple):
            recipe, hint = item[0], item[1] if len(item) > 1 else None
        else:
            recipe, hint = item, None
        if not isinstance(recipe, Mapping) or not recipe.get("id"):
            continue
        rid = str(recipe["id"])
        if rid in seen:
            continue
        seen.add(rid)
        out.append((recipe, applicability_confidence(recipe, hint)))
    return out


# --------------------------------------------------------------------------------------------
# ranking
# --------------------------------------------------------------------------------------------

def rank_recipes(
    applicable: Iterable[Any],
    stats: Optional[Mapping[str, Any]] = None,
    *,
    budget: int,
    native_cost: float = DEFAULT_NATIVE_COST_S,
    reserve_fraction: float = 0.5,
    cold_start_discount: float = 0.8,
) -> SchedulePlan:
    """Order the applicable recipes for one finding (``applicable``: recipes, ``(recipe, MatchResult)``
    or ``(recipe, confidence)`` pairs; ``stats``: recipe id -> ``RecipeStats`` or persisted stats dict).

    At most ``budget`` recipes are selected (``budget <= 0`` selects none); the native plan is always
    appended last.  See the module docstring for the guarantees."""
    stats = stats or {}
    cost_native = max(1.0, float(native_cost))
    scored: List[Tuple[float, str, RankedItem]] = []
    for recipe, confidence in _normalise(applicable):
        rid = str(recipe["id"])
        kind = str(recipe.get("kind", "exploit"))
        rs = _as_stats(stats.get(rid), kind)
        cold = rs is None or rs.attempted == 0
        if cold:
            rate = stats_mod.smoothed_success_rate(None)
            cost = cost_native
            utility = rate * confidence / cost * max(0.0, min(1.0, cold_start_discount))
        else:
            rate = stats_mod.smoothed_success_rate(rs)
            cost = stats_mod.expected_cost_s(rs)
            utility = stats_mod.expected_utility(rs, confidence=confidence)
        item = RankedItem(rid, kind, group_key(recipe), utility, confidence, cost, rate, cold, "top-utility")
        scored.append((utility, rid, item))
    scored.sort(key=lambda t: (-t[0], t[1]))

    plan = SchedulePlan(budget=max(0, int(budget)))
    chosen: List[RankedItem] = []
    if plan.budget > 0:
        top = {t[2].recipe_id for t in scored[:plan.budget]}
        reps: Dict[str, RankedItem] = {}
        for _, _, item in scored:
            reps.setdefault(item.group, item)
        ordered_reps = sorted(reps.values(), key=lambda i: (-i.utility, i.recipe_id))
        slots = min(len(ordered_reps), max(1, int(math.ceil(plan.budget * max(0.0, min(1.0, reserve_fraction))))))
        picked = {i.recipe_id for i in ordered_reps[:slots]}
        for _, rid, item in scored:
            if len(picked) >= plan.budget:
                break
            picked.add(rid)
        for _, rid, item in scored:
            if rid in picked:
                reason = "top-utility" if rid in top else "diversity-reserve"
                chosen.append(RankedItem(item.recipe_id, item.kind, item.group, item.utility, item.confidence,
                                         item.cost_s, item.success_rate, item.cold_start, reason))
            else:
                plan.dropped.append((rid, "over-budget"))
    else:
        plan.dropped.extend((rid, "over-budget") for _, rid, _ in scored)
    native_rate = stats_mod.smoothed_success_rate(None)
    native = RankedItem(NATIVE_ID, "native", "native", native_rate / cost_native, 1.0, cost_native, native_rate, True,
                        "native-fallback")
    plan.items = chosen + [native]
    return plan


# --------------------------------------------------------------------------------------------
# attempt budget
# --------------------------------------------------------------------------------------------

def allocate_attempts(plan: SchedulePlan, total_attempts: int, *, native_reserve: int = 1, min_per_recipe: int = 1
                      ) -> Dict[str, int]:
    """Split ``total_attempts`` over the plan: the native plan first gets its reserve, every selected
    recipe (best first) its minimum while attempts last, the rest proportionally to utility with the
    largest-remainder rule (ties by id).  The values always sum to ``max(0, total_attempts)``."""
    total = max(0, int(total_attempts))
    out: Dict[str, int] = {i.recipe_id: 0 for i in plan.items}
    if total == 0:
        return out
    native_n = min(max(0, int(native_reserve)), total)
    out[NATIVE_ID] = native_n
    remaining = total - native_n
    recipes = plan.recipes
    if not recipes:
        out[NATIVE_ID] += remaining
        return out
    minimum = max(0, int(min_per_recipe))
    funded = recipes if minimum == 0 else recipes[:remaining // minimum]
    for item in funded:
        out[item.recipe_id] = minimum
    remaining -= minimum * len(funded)
    if remaining <= 0:
        return out
    weights = {i.recipe_id: max(i.utility, 0.0) for i in funded} if funded else {i.recipe_id: max(i.utility, 0.0) for i in recipes}
    wsum = sum(weights.values())
    if wsum <= 0:
        weights = {k: 1.0 for k in weights}
        wsum = float(len(weights))
    shares = {k: remaining * w / wsum for k, w in weights.items()}
    base = {k: int(math.floor(v)) for k, v in shares.items()}
    leftover = remaining - sum(base.values())
    for k in sorted(shares, key=lambda k: (-(shares[k] - base[k]), k))[:leftover]:
        base[k] += 1
    for k, v in base.items():
        out[k] += v
    return out
