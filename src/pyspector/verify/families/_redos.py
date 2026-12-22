"""Attack strings for a regular expression that backtracks catastrophically (ReDoS), found by measuring.

Purpose
    The ``redos`` verifier needs, for one pattern the app matches request data against, an input whose matching
    time grows faster than its length (``(a+)+$``, ``(\\w+\\s?)*$``, ``\\d+\\d+x``), sized so that one request
    costs a few seconds, and a *control* of the same length that the same pattern decides at once.  Both come
    from the pattern itself: the characters its repeated elements accept are pumped, and a suffix that the rest
    of the pattern refuses forces the engine to try every way of splitting the pump before it gives up.

How
    * :func:`candidates` derives ``(prefix, pump, suffix)`` triples: the pattern's literal prefix (or none, for a
      search), one character per class the repeated elements accept (taken from the pattern's own literals and
      classes, tried against the compiled pattern), and suffixes the pattern must reject.
    * :func:`calibrate` times each candidate in a separate interpreter (``python -I``) under a hard timeout, so a
      pattern from the scanned repository can never stall the verifier: lengths grow until one input takes
      ``target_s``; growth must be super-linear (doubling the pump must cost at least ``min_growth`` times more),
      which a long but linear input never shows.  The control is the same pump without the failing suffix (or
      with an accepted one), and must stay under ``control_max_s``.

Invariants
    * Only matching runs, never anything else of the repository; inputs are bounded by ``max_length``.
    * Deterministic for a pattern, flags and method (no randomness), so a stored plan can be replayed.

Python 3.9 compatible.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

try:  # Python 3.11+
    from re import _parser as _sre_parse  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Python < 3.11
    import sre_parse as _sre_parse  # type: ignore[no-redef]

#: matching methods and the argument the subject string is in (``re.<method>(pattern, string)``)
METHODS = ("match", "search", "fullmatch", "findall", "finditer", "sub", "subn", "split")

#: characters worth pumping besides those the pattern names itself
_ALPHABET = "a0A _-.@/:=,;x1\t"
#: suffixes a pattern is likely to refuse after a pumped run
_SUFFIXES = ("!", "§", "@", "#", "~", "☃", " ", "a", "0", "\n")
#: pump sizes tried: short runs for exponential patterns, long ones for polynomial (quadratic, cubic) ones
_EXPONENTIAL_SIZES = (12, 16, 20, 22, 24, 26, 28, 30, 32)
_POLYNOMIAL_SIZES = (250, 500, 1000, 1900)
#: the longest attack string: it must fit a query string under the request-line limits servers set (gunicorn 4094)
MAX_LENGTH = 2000
#: the methods that try the pattern at every position of the subject: a repeat that runs to the end of a long input
#: and then fails is retried from each position, which is quadratic whatever the repeat's shape
SCANNING = ("search", "findall", "finditer", "sub", "subn", "split")
#: the longest attack string a request body carries (a JSON or form value has no request-line limit)
BODY_MAX_LENGTH = 200_000


@dataclass(frozen=True)
class Attack:
    """A calibrated input: ``payload`` takes ``seconds`` to match; ``control`` (same length) ``control_seconds``.
    Both end in the same ``tail`` (a canary token), which :meth:`payload_with` / :meth:`control_with` replace."""

    payload: str
    control: str
    seconds: float
    control_seconds: float
    growth: float            # time ratio between the payload and the same input with half the pump
    prefix: str
    pump: str
    suffix: str
    repeats: int
    tail: str = ""

    def payload_with(self, tail: str) -> str:
        return self.payload[:len(self.payload) - len(self.tail)] + tail

    def control_with(self, tail: str) -> str:
        return self.control[:len(self.control) - len(self.tail)] + tail


def _literal_prefix(pattern: str, flags: int) -> str:
    """The literal characters every match starts with (``^user:(\\w+)*$`` -> ``user:``)."""
    try:
        parsed = _sre_parse.parse(pattern, flags)
    except Exception:  # noqa: BLE001 - an invalid pattern has no attack
        return ""
    out: List[str] = []
    for op, av in parsed.data if hasattr(parsed, "data") else list(parsed):
        name = str(op)
        if name == "AT":
            continue
        if name == "LITERAL":
            out.append(chr(av))
            continue
        break
    return "".join(out)


def _pattern_characters(pattern: str, flags: int) -> List[str]:
    """Literal characters the pattern names (inside classes too), in order of appearance."""
    found: List[str] = []

    def walk(items: Iterable) -> None:
        for op, av in items:
            name = str(op)
            if name in ("LITERAL", "NOT_LITERAL"):
                ch = chr(av)
                if name == "LITERAL" and ch not in found:
                    found.append(ch)
            elif name == "IN":
                for sub_op, sub_av in av:
                    sub_name = str(sub_op)
                    if sub_name == "LITERAL" and chr(sub_av) not in found:
                        found.append(chr(sub_av))
                    elif sub_name == "RANGE":
                        for ch in (chr(sub_av[0]), chr(sub_av[1])):
                            if ch not in found:
                                found.append(ch)
            elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                walk(av[2])
            elif name == "SUBPATTERN":
                walk(av[-1])
            elif name == "BRANCH":
                for branch in av[1]:
                    walk(branch)
            elif name in ("ASSERT", "ASSERT_NOT"):
                walk(av[1])

    try:
        walk(_sre_parse.parse(pattern, flags))
    except Exception:  # noqa: BLE001
        return []
    return found


def suspicious(pattern: str, flags: int = 0) -> bool:
    """Whether the pattern has a shape that can backtrack catastrophically: a repeat (``*``, ``+``, ``{n,}``)
    containing another repeat or an alternation, or two adjacent unbounded repeats.  A pattern without one is
    linear for Python's engine whatever the input, so it is never planned."""
    try:
        parsed = _sre_parse.parse(pattern, flags)
    except Exception:  # noqa: BLE001
        return False
    unbounded = getattr(_sre_parse, "MAXREPEAT", None)

    def repeats(op: object, av: object) -> bool:
        return str(op) in ("MAX_REPEAT", "MIN_REPEAT") and (av[1] == unbounded or av[1] >= 32)  # type: ignore[index]

    def contains_repeat_or_branch(items: Iterable) -> bool:
        for op, av in items:
            name = str(op)
            if repeats(op, av) or name == "BRANCH":
                return True
            if name == "SUBPATTERN" and contains_repeat_or_branch(av[-1]):
                return True
            if name in ("MAX_REPEAT", "MIN_REPEAT") and contains_repeat_or_branch(av[2]):
                return True
        return False

    def walk(items: Sequence) -> bool:
        previous_unbounded = False
        for op, av in items:
            name = str(op)
            if repeats(op, av):
                if contains_repeat_or_branch(av[2]) or previous_unbounded:
                    return True
                previous_unbounded = True
                if walk(av[2]):
                    return True
                continue
            if name == "SUBPATTERN":
                if walk(av[-1]):
                    return True
            elif name == "BRANCH":
                if any(walk(b) for b in av[1]):
                    return True
            elif name not in ("AT",):
                previous_unbounded = False
        return False

    return walk(list(parsed))


def scans_quadratically(pattern: str, flags: int = 0, method: str = "search") -> bool:
    """Whether a scanning method (:data:`SCANNING`) retries an unbounded repeat from every position of its subject:
    ``re.sub(r'<[^>]+>', '', text)`` on a long run of ``<`` with no ``>`` reads the rest of the run from each one.
    A pattern anchored at the start of the subject is tried there only.  A sole simple ``+`` or ``*`` at the end
    succeeds as soon as it consumes its run, so there is no failing suffix to retry."""
    if method not in SCANNING:
        return False
    try:
        parsed = list(_sre_parse.parse(pattern, flags))
    except Exception:  # noqa: BLE001
        return False
    unbounded = getattr(_sre_parse, "MAXREPEAT", None)
    if parsed and str(parsed[0][0]) == "AT" and (
            str(parsed[0][1]) == "AT_BEGINNING_STRING" or (str(parsed[0][1]) == "AT_BEGINNING"
                                                         and not flags & re.MULTILINE)):
        return False
    if len(parsed) == 1 and str(parsed[0][0]) in ("MAX_REPEAT", "MIN_REPEAT"):
        minimum, maximum, body = parsed[0][1]
        simple = list(body)
        if maximum == unbounded and minimum <= 1 and len(simple) == 1 \
                and str(simple[0][0]) in ("LITERAL", "NOT_LITERAL", "IN", "ANY", "CATEGORY"):
            return False

    def has_unbounded(items: Iterable) -> bool:
        for op, av in items:
            name = str(op)
            if name in ("MAX_REPEAT", "MIN_REPEAT") and av[1] == unbounded:
                return True
            if name == "SUBPATTERN" and has_unbounded(av[-1]):
                return True
            if name == "BRANCH" and any(has_unbounded(b) for b in av[1]):
                return True
        return False

    return has_unbounded(parsed)


def calibrate_quadratic(pattern: str, flags: int = 0, method: str = "search", *, target_s: float = 2.0,
                        max_length: int = BODY_MAX_LENGTH, min_growth: float = 3.0, control_max_s: float = 0.05,
                        budget_s: float = 90.0, tail: str = "") -> Optional[Attack]:
    """For a pattern that scans quadratically (:func:`scans_quadratically`): every candidate measured at a quarter and
    an eighth of ``max_length`` in one interpreter; the first whose time grows at least ``min_growth`` times when its
    length doubles is sized to ``target_s`` (time grows with the square of the length) and measured again, with a
    same-length control under ``control_max_s``.  ``None`` when none does within ``budget_s`` of measuring."""
    if not scans_quadratically(pattern, flags, method):
        return None
    try:
        re.compile(pattern, flags)
    except re.error:
        return None
    triples = candidates(pattern, flags, method)
    small, large = max_length // 8, max_length // 4
    texts: List[str] = []
    for prefix, pump, suffix in triples:
        for size in (small, large):
            texts.append(prefix + pump * max(1, size // max(1, len(pump))) + suffix)
    times = _time(pattern, flags, method, texts, budget_s)
    if times is None:
        # one candidate already ran past the budget: each one alone, at the smaller size first
        times = []
        for text in texts:
            measured = _time(pattern, flags, method, [text], target_s * 4 + 1.0)
            times.append(target_s * 4 + 1.0 if measured is None else measured[0])
    spent = 0.0
    for i, (prefix, pump, suffix) in enumerate(triples):
        first, second = times[2 * i], times[2 * i + 1]
        if second < 0.01 or first <= 0 or second / first < min_growth:
            continue
        repeats = int(max(1, large // max(1, len(pump))) * min(4.0, (target_s * 1.25 / second) ** 0.5))
        text = prefix + pump * repeats + suffix + tail
        if len(text) > max_length + len(tail):
            repeats = max(1, (max_length - len(prefix) - len(suffix)) // max(1, len(pump)))
            text = prefix + pump * repeats + suffix + tail
        measured = _time(pattern, flags, method, [text], target_s * 4 + 1.0)
        spent += target_s * 4 + 1.0 if measured is None else measured[0]
        seconds = target_s * 4 + 1.0 if measured is None else measured[0]
        if seconds < target_s * 0.8:
            if spent > budget_s:
                return None
            continue
        for control in _controls(prefix, pump, suffix, repeats, len(text) - len(tail)):
            control += tail
            timed = _time(pattern, flags, method, [control], 5.0)
            if timed is not None and timed[0] <= control_max_s:
                return Attack(payload=text, control=control, seconds=seconds, control_seconds=timed[0],
                              growth=second / first, prefix=prefix, pump=pump, suffix=suffix, repeats=repeats,
                              tail=tail)
        if spent > budget_s:
            return None
    return None


def candidates(pattern: str, flags: int = 0, method: str = "search") -> List[Tuple[str, str, str]]:
    """``(prefix, pump, suffix)`` triples worth calibrating, most specific first."""
    prefixes = [""]
    literal = _literal_prefix(pattern, flags)
    if literal:
        prefixes.insert(0, literal)
    chars = [c for c in _pattern_characters(pattern, flags) if c.isprintable() and c not in "\n\r"]
    pumps: List[str] = []
    for ch in chars + list(_ALPHABET):
        if ch not in pumps:
            pumps.append(ch)
    # two-character pumps for repeats of a sequence (``(ab|a)*``, ``(\\w+\\s)*``): pairs of the pattern's own
    # characters, then a word character followed by a space
    for first in chars[:4]:
        for second in chars[:4]:
            pair = first + second
            if first != second and pair not in pumps:
                pumps.append(pair)
    if "a " not in pumps:
        pumps.append("a ")
    out: List[Tuple[str, str, str]] = []
    for prefix in prefixes:
        for pump in pumps[:24]:
            for suffix in _SUFFIXES:
                if suffix != pump[-1:]:
                    out.append((prefix, pump, suffix))
    return out


_TIMER = r"""
import json, re, sys, time
spec = json.loads(sys.stdin.read())
compiled = re.compile(spec["pattern"], spec["flags"])
method = getattr(compiled, spec["method"])
def run(text):
    t0 = time.perf_counter()
    if spec["method"] in ("sub", "subn"):
        method("", text)
    elif spec["method"] == "finditer":
        for _ in method(text):
            pass
    else:
        method(text)
    return time.perf_counter() - t0
print(json.dumps([run(text) for text in spec["texts"]]))
"""


def _time(pattern: str, flags: int, method: str, texts: Sequence[str], timeout_s: float) -> Optional[List[float]]:
    """Matching times of ``texts`` in a separate interpreter; ``None`` when it ran out of time or failed."""
    spec = json.dumps({"pattern": pattern, "flags": flags, "method": method, "texts": list(texts)})
    try:
        done = subprocess.run([sys.executable, "-I", "-c", _TIMER], input=spec, capture_output=True, text=True,
                              timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return None
    if done.returncode != 0:
        return None
    try:
        return [float(x) for x in json.loads(done.stdout)]
    except (ValueError, TypeError):
        return None


def calibrate(pattern: str, flags: int = 0, method: str = "search", *, target_s: float = 2.0,
              max_length: int = MAX_LENGTH, min_growth: float = 3.0, control_max_s: float = 0.05,
              budget_s: float = 60.0, tail: str = "") -> Optional[Attack]:
    """The first candidate whose matching time grows super-linearly up to ``target_s`` within ``max_length``
    characters, with a same-length control under ``control_max_s``; ``None`` when none does within ``budget_s``
    of measuring.  ``tail`` (the plan's canary token) ends both the payload and the control, after the failing
    character, and is part of what is timed."""
    if method not in METHODS or not suspicious(pattern, flags):
        return None
    try:
        re.compile(pattern, flags)
    except re.error:
        return None
    spent = 0.0
    for prefix, pump, suffix in candidates(pattern, flags, method):
        for sizes in (_EXPONENTIAL_SIZES, _POLYNOMIAL_SIZES):
            previous: Optional[Tuple[int, float]] = None
            for repeats in sizes:
                text = prefix + pump * repeats + suffix + tail
                if len(text) > max_length:
                    break
                limit = target_s * 4 + 1.0
                times = _time(pattern, flags, method, [text], limit)
                spent += limit if times is None else times[0] + 0.05
                if spent > budget_s:
                    return None
                if times is None:
                    break                      # too slow already: the previous size is the one to tune from
                seconds = times[0]
                if seconds >= target_s:
                    half = previous[1] if previous is not None else None
                    growth = seconds / half if half else float("inf")
                    if half is not None and growth < min_growth:
                        break
                    for control in _controls(prefix, pump, suffix, repeats, len(text) - len(tail)):
                        control += tail
                        measured = _time(pattern, flags, method, [control], 5.0)
                        if measured is not None and measured[0] <= control_max_s:
                            return Attack(payload=text, control=control, seconds=seconds,
                                          control_seconds=measured[0], growth=growth, prefix=prefix, pump=pump,
                                          suffix=suffix, repeats=repeats, tail=tail)
                    break
                if seconds < 0.0005 and repeats >= sizes[-1] // 2:
                    break                      # flat: this pump does not backtrack
                previous = (repeats, seconds)
    return None


def _controls(prefix: str, pump: str, suffix: str, repeats: int, length: int) -> List[str]:
    """Same-length inputs the pattern should decide at once: the pump without the failing suffix, the pump
    ending in its own character, or a run of the suffix character."""
    out = [prefix + pump * repeats + pump[:1], prefix + pump * repeats + pump[-1:], (suffix or "!") * length]
    return [c[:length].ljust(length, pump[:1] or "a") for c in out]
