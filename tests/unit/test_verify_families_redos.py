"""The ``redos`` family verifier: which match calls it can read the pattern of, which it refuses before starting an
app, and its timing oracle (the attack against a same-length control)."""
from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo
from pyspector.verify.families.base import EvalContext
from pyspector.verify.families.redos import VERIFIER, resolve_pattern
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.sandbox.base import HttpResult

SOURCE = textwrap.dedent('''
    import re

    EMAIL = re.compile(r"^([a-zA-Z0-9_.-]+)*@example\\.com$", re.I)
    NAME = re.compile(prefix + "x")


    def check(email, text, name):
        EMAIL.match(email)
        re.search(r"(\\d+)+x", text)
        re.sub(r"(a|aa)+$", "", text)
        NAME.match(name)
        re.match(r"^[a-z]+@[a-z]+\\.com$", email)
''')


def line(fragment: str) -> int:
    return next(i for i, text in enumerate(SOURCE.splitlines(), 1) if fragment in text)


def test_a_module_level_compiled_pattern_is_read_with_its_flags():
    import re
    assert resolve_pattern(SOURCE, line("EMAIL.match"), "EMAIL.match") == (
        r"^([a-zA-Z0-9_.-]+)*@example\.com$", re.I, "match")


def test_the_pattern_literal_of_a_module_function_is_read():
    assert resolve_pattern(SOURCE, line("re.search"), "re.search") == (r"(\d+)+x", 0, "search")
    assert resolve_pattern(SOURCE, line("re.sub"), "re.sub") == (r"(a|aa)+$", 0, "sub")


def test_a_bytes_pattern_is_read_as_its_text_and_refused_when_it_cannot_backtrack(tmp_path):
    """The form of an online run: a webhook compares its raw body with a module-level bytes pattern."""
    source = textwrap.dedent('''
        import re

        PING_BODY = re.compile(rb'webhook_id=\\d+')


        def webhook(body, signature):
            if not signature and (PING_BODY.fullmatch(body.strip())
                                  or False):
                return 'pong'
    ''')
    n = next(i for i, text in enumerate(source.splitlines(), 1) if "PING_BODY.fullmatch" in text)
    assert resolve_pattern(source, n, "PING_BODY.fullmatch") == (r"webhook_id=\d+", 0, "fullmatch")
    (tmp_path / "app.py").write_text(source)
    d = FindingDescriptor(
        finding_id="pys1-" + "b" * 16, fingerprint="f" * 40, rule_id="REDOS001", family="redos",
        sink_family="regex", classification="causal",
        sink=SinkInfo(call="PING_BODY.fullmatch", location=Location(file="app.py", line=n),
                      argument=ArgumentInfo(index=0)),
        verifier="redos", file_path="app.py", line_number=n, code=source.splitlines()[n - 1].strip(),
        flow_shape="direct", request_encoding="query")
    assert VERIFIER.static_refusal(d, tmp_path).startswith("the pattern cannot backtrack catastrophically")


def test_a_pattern_a_local_name_holds_is_read_but_not_a_parameter():
    """The forms of an online run's addon repositories: a literal bound to a name of the function, then passed to
    ``re.sub`` (read); a method's parameter passed to ``re.search`` (whatever its caller passes: not read)."""
    source = textwrap.dedent('''
        import re


        def base_name(code):
            if not code:
                return code

            import re

            pattern = r'_([a-zA-Z]{2}(?:[_-][a-zA-Z]{2})?)$'
            base = re.sub(pattern, '', code)
            return base


        class Reconcile:
            def _amount_from_label(self, line, pattern):
                for text in self._label_texts(line):
                    match = re.search(pattern, text)
    ''')
    lines = source.splitlines()
    n = next(i for i, text in enumerate(lines, 1) if "base = re.sub" in text)
    assert resolve_pattern(source, n, "re.sub") == (r"_([a-zA-Z]{2}(?:[_-][a-zA-Z]{2})?)$", 0, "sub")
    m = next(i for i, text in enumerate(lines, 1) if "re.search(pattern" in text)
    assert resolve_pattern(source, m, "re.search") is None


def test_a_pattern_built_at_run_time_is_not_read():
    assert resolve_pattern(SOURCE, line("NAME.match"), "NAME.match") is None


def descriptor(fragment: str, call: str) -> FindingDescriptor:
    n = line(fragment)
    return FindingDescriptor(
        finding_id="pys1-" + "c" * 16, fingerprint="f" * 40, rule_id="REDOS001", family="redos",
        sink_family="regex", classification="causal",
        sink=SinkInfo(call=call, location=Location(file="app.py", line=n), argument=ArgumentInfo(index=0)),
        verifier="redos", file_path="app.py", line_number=n, code=SOURCE.splitlines()[n - 1].strip(),
        flow_shape="direct", request_encoding="query")


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text(SOURCE)
    return tmp_path


def test_only_readable_patterns_that_can_backtrack_are_planned(root):
    assert VERIFIER.static_refusal(descriptor("EMAIL.match", "EMAIL.match"), root) is None
    assert VERIFIER.static_refusal(descriptor("re.search", "re.search"), root) is None
    assert "cannot backtrack" in VERIFIER.static_refusal(descriptor("re.match(r\"^[a-z]", "re.match"), root)
    assert "not a constant" in VERIFIER.static_refusal(descriptor("NAME.match", "NAME.match"), root)


def evaluate(elapsed: float, control: bool = False, status: int = 200, error: str = ""):
    plan = ExploitPlan(plan_id="p", finding_id="f", family="redos", verifier="redos", framework="flask",
                       sink=SinkTarget(sink_id="s", file="app.py", line=1, call="EMAIL.match"),
                       request=RequestSpec(), oracle=OracleSpec(kind="backtracking-time", params={"min_effect_s": 1.0}))
    response = HttpResult(status=status, elapsed_s=elapsed, error=error or None)
    spec = ControlSpec(name="negative", kind="negative", request=RequestSpec()) if control else None
    return VERIFIER.evaluate(EvalContext(plan=plan, responses=[response], run=None, control=spec))


def test_seconds_of_matching_are_the_effect_and_a_quick_control_is_not():
    assert evaluate(2.4).effect_observed
    assert not evaluate(0.03, control=True).effect_observed
    assert evaluate(1.4, control=True).effect_observed           # a slow control fails the plan


def test_a_request_the_app_never_answered_in_time_counts_as_the_effect():
    out = evaluate(15.0, status=0, error="timeout: timed out")
    assert out.effect_observed and "timeout" in out.evidence.detail


def test_no_response_is_no_effect():
    plan = ExploitPlan(plan_id="p", finding_id="f", family="redos", verifier="redos", framework="flask",
                       sink=SinkTarget(sink_id="s", file="app.py", line=1, call="x"), request=RequestSpec(),
                       oracle=OracleSpec(kind="backtracking-time", params={}))
    assert not VERIFIER.evaluate(EvalContext(plan=plan, responses=[], run=None)).effect_observed


def test_a_repeat_a_scanning_method_retries_from_every_position_is_calibrated_long(tmp_path):
    """The form of an online run: ``re.sub(r'<[^>]+>', ' ', content)`` strips tags from a message.  A long run of
    ``<`` with no ``>`` is read to its end from each of its positions: quadratic, so it is not refused, and the
    attack string is long (a request body carries it)."""
    from pyspector.verify.families import _redos

    assert _redos.scans_quadratically(r"<[^>]+>", 0, "sub")
    assert not _redos.scans_quadratically(r"<[^>]+>", 0, "fullmatch")          # tried at the start only
    assert not _redos.scans_quadratically(r"(?!^\+)[^\d]", 0, "sub")          # no unbounded repeat
    attack = _redos.calibrate_quadratic(r"<[^>]+>", 0, "sub", target_s=0.3, max_length=48_000, tail="TOKEN")
    assert attack is not None and attack.pump == "<" and attack.growth >= 3.0
    assert attack.seconds >= 0.24 and attack.control_seconds <= 0.05 and attack.payload.endswith("TOKEN")
    source = textwrap.dedent('''
        import re


        def first_prompt(messages):
            for msg in messages or []:
                content = msg.get('content')
                text = ' '.join(re.sub(r'<[^>]+>', ' ', content).split())
                plain = re.sub(r'(?!^\\+)[^\\d]', '', content)
    ''')
    (tmp_path / "app.py").write_text(source)
    lines = source.splitlines()

    def finding(fragment: str) -> FindingDescriptor:
        n = next(i for i, t in enumerate(lines, 1) if fragment in t)
        return FindingDescriptor(
            finding_id="pys1-" + "d" * 16, fingerprint="f" * 40, rule_id="REDOS001", family="redos",
            sink_family="regex", classification="causal",
            sink=SinkInfo(call="re.sub", location=Location(file="app.py", line=n), argument=ArgumentInfo(index=2)),
            verifier="redos", file_path="app.py", line_number=n, code=lines[n - 1].strip(), flow_shape="direct",
            request_encoding="json")

    assert VERIFIER.static_refusal(finding("text = "), tmp_path) is None
    assert VERIFIER.static_refusal(finding("plain = "), tmp_path).startswith("the pattern cannot backtrack")


def test_a_simple_terminal_repeat_has_no_failing_suffix_to_retry(tmp_path):
    """A request value sanitized with one character class must be refused before long calibration or app startup."""
    from pyspector.verify.families import _redos

    safe = r"[^A-Za-z0-9_-]+"
    assert not _redos.suspicious(safe)
    assert not _redos.scans_quadratically(safe, 0, "sub")
    assert not _redos.scans_quadratically(r"\w+", 0, "search")
    assert not _redos.scans_quadratically(r"a*", 0, "finditer")
    assert _redos.scans_quadratically(r"<[^>]+>", 0, "sub")  # a required closing token can fail late
    assert _redos.scans_quadratically(r"a+$", 0, "search")  # an end anchor can fail late
    assert _redos.scans_quadratically(r"a{100000,}", 0, "search")  # keep a large minimum conservative

    source = "import re\n\ndef clean(value):\n    return re.sub(r'[^A-Za-z0-9_-]+', '_', value)\n"
    (tmp_path / "app.py").write_text(source)
    finding = FindingDescriptor(
        finding_id="pys1-" + "e" * 16, fingerprint="f" * 40, rule_id="REDOS001", family="redos",
        sink_family="regex", classification="causal",
        sink=SinkInfo(call="re.sub", location=Location(file="app.py", line=4), argument=ArgumentInfo(index=2)),
        verifier="redos", file_path="app.py", line_number=4, code=source.splitlines()[3],
        flow_shape="direct", request_encoding="json")
    assert VERIFIER.static_refusal(finding, tmp_path).startswith("the pattern cannot backtrack")


def test_a_pattern_is_calibrated_once_and_each_plan_gets_its_own_canary():
    """The form of an online run: a finding's native plans and each AI suggestion's were built for the same pattern,
    and each build measured it again (about 30 s each)."""
    from pyspector.verify.families import _redos, redos

    measured = []

    def measure(pattern, flags, method, *, target_s, tail):
        measured.append(tail)
        return _redos.Attack(payload="<" * 9 + "!" + tail, control="!" * 10 + tail, seconds=2.0,
                             control_seconds=0.01, growth=4.0, prefix="", pump="<", suffix="!", repeats=9, tail=tail)

    first = redos._calibrated(measure, r"<[^>]+>", 0, "sub", "pys" + "a" * 16)
    again = redos._calibrated(measure, r"<[^>]+>", 0, "sub", "pys" + "b" * 16)
    assert measured == ["pys" + "a" * 16] and again is first
    assert again.payload_with("pys" + "b" * 16) == "<" * 9 + "!" + "pys" + "b" * 16
    redos._calibrated(measure, r"<[^>]*>", 0, "sub", "pys" + "c" * 16)
    assert len(measured) == 2
