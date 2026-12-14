"""Tests for the ``shell-free-argument-execution`` operator: exact output, formatting preservation,
parse validity, REAL behaviour (the fixed code behaves like the original on benign input and does not run an
injected command) and refusals."""
from __future__ import annotations

import ast

import pytest

from pyspector.fix import registry
from pyspector.fix.operators import shell_free
from pyspector.fix.operators.base import NoSafeFix
from pyspector.fix.registry import ParamError
from test_fix_support import (
    OPERATOR_ID,
    call_span,
    dedent,
    line_of,
    make_descriptor,
    scratch_dir,
    run_module_function,
    write_project,
)
from test_fix_support import fix_source as _fix_source
from test_fix_support import fixed as _fixed

# The exact-output tests below pin the argv mapping and the formatting of the plain ``subprocess.call`` form; the
# default (status-preserving ``_run_without_shell`` helper) has its own tests at the end of this file.
LEGACY = {"preserve_os_system_status": False}


def fix_source(source, line, call, params=None, **kwargs):
    return _fix_source(source, line, call, dict(LEGACY, **(params or {})), **kwargs)


def fixed(source, call, needle=None, **params):
    return _fixed(source, call, needle, **dict(LEGACY, **params))


NODASH = {"reject_leading_dash": False}
HELPER = shell_free.HELPER_SOURCE.rstrip("\n")


# --------------------------------------------------------------------------------------------
# exact output
# --------------------------------------------------------------------------------------------

EXACT = [
    pytest.param(
        'import os\n\ndef f(host):\n    os.system(f"ping -c 1 {host}")\n', "os.system",
        'import os\nimport subprocess\n\ndef f(host):\n    subprocess.call(["ping", "-c", "1", str(host)])\n',
        id="fstring-os-system"),
    pytest.param(
        'import os\n\ndef f(host):\n    os.system("ping -c 1 " + host)\n', "os.system",
        'import os\nimport subprocess\n\ndef f(host):\n    subprocess.call(["ping", "-c", "1", host])\n',
        id="concat"),
    pytest.param(
        'import os\n\ndef f(host, n):\n    os.system("ping -c %d %s" % (n, host))\n', "os.system",
        'import os\nimport subprocess\n\ndef f(host, n):\n    subprocess.call(["ping", "-c", str(int(n)), str(host)])\n',
        id="percent-tuple"),
    pytest.param(
        'import os\n\ndef f(host):\n    os.system("ping -c 1 %s" % host)\n', "os.system",
        'import os\nimport subprocess\n\ndef f(host):\n    subprocess.call(["ping", "-c", "1", str(host)])\n',
        id="percent-single"),
    pytest.param(
        'import os\n\ndef f(host):\n    os.system("ping -c 1 {}".format(host))\n', "os.system",
        'import os\nimport subprocess\n\ndef f(host):\n    subprocess.call(["ping", "-c", "1", str(host)])\n',
        id="format-auto"),
    pytest.param(
        'import os\n\ndef f(host, n):\n    os.system("ping -c {count} {h}".format(count=n, h=host))\n', "os.system",
        'import os\nimport subprocess\n\ndef f(host, n):\n    subprocess.call(["ping", "-c", str(n), str(host)])\n',
        id="format-keyword"),
    pytest.param(
        "import os\n\ndef f(name):\n    os.system(f\"echo 'hello {name}'\")\n", "os.system",
        'import os\nimport subprocess\n\ndef f(name):\n    subprocess.call(["echo", "hello " + str(name)])\n',
        id="quoted-with-text-affix"),
    pytest.param(
        'import os\n\ndef f(name):\n    os.system(f"echo --name={name} done")\n', "os.system",
        'import os\nimport subprocess\n\ndef f(name):\n    subprocess.call(["echo", "--name=" + str(name), "done"])\n',
        id="option-affix"),
    pytest.param(
        'import os\n\ndef f(name):\n    os.system(f"echo \\"{name}\\"")\n', "os.system",
        'import os\nimport subprocess\n\ndef f(name):\n    subprocess.call(["echo", str(name)])\n',
        id="double-quoted-whole-token"),
    pytest.param(
        'import os\n\ndef f(name):\n    os.system(f"echo {str(name)}")\n', "os.system",
        'import os\nimport subprocess\n\ndef f(name):\n    subprocess.call(["echo", str(name)])\n',
        id="known-str-not-rewrapped"),
    pytest.param(
        'import os\n\ndef f(name):\n    os.system(f"echo {\'lit\'}-x {name}")\n', "os.system",
        'import os\nimport subprocess\n\ndef f(name):\n    subprocess.call(["echo", "lit-x", str(name)])\n',
        id="literal-interpolation-merged"),
    pytest.param(
        'import os\n\ndef f(name):\n    os.system(f"echo \'{{braces}}\' {name}")\n', "os.system",
        'import os\nimport subprocess\n\ndef f(name):\n    subprocess.call(["echo", "{braces}", str(name)])\n',
        id="fstring-literal-braces"),
    pytest.param(
        'import os\n\ndef f(a, b):\n    os.system("echo " + a + " -- " + b)\n', "os.system",
        'import os\nimport subprocess\n\ndef f(a, b):\n    subprocess.call(["echo", a, "--", b])\n',
        id="concat-chain"),
    pytest.param(
        'import os\n\ndef f(a):\n    os.system("echo " + (a or "x"))\n', "os.system",
        'import os\nimport subprocess\n\ndef f(a):\n    subprocess.call(["echo", (a or "x")])\n',
        id="concat-boolop-parenthesised"),
    pytest.param(
        "import os\n\ndef f(a):\n    os.system('echo ' 'x ' + a)\n", "os.system",
        "import os\nimport subprocess\n\ndef f(a):\n    subprocess.call(['echo', 'x', a])\n",
        id="implicit-concat-and-single-quote-style"),
    pytest.param(
        'import os\nimport shlex\n\ndef f(a):\n    os.system(f"echo {shlex.quote(a)}")\n', "os.system",
        'import os\nimport shlex\nimport subprocess\n\ndef f(a):\n    subprocess.call(["echo", a])\n',
        id="shlex-quote-unwrapped"),
    pytest.param(
        'import subprocess\n\ndef f(h):\n    return subprocess.check_output(f"dig +short {h}", shell=True)\n',
        "subprocess.check_output",
        'import subprocess\n\ndef f(h):\n    return subprocess.check_output(["dig", "+short", str(h)])\n',
        id="check-output-existing-import"),
    pytest.param(
        'import subprocess as sp\n\ndef f(h):\n    sp.call(f"dig {h}", shell=True, timeout=5)\n', "sp.call",
        'import subprocess as sp\n\ndef f(h):\n    sp.call(["dig", str(h)], timeout=5)\n',
        id="aliased-module-kwargs-kept"),
    pytest.param(
        'from subprocess import Popen, PIPE\n\ndef f(h):\n    return Popen(f"cat {h}", stdout=PIPE, shell=True)\n',
        "Popen",
        'from subprocess import Popen, PIPE\n\ndef f(h):\n    return Popen(["cat", str(h)], stdout=PIPE)\n',
        id="from-import-shell-in-the-middle"),
    pytest.param(
        'import subprocess\n\ndef f(h):\n    subprocess.run(shell=True, args=f"cat {h}")\n', "subprocess.run",
        'import subprocess\n\ndef f(h):\n    subprocess.run(args=["cat", str(h)])\n',
        id="args-keyword-shell-first"),
    pytest.param(
        'import os\n\ndef f(h):\n    rc = os.system(f"cat {h}")  # keep me\n    return rc\n', "os.system",
        'import os\nimport subprocess\n\ndef f(h):\n    rc = subprocess.call(["cat", str(h)])  # keep me\n    return rc\n',
        id="result-and-trailing-comment-preserved"),
    pytest.param(
        'import os\n\ndef f(h):\n    if os.system(f"cat {h}") != 0:\n        raise SystemExit(1)\n', "os.system",
        'import os\nimport subprocess\n\ndef f(h):\n    if subprocess.call(["cat", str(h)]) != 0:\n        raise SystemExit(1)\n',
        id="condition-usage-preserved"),
    pytest.param(
        'import os\n\ndef f(h):\n    return os.popen(f"cat {h}").read()\n', "os.popen",
        'import os\nimport subprocess\n\ndef f(h):\n    return subprocess.Popen(["cat", str(h)], stdout=subprocess.PIPE, '
        'universal_newlines=True).stdout.read()\n',
        id="popen-read"),
    pytest.param(
        'import os\n\ndef f(h):\n    with os.popen(f"cat {h}", "r") as p:\n        return p.read()\n', "os.popen",
        'import os\nimport subprocess\n\ndef f(h):\n    with subprocess.Popen(["cat", str(h)], stdout=subprocess.PIPE, '
        'universal_newlines=True).stdout as p:\n        return p.read()\n',
        id="popen-with-mode-r"),
    pytest.param(
        'import os\n\nclass K:\n    async def go(self, h):\n        os.system(f"cat {h}")\n', "os.system",
        'import os\nimport subprocess\n\nclass K:\n    async def go(self, h):\n        subprocess.call(["cat", str(h)])\n',
        id="method-in-class"),
    pytest.param(
        '"""Module doc."""\nfrom __future__ import annotations\n\nimport os\nimport sys\n\n\ndef f(h):\n    os.system(f"cat {h}")\n',
        "os.system",
        '"""Module doc."""\nfrom __future__ import annotations\n\nimport os\nimport sys\nimport subprocess\n\n\ndef f(h):\n'
        '    subprocess.call(["cat", str(h)])\n',
        id="import-placed-after-leading-import-block"),
    pytest.param(
        '"""Module doc."""\nfrom __future__ import annotations\n\nHOME = 1\n\ndef f(h):\n    os_system = 1\n    import os\n    os.system(f"cat {h}")\n',
        "os.system",
        '"""Module doc."""\nfrom __future__ import annotations\nimport subprocess\n\nHOME = 1\n\ndef f(h):\n    os_system = 1\n    import os\n'
        '    subprocess.call(["cat", str(h)])\n',
        id="import-after-future-and-docstring"),
    pytest.param(
        'import os\n\n\ndef f(h):\n    os.system(\n        f"cat {h}"\n    )\n', "os.system",
        'import os\nimport subprocess\n\n\ndef f(h):\n    subprocess.call(\n        ["cat", str(h)]\n    )\n',
        id="multi-line-call-keeps-layout"),
    pytest.param(
        'import subprocess\n\ndef f(h):\n    subprocess.run(\n        f"cat {h}",\n        shell=True,\n        check=True,\n    )\n',
        "subprocess.run",
        'import subprocess\n\ndef f(h):\n    subprocess.run(\n        ["cat", str(h)],\n        check=True,\n    )\n',
        id="multi-line-middle-kwarg-removed"),
    pytest.param(
        'import subprocess\n\ndef f(h):\n    subprocess.run(\n        f"cat {h}",\n        check=True,\n        shell=True,\n    )\n',
        "subprocess.run",
        'import subprocess\n\ndef f(h):\n    subprocess.run(\n        ["cat", str(h)],\n        check=True,\n    )\n',
        id="multi-line-last-kwarg-removed"),
    pytest.param(
        'import subprocess\n\ndef f(h):\n    subprocess.run(f"cat {h}", check=True, shell=True)\n', "subprocess.run",
        'import subprocess\n\ndef f(h):\n    subprocess.run(["cat", str(h)], check=True)\n',
        id="single-line-last-kwarg-removed"),
    pytest.param(
        'import subprocess\n\ndef f(h):\n    subprocess.run(f"cat {h}", shell=True)\n', "subprocess.run",
        'import subprocess\n\ndef f(h):\n    subprocess.run(["cat", str(h)])\n',
        id="only-kwarg-removed"),
]


EXACT += [
    pytest.param(
        "import os\n\ndef f(y):\n    os.system(f\"echo '' {y}\")\n", "os.system",
        'import os\nimport subprocess\n\ndef f(y):\n    subprocess.call(["echo", "", str(y)])\n',
        id="empty-quoted-word-is-kept"),
    pytest.param(
        'import os\n\ndef f(y):\n    os.system(f"echo a\\\\ b {y}")\n', "os.system",
        'import os\nimport subprocess\n\ndef f(y):\n    subprocess.call(["echo", "a b", str(y)])\n',
        id="escaped-space-stays-in-one-word"),
    pytest.param(
        'import os\n\ndef f(y):\n    os.system(f"echo \'a|b;c>d\' {y}")\n', "os.system",
        'import os\nimport subprocess\n\ndef f(y):\n    subprocess.call(["echo", "a|b;c>d", str(y)])\n',
        id="quoted-metacharacters-are-literal"),
]


@pytest.mark.parametrize("source,call,expected", EXACT)
def test_exact_output(source, call, expected):
    out = fixed(source, call, **NODASH)
    assert out == expected
    ast.parse(out)


def test_exact_output_with_default_guard_includes_helper_once():
    out = fixed('import os\n\ndef f(host):\n    os.system(f"ping -c 1 {host}")\n', "os.system")
    expected = (
        "import os\nimport subprocess\n\n\n" + HELPER + "\n\n\n"
        'def f(host):\n    subprocess.call(["ping", "-c", "1", _reject_leading_dash(host)])\n'
    )
    assert out == expected
    assert out.count("def _reject_leading_dash") == 1
    ast.parse(out)


def test_guard_is_idempotent_on_a_second_fix():
    src = dedent('''
        import os

        def a(h):
            os.system(f"cat {h}")

        def b(h):
            os.system(f"ls {h}")
        ''')
    once = fix_source(src, line_of(src, "cat"), "os.system").new_source
    twice = fix_source(once, line_of(once, "ls {h}"), "os.system").new_source
    assert twice.count("def _reject_leading_dash") == 1
    assert twice.count("import subprocess") == 1
    assert 'subprocess.call(["ls", _reject_leading_dash(h)])' in twice


def test_guard_not_applied_after_double_dash_or_to_int_or_affix():
    out = fixed('import os\n\ndef f(p, n, v):\n    os.system(f"grep -e x -- {p} --n={v} %d" % n)\n'.replace(
        ' %d" % n', '"'), "os.system")
    assert '"--", str(p)' in out            # exempt after "--"
    assert '"--n=" + str(v)' in out         # affix starts with literal
    assert "_reject_leading_dash" not in out
    out2 = fixed('import os\n\ndef f(n):\n    os.system("sleep %d" % n)\n', "os.system")
    assert "_reject_leading_dash" not in out2 and "str(int(n))" in out2


def test_reject_leading_dash_helper_behaviour(tmp_path):
    out = fixed('import os\n\ndef f(v):\n    return os.system(f"echo {v}")\n', "os.system")
    ok = run_module_function(out, "f", "hello", tmp_path / "ok")[0]
    assert ok.returncode == 0 and "hello" in ok.stdout and ok.stdout.strip().endswith("0")
    bad = run_module_function(out, "f", "-n", tmp_path / "bad")[0]
    assert bad.returncode != 0 and "ValueError" in bad.stderr
    loose = fixed('import os\n\ndef f(v):\n    return os.system(f"echo {v}")\n', "os.system", **NODASH)
    allowed = run_module_function(loose, "f", "-n", tmp_path / "loose")[0]
    assert allowed.returncode == 0


# --------------------------------------------------------------------------------------------
# formatting preservation on awkward files
# --------------------------------------------------------------------------------------------

def test_crlf_and_bom_are_preserved(tmp_path):
    src = ('\ufeff# -*- coding: utf-8 -*-\r\nimport os\r\n\r\ndef f(h):\r\n    os.system(f"cat {h}")  # c\r\n')
    raw = src.encode("utf-8")
    write_project(tmp_path, {"app.py": raw})
    edit = fix_source(raw.decode("utf-8-sig") if False else src.lstrip("\ufeff"), 5, "os.system", NODASH,
                      tmp_path=tmp_path / "p1")
    assert "\r\n" in edit.new_source and "\n" not in edit.new_source.replace("\r\n", "")
    assert edit.new_source.endswith('subprocess.call(["cat", str(h)])  # c\r\n')
    # a real BOM is kept by the encoding recorded on the edit
    ctx_dir = tmp_path / "p2"
    write_project(ctx_dir, {"app.py": raw})
    from pyspector.fix.operators.base import build_context
    ctx = build_context(ctx_dir, make_descriptor("app.py", 5, "os.system"))
    op = registry.get(OPERATOR_ID)
    edit2 = op.apply(op.match(ctx), registry.validate_params(OPERATOR_ID, NODASH))
    assert edit2.encoding == "utf-8-sig"
    assert edit2.new_source.encode(edit2.encoding).startswith(b"\xef\xbb\xbf")


def test_crlf_with_the_guard_helper_has_no_bare_newlines():
    src = 'import os\r\n\r\ndef f(h):\r\n    os.system(f"cat {h}")\r\n'
    out = fix_source(src, 4, "os.system").new_source
    assert out.count("\r\n") == out.count("\n") and "_reject_leading_dash(h)" in out
    ast.parse(out)


def test_tab_indented_file_gets_a_tab_indented_helper():
    src = "import os\n\n\ndef f(h):\n\tif h:\n\t\tos.system(f'cat {h}')\n"
    out = fix_source(src, 6, "os.system").new_source
    assert "\n\t\"\"\"Return" in out and "\n    " not in out
    ast.parse(out)
    compile(out, "app.py", "exec")


def test_tabs_and_blank_lines_untouched():
    src = "import os\n\n\ndef f(h):\n\tif h:\n\t\tos.system(f'cat {h}')\n\n\n\treturn 1\n"
    out = fixed(src, "os.system", **NODASH)
    assert out == ("import os\nimport subprocess\n\n\ndef f(h):\n\tif h:\n\t\t"
                   "subprocess.call(['cat', str(h)])\n\n\n\treturn 1\n")


def test_non_ascii_source_and_byte_columns_pick_the_right_call():
    src = ('import os\n\ndef f(a, b):\n'
           '    x = "caf\u00e9 \u2603"; os.system(f"echo {a}"); os.system(f"echo \u00e9 {b}")\n')
    line = line_of(src, "os.system")
    first = fix_source(src, line, "os.system", NODASH, **call_span(src, line, 0)).new_source
    assert 'subprocess.call(["echo", str(a)]); os.system(f"echo \u00e9 {b}")' in first
    second = fix_source(src, line, "os.system", NODASH, **call_span(src, line, 1)).new_source
    assert 'os.system(f"echo {a}"); subprocess.call(["echo", "\u00e9", str(b)])' in second
    assert "caf\u00e9 \u2603" in second
    with pytest.raises(NoSafeFix, match="ambiguous"):
        fix_source(src, line, "os.system", NODASH)   # no columns: never guess


def test_non_ascii_literals_stay_readable_and_quotes_are_escaped():
    out = fixed("import os\n\ndef f(h):\n    os.system(f\"echo 'caf\u00e9 \\\"{h}\\\" \u2603'\")\n", "os.system", **NODASH)
    ast.parse(out)
    assert '"caf\u00e9 \\"" + str(h) + "\\" \u2603"' in out


def test_latin1_source_unencodable_chars_are_escaped():
    src = "# -*- coding: latin-1 -*-\nimport os\n\ndef f(h):\n    os.system(f\"echo \u00e9 {h}\")\n".encode("latin-1")
    from pyspector.fix.operators.base import build_context
    d = scratch_dir()
    write_project(d, {"app.py": src})
    ctx = build_context(d, make_descriptor("app.py", 5, "os.system"))
    op = registry.get(OPERATOR_ID)
    edit = op.apply(op.match(ctx), registry.validate_params(OPERATOR_ID, NODASH))
    assert edit.encoding.lower().replace("_", "-") in ("iso-8859-1", "latin-1")
    edit.new_source.encode(edit.encoding)   # writable back


def test_shadowed_subprocess_name_is_refused():
    src = "import os\n\ndef f(h, subprocess):\n    os.system(f'cat {h}')\n"
    with pytest.raises(NoSafeFix, match="already bound"):
        fix_source(src, 4, "os.system")


def test_shadowed_str_is_refused():
    src = "import os\n\ndef f(h, str):\n    os.system(f'cat {h}')\n"
    with pytest.raises(NoSafeFix, match="'str' is shadowed"):
        fix_source(src, 4, "os.system", NODASH)


def test_helper_name_conflict_is_refused():
    src = "import os\n\ndef _reject_leading_dash(v):\n    return v\n\ndef f(h):\n    os.system(f'cat {h}')\n"
    with pytest.raises(NoSafeFix, match="already defined differently"):
        fix_source(src, 7, "os.system")


def test_local_variable_named_subprocess_module_is_reused_when_it_is_the_module():
    src = "import os\nimport subprocess\n\ndef f(h):\n    os.system(f'cat {h}')\n"
    out = fix_source(src, 5, "os.system", NODASH).new_source
    assert out.count("import subprocess") == 1


# --------------------------------------------------------------------------------------------
# behaviour: same output on benign input, the injection does NOT run
# --------------------------------------------------------------------------------------------

BEHAVIOUR = [
    ("os-system-fstring", "import os\n\ndef run(v):\n    return os.system(f\"echo hello {v}\")\n", "os.system"),
    ("os-system-concat", "import os\n\ndef run(v):\n    return os.system(\"echo hello \" + v)\n", "os.system"),
    ("os-system-percent", "import os\n\ndef run(v):\n    return os.system(\"echo hello %s\" % v)\n", "os.system"),
    ("os-system-format", "import os\n\ndef run(v):\n    return os.system(\"echo hello {}\".format(v))\n", "os.system"),
    ("os-system-single-quoted", "import os\n\ndef run(v):\n    return os.system(f\"echo 'hello {v}'\")\n", "os.system"),
    ("os-system-double-quoted", "import os\n\ndef run(v):\n    return os.system(f'echo \"hello {v}\"')\n", "os.system"),
    ("os-system-affix", "import os\n\ndef run(v):\n    return os.system(f\"echo --x={v} end\")\n", "os.system"),
    ("os-popen", "import os\n\ndef run(v):\n    return os.popen(f\"echo hello {v}\").read()\n", "os.popen"),
    ("sp-run", "import subprocess\n\ndef run(v):\n    return subprocess.run(f\"echo hello {v}\", shell=True,"
               " capture_output=True, text=True).stdout\n", "subprocess.run"),
    ("sp-check-output", "import subprocess\n\ndef run(v):\n    return subprocess.check_output(\"echo hello \" + v,"
                        " shell=True, text=True)\n", "subprocess.check_output"),
    ("sp-call", "import subprocess\n\ndef run(v):\n    return subprocess.call(f\"echo hello {v}\", shell=True)\n",
     "subprocess.call"),
    ("sp-check-call", "import subprocess\n\ndef run(v):\n    return subprocess.check_call(f\"echo hello {v}\","
                      " shell=True)\n", "subprocess.check_call"),
    ("sp-popen", "import subprocess\n\ndef run(v):\n    p = subprocess.Popen(f\"echo hello {v}\", shell=True,"
                 " stdout=subprocess.PIPE, text=True)\n    return p.communicate()[0]\n", "subprocess.Popen"),
    ("non-ascii", "import os\n\ndef run(v):\n    return os.system(f\"echo caf\u00e9 {v}\")\n", "os.system"),
]


@pytest.mark.parametrize("name,source,call", BEHAVIOUR, ids=[b[0] for b in BEHAVIOUR])
def test_benign_behaviour_is_identical_and_injection_does_not_run(name, source, call, tmp_path):
    line = line_of(source, call + "(")
    fixed_src = fix_source(source, line, call).new_source
    ast.parse(fixed_src)
    benign = "world"
    orig_run, orig_dir = run_module_function(source, "run", benign, tmp_path / "orig_benign")
    fix_run, fix_dir = run_module_function(fixed_src, "run", benign, tmp_path / "fix_benign")
    assert orig_run.returncode == 0, orig_run.stderr
    assert fix_run.returncode == 0, fix_run.stderr
    assert fix_run.stdout == orig_run.stdout     # same output (and same return value repr)

    quote = "'" if "'hello" in source else ('"' if 'echo "hello' in source or '\\"hello' in source else "")
    injection = "x%s; echo PWNED > pwned.txt; echo %s" % (quote, quote)
    orig_bad, orig_bad_dir = run_module_function(source, "run", injection, tmp_path / "orig_bad")
    fix_bad, fix_bad_dir = run_module_function(fixed_src, "run", injection, tmp_path / "fix_bad")
    assert (orig_bad_dir / "pwned.txt").exists(), "the original must be injectable for this test to mean anything"
    assert not (fix_bad_dir / "pwned.txt").exists()
    # the hostile value is either echoed back literally or rejected by the guard - never executed
    assert fix_bad.returncode != 0 or "pwned.txt" in fix_bad.stdout


def test_injected_value_is_one_literal_argument(tmp_path):
    src = "import os\n\ndef run(v):\n    return os.system(f\"echo {v}\")\n"
    out = fix_source(src, 4, "os.system", NODASH).new_source
    proc, cwd = run_module_function(out, "run", "a b; touch hacked", tmp_path / "x")
    assert proc.stdout.splitlines()[0] == "a b; touch hacked"
    assert not (cwd / "hacked").exists()


def test_option_injection_is_blocked_by_default_but_not_a_shell_issue(tmp_path):
    src = "import subprocess\n\ndef run(v):\n    return subprocess.check_output(f\"echo {v}\", shell=True, text=True)\n"
    out = fix_source(src, 4, "subprocess.check_output").new_source
    proc, _ = run_module_function(out, "run", "--version", tmp_path / "opt")
    assert proc.returncode != 0 and "ValueError" in proc.stderr


def test_exit_code_semantics_of_os_system_replacement(tmp_path):
    src = "import os\n\ndef run(v):\n    return os.system(f\"python -c 'import sys; sys.exit(0)' {v}\")\n"
    # python -c is a shell/interpreter code flag: must be refused, never silently rewritten
    with pytest.raises(NoSafeFix):
        fix_source(src, 4, "os.system")
    src2 = "import os\nimport sys\n\ndef run(v):\n    return os.system(f\"{sys.executable} -V {v}\")\n"
    with pytest.raises(NoSafeFix, match="interpolated"):
        fix_source(src2, 5, "os.system")
    ok = "import os\n\ndef run(v):\n    return os.system(f\"true {v}\")\n"
    bad = "import os\n\ndef run(v):\n    return os.system(f\"false {v}\")\n"
    for source, expect_zero in ((ok, True), (bad, False)):
        fx = fix_source(source, 4, "os.system", NODASH).new_source
        proc, _ = run_module_function(fx, "run", "x", tmp_path / ("c" + str(expect_zero)))
        assert (proc.stdout.strip() == "0") == expect_zero


# --------------------------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------------------------

REFUSALS = [
    ("pipe", 'import os\ndef f(h):\n    os.system(f"cat {h} | wc -l")\n', "os.system", "pipe"),
    ("redirect-out", 'import os\ndef f(h):\n    os.system(f"echo {h} > out.txt")\n', "os.system", "redirect"),
    ("redirect-in", 'import os\ndef f(h):\n    os.system(f"wc < {h}")\n', "os.system", "redirect"),
    ("and", 'import os\ndef f(h):\n    os.system(f"make && echo {h}")\n', "os.system", "'&'"),
    ("or", 'import os\ndef f(h):\n    os.system(f"make || echo {h}")\n', "os.system", "pipe"),
    ("semicolon", 'import os\ndef f(h):\n    os.system(f"make; echo {h}")\n', "os.system", "separator"),
    ("background", 'import os\ndef f(h):\n    os.system(f"sleep {h} &")\n', "os.system", "'&'"),
    ("glob-star", 'import os\ndef f(h):\n    os.system(f"ls *.py {h}")\n', "os.system", "glob"),
    ("glob-question", 'import os\ndef f(h):\n    os.system(f"ls a?.py {h}")\n', "os.system", "glob"),
    ("glob-bracket", 'import os\ndef f(h):\n    os.system(f"ls [ab].py {h}")\n', "os.system", "glob"),
    ("variable", 'import os\ndef f(h):\n    os.system(f"echo $HOME {h}")\n', "os.system", "'$'"),
    ("variable-in-dquotes", 'import os\ndef f(h):\n    os.system(f"echo \\"$HOME {h}\\"")\n', "os.system", "'$'"),
    ("backtick", 'import os\ndef f(h):\n    os.system(f"echo `date` {h}")\n', "os.system", "backtick"),
    ("subshell", 'import os\ndef f(h):\n    os.system(f"(cd /tmp; ls) {h}")\n', "os.system", "subshell"),
    ("cmd-subst", 'import os\ndef f(h):\n    os.system(f"echo $(date) {h}")\n', "os.system", "'$'"),
    ("tilde", 'import os\ndef f(h):\n    os.system(f"ls ~/x {h}")\n', "os.system", "tilde"),
    ("comment", 'import os\ndef f(h):\n    os.system(f"ls # {h}")\n', "os.system", "comment"),
    ("brace", 'import os\ndef f(h):\n    os.system(f"echo {{a,b}} {h}")\n', "os.system", "brace"),
    ("env-prefix", 'import os\ndef f(h):\n    os.system(f"FOO=1 ls {h}")\n', "os.system", "environment assignment"),
    ("builtin", 'import os\ndef f(h):\n    os.system(f"cd {h}")\n', "os.system", "builtin"),
    ("export", 'import os\ndef f(h):\n    os.system(f"export {h}")\n', "os.system", "builtin"),
    ("program-interpolated", 'import os\ndef f(h):\n    os.system(f"{h} --version")\n', "os.system", "program"),
    ("program-prefix-interpolated", 'import os\ndef f(h):\n    os.system(f"{h}x --version")\n', "os.system", "program"),
    ("newline", 'import os\ndef f(h):\n    os.system(f"ls\\nrm {h}")\n', "os.system", "newline"),
    ("unbalanced-quote", 'import os\ndef f(h):\n    os.system(f"echo \'{h}")\n', "os.system", "unbalanced"),
    ("backslash-before-placeholder", 'import os\ndef f(h):\n    os.system(f"echo \\\\{h}")\n', "os.system", "backslash"),
    ("sh-c", 'import os\ndef f(h):\n    os.system(f"sh -c \'echo {h}\'")\n', "os.system", "script"),
    ("bash-lc", 'import os\ndef f(h):\n    os.system(f"bash -lc \\"ls {h}\\"")\n', "os.system", "script"),
    ("sudo-sh-c", 'import os\ndef f(h):\n    os.system(f"sudo sh -c \'ls {h}\'")\n', "os.system", "script"),
    ("python-c", 'import os\ndef f(h):\n    os.system(f"python3 -c \'print({h})\'")\n', "os.system", "script"),
    ("perl-e", 'import os\ndef f(h):\n    os.system(f"perl -e \'print {h}\'")\n', "os.system", "script"),
    ("ssh", 'import os\ndef f(h):\n    os.system(f"ssh host ls {h}")\n', "os.system", "forwards"),
    ("awk", 'import os\ndef f(h):\n    os.system(f"awk \'/x/ {{print {h}}}\' f")\n', "os.system", "program"),
    ("sed", 'import os\ndef f(h):\n    os.system(f"sed -n \'{h}p\' f")\n', "os.system", "program"),
    ("find-exec", 'import os\ndef f(h):\n    os.system(f"find . -name {h} -exec ls \\\\;")\n', "os.system", "runs another command"),
    ("eval", 'import os\ndef f(h):\n    os.system(f"eval {h}")\n', "os.system", "builtin"),
    ("no-interpolation", 'import os\ndef f(h):\n    os.system("ls -l")\n', "os.system", "nothing to fix"),
    ("variable-command-used-elsewhere", 'import os\ndef f(h):\n    cmd = f"ls {h}"\n    print(cmd)\n    os.system(cmd)\n',
     "os.system", "used elsewhere"),
    ("variable-command-from-a-call", 'import os\ndef f(h):\n    cmd = f"ls {h}" if h else build(h)\n    os.system(cmd)\n',
     "os.system", "statically reconstructible"),
    ("call-result-command", 'import os\ndef f(h):\n    os.system(build(h))\n', "os.system", "statically reconstructible"),
    ("conditional-command", 'import os\ndef f(h):\n    os.system("a " + h if h else "b")\n', "os.system", "statically reconstructible"),
    ("join-expression", 'import os\ndef f(h):\n    os.system(" ".join(h))\n', "os.system", "statically reconstructible"),
    ("list-interpolation", 'import os\ndef f(h):\n    os.system(f"ls {[1, 2]}")\n', "os.system", "not a simple value"),
    ("tuple-interpolation", 'import os\ndef f(a, b):\n    os.system(f"ls {a, b}")\n', "os.system", "not a simple value"),
    ("repr-conversion", 'import os\ndef f(h):\n    os.system(f"ls {h!r}")\n', "os.system", "!r"),
    ("format-spec", 'import os\ndef f(h):\n    os.system(f"ls {h:>8}")\n', "os.system", "format spec"),
    ("debug-field", 'import os\ndef f(h):\n    os.system(f"ls {h=}")\n', "os.system", "self-documenting"),
    ("percent-r", 'import os\ndef f(h):\n    os.system("ls %r" % h)\n', "os.system", "unsupported"),
    ("percent-width", 'import os\ndef f(h):\n    os.system("ls %10s" % h)\n', "os.system", "unsupported"),
    ("percent-mapping", 'import os\ndef f(h):\n    os.system("ls %(a)s" % {"a": h})\n', "os.system", "unsupported"),
    ("percent-count", 'import os\ndef f(h):\n    os.system("ls %s %s" % (h,))\n', "os.system", "count"),
    ("format-attr", 'import os\ndef f(h):\n    os.system("ls {0.name}".format(h))\n', "os.system", "attribute"),
    ("format-spec-field", 'import os\ndef f(h):\n    os.system("ls {:>8}".format(h))\n', "os.system", "format spec"),
    ("format-star", 'import os\ndef f(h):\n    os.system("ls {}".format(*h))\n', "os.system", "star"),
    ("format-unused", 'import os\ndef f(h, g):\n    os.system("ls {}".format(h, g))\n', "os.system", "unused"),
    ("bytes-command", 'import os\ndef f(h):\n    os.system(b"ls " + h)\n', "os.system", "statically reconstructible"),
    ("comment-in-expression", 'import os\ndef f(h):\n    os.system(("ls "  # why\n               + h))\n', "os.system", "comments"),
    ("shlex-quote-inside-quotes", 'import os\nimport shlex\ndef f(h):\n    os.system(f"echo \'{shlex.quote(h)}\'")\n', "os.system", "double quoting"),
    ("sp-shell-variable", 'import subprocess\ndef f(h, s):\n    subprocess.run(f"ls {h}", shell=s)\n', "subprocess.run", "literal True"),
    ("sp-no-shell", 'import subprocess\ndef f(h):\n    subprocess.run(f"ls {h}")\n', "subprocess.run", "no shell"),
    ("sp-shell-false", 'import subprocess\ndef f(h):\n    subprocess.run(f"ls {h}", shell=False)\n', "subprocess.run", "literal True"),
    ("sp-kwargs", 'import subprocess\ndef f(h, k):\n    subprocess.run(f"ls {h}", shell=True, **k)\n', "subprocess.run", "kwargs"),
    ("sp-star-args", 'import subprocess\ndef f(h, a):\n    subprocess.run(*a, shell=True)\n', "subprocess.run", "kwargs"),
    ("sp-executable", 'import subprocess\ndef f(h):\n    subprocess.run(f"ls {h}", shell=True, executable="/bin/bash")\n', "subprocess.run", "executable"),
    ("sp-list-with-shell", 'import subprocess\ndef f(h):\n    subprocess.run(["ls", h], shell=True)\n', "subprocess.run", "argument list"),
    ("sp-positional-extra", 'import subprocess\ndef f(h):\n    subprocess.Popen(f"ls {h}", 0, shell=True)\n', "subprocess.Popen", "positional"),
    ("popen-write-mode", 'import os\ndef f(h):\n    os.popen(f"cat {h}", "w")\n', "os.popen", "reading"),
    ("popen-buffering", 'import os\ndef f(h):\n    os.popen(f"cat {h}", "r", 1)\n', "os.popen", "buffering"),
    ("popen-close-status", 'import os\ndef f(h):\n    st = os.popen(f"cat {h}").close()\n', "os.popen", "exit status"),
    ("os-system-extra-arg", 'import os\ndef f(h):\n    os.system(f"ls {h}", 1)\n', "os.system", "extra"),
    ("dangerous-arg-is-cwd", 'import subprocess\ndef f(h):\n    subprocess.run(f"ls {h}", shell=True, cwd=h)\n', "subprocess.run", "is not the command"),
]


LOOKUP = """from flask import Flask, render_template, request
import subprocess
import os

app = Flask(__name__)


@app.route("/lab1", methods=["GET", "POST"])
def lab1():
    if request.method == "POST":
        domain = request.form.get("domain", "")
        os_type = request.form.get("os", "")

        if os_type == "win":
            command = f"nslookup {domain}"
        else:
            command = f"dig {domain}"

        try:
            process = subprocess.Popen(
                command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            stdout, stderr = process.communicate()
            output = stdout.decode("utf-8") + stderr.decode("utf-8")
        except Exception as e:
            output = str(e)

        return render_template("lab1.html", output=output)

    return render_template("lab1.html")
"""


def test_a_command_built_in_each_branch_becomes_an_argument_list_in_each():
    # the run's lab: the program depends on a form field, the domain is interpolated, and the shell runs it
    out = fixed(LOOKUP, "subprocess.Popen", "process = subprocess.Popen(")
    assert '            command = ["nslookup", _reject_leading_dash(domain)]\n' in out
    assert '            command = ["dig", _reject_leading_dash(domain)]\n' in out
    assert "                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE\n" in out
    assert "shell=True" not in out and HELPER in out
    no_dash = fixed(LOOKUP, "subprocess.Popen", "process = subprocess.Popen(", **NODASH)
    assert '            command = ["dig", str(domain)]\n' in no_dash


@pytest.mark.parametrize("name,source,call,fragment", REFUSALS, ids=[r[0] for r in REFUSALS])
def test_refusals(name, source, call, fragment):
    line = line_of(source, call.split(".")[-1] + "(")
    kwargs = {}
    if name == "dangerous-arg-is-cwd":
        kwargs = {"arg_keyword": "cwd"}
    with pytest.raises(NoSafeFix) as err:
        fix_source(source, line, call, None, **kwargs)
    assert fragment.lower() in err.value.reason.lower(), err.value.reason


def test_dangerous_argument_index_other_than_command_is_refused():
    src = "import subprocess\n\ndef f(h):\n    subprocess.run(f'ls {h}', shell=True)\n"
    with pytest.raises(NoSafeFix, match="not the command"):
        fix_source(src, 4, "subprocess.run", None, arg_index=3)


def test_unrelated_sink_is_not_applicable():
    src = "import os\n\ndef f(h):\n    eval(h)\n"
    from pyspector.fix.operators.base import build_context
    d = scratch_dir()
    write_project(d, {"app.py": src})
    ctx = build_context(d, make_descriptor("app.py", 4, "eval"))
    assert registry.get(OPERATOR_ID).match(ctx) is None


def test_local_shadowing_of_os_is_not_applicable():
    src = "def f(os, h):\n    os.system(f'ls {h}')\n"
    from pyspector.fix.operators.base import build_context
    d = scratch_dir()
    write_project(d, {"app.py": src})
    ctx = build_context(d, make_descriptor("app.py", 2, "os.system"))
    assert registry.get(OPERATOR_ID).match(ctx) is None


def test_descriptor_pointing_at_a_blank_line_is_not_applicable():
    from pyspector.fix.operators.base import build_context
    src = "import os\n\n\ndef f(h):\n    os.system(f'ls {h}')\n"
    d = scratch_dir()
    write_project(d, {"app.py": src})
    ctx = build_context(d, make_descriptor("app.py", 2, "os.system"))
    assert registry.get(OPERATOR_ID).match(ctx) is None


def test_parameter_validation_through_registry():
    assert registry.validate_params(OPERATOR_ID, None) == {"reject_leading_dash": True,
                                                           "preserve_os_system_status": True}
    assert registry.validate_params(OPERATOR_ID, {"reject_leading_dash": False}) == {
        "reject_leading_dash": False, "preserve_os_system_status": True}
    assert registry.validate_params(OPERATOR_ID, {"preserve_os_system_status": False})["preserve_os_system_status"] is False
    with pytest.raises(ParamError):
        registry.validate_params(OPERATOR_ID, {"reject_leading_dash": "yes"})
    with pytest.raises(ParamError):
        registry.validate_params(OPERATOR_ID, {"code": "os.system('x')"})


def test_postcondition_detects_a_noop_edit():
    from pyspector.fix.operators.base import Edit, build_context
    src = "import os\n\ndef f(h):\n    os.system(f'ls {h}')\n"
    d = scratch_dir()
    write_project(d, {"app.py": src})
    ctx = build_context(d, make_descriptor("app.py", 4, "os.system"))
    op = registry.get(OPERATOR_ID)
    problems = op.postconditions(ctx, Edit(file="app.py", new_source=src), {})
    assert problems and "did not decrease" in problems[0]
    broken = op.postconditions(ctx, Edit(file="app.py", new_source="def ("), {})
    assert broken and "does not parse" in broken[0]


# --------------------------------------------------------------------------------------------
# default: os.system semantics are preserved by the injected helper
# --------------------------------------------------------------------------------------------

def _default_fix(source: str, needle: str, call: str = "os.system", **params):
    src = dedent(source)
    return _fix_source(src, line_of(src, needle), call, params or None).new_source


def test_default_os_system_rewrite_uses_the_status_preserving_helper_once():
    out = _default_fix('''
        import os

        def a(h):
            os.system(f"cat {h}")

        def b(h):
            rc = os.system(f"ls {h}")
            return rc
        ''', "cat")
    assert "_run_without_shell([\"cat\", _reject_leading_dash(h)])" in out
    assert out.count("def _run_without_shell") == 1 and out.count("def _reject_leading_dash") == 1
    assert "import subprocess" in out
    ast.parse(out)
    again = _default_fix(out, "ls {h}")
    assert again.count("def _run_without_shell") == 1 and "rc = _run_without_shell([" in again
    ast.parse(again)


def test_default_rewrite_follows_an_aliased_subprocess_import():
    out = _default_fix('''
        import os
        import subprocess as sp

        def f(h):
            os.system(f"cat {h}")
        ''', "cat")
    assert "code = sp.call(argv)" in out and "_run_without_shell([" in out
    ast.parse(out)


def test_opting_out_gives_the_plain_subprocess_call_without_the_helper():
    out = _default_fix("import os\n\ndef f(h):\n    os.system(f\"cat {h}\")\n", "cat", preserve_os_system_status=False)
    assert "subprocess.call([" in out and "_run_without_shell" not in out


def test_other_calls_do_not_get_the_system_helper():
    out = _default_fix('''
        import subprocess

        def f(h):
            subprocess.run("cat " + h, shell=True, check=True)
        ''', "subprocess.run", call="subprocess.run")
    assert "_run_without_shell" not in out and "subprocess.run([" in out


def test_the_helper_returns_what_os_system_returns():
    import os
    import sys
    import subprocess

    if os.name == "nt":
        pytest.skip("wait-status encoding is POSIX specific")
    ns: dict = {"subprocess": subprocess}
    exec(shell_free.system_helper_source("subprocess"), ns)
    run = ns["_run_without_shell"]
    exe = sys.executable
    cases = [
        ([exe, "-c", "pass"], "%s -c pass" % exe),
        ([exe, "-c", "import sys; sys.exit(3)"], "%s -c 'import sys; sys.exit(3)'" % exe),
        (["definitely-not-a-program-xyz", "a"], "definitely-not-a-program-xyz a"),
    ]
    for argv, shell_cmd in cases:
        assert run(argv) == os.system(shell_cmd), argv
    assert run(["definitely-not-a-program-xyz"]) == 127 << 8
    import signal

    killed = [exe, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)"]
    # a child killed by a signal: a shell that execs its last command (bash) hands back the raw wait status, one
    # that forks it (dash, /bin/sh on Debian/Ubuntu) exits 128+N; both say "terminated by SIGTERM"
    by_signal = (int(signal.SIGTERM), (128 + int(signal.SIGTERM)) << 8)
    assert run(killed) in by_signal
    assert os.system("%s -c 'import os, signal; os.kill(os.getpid(), signal.SIGTERM)'" % exe) in by_signal


def test_a_fixed_app_keeps_a_missing_programs_status_instead_of_raising():
    src = dedent('''
        import os

        def run(name):
            return os.system(f"definitely-not-a-program-xyz {name}")
        ''')
    patched = _fix_source(src, line_of(src, "definitely"), "os.system").new_source
    original_ns: dict = {}
    exec(src, original_ns)
    patched_ns: dict = {}
    exec(patched, patched_ns)
    assert patched_ns["run"]("x") == original_ns["run"]("x") == 127 << 8


ERROR_PATH = '''import subprocess


def run(command):
    try:
        completed = subprocess.run(f"echo {command}", shell=True, capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.SubprocessError) as error:
        return {"error": str(error)}
    return {"output": completed.stdout}
'''


def test_a_refused_leading_dash_takes_the_handlers_own_error_path():
    """The reviewer's objection was that _reject_leading_dash raises a ValueError the route's "except (OSError,
    subprocess.SubprocessError) as error:" does not catch: HTTP 500 for a value starting with "-".  The handler now
    catches it too."""
    out = fixed(ERROR_PATH, "subprocess.run")
    assert 'subprocess.run(["echo", _reject_leading_dash(command)], capture_output=True, text=True, timeout=3)' in out
    assert "except (OSError, subprocess.SubprocessError, ValueError) as error:" in out
    ast.parse(out)
    # a single process error becomes a tuple with ValueError
    single = ERROR_PATH.replace("except (OSError, subprocess.SubprocessError) as error:", "except OSError as error:")
    assert "except (OSError, ValueError) as error:" in fixed(single, "subprocess.run")
    # a handler that already catches it, or no try at all: nothing else changes
    broad = ERROR_PATH.replace("except (OSError, subprocess.SubprocessError) as error:", "except Exception as error:")
    assert "except Exception as error:" in fixed(broad, "subprocess.run")
    bare = 'import subprocess\n\n\ndef run(command):\n    return subprocess.run(f"echo {command}", shell=True)\n'
    assert "except" not in fixed(bare, "subprocess.run")
    # without the guard there is no ValueError to route
    assert "except (OSError, subprocess.SubprocessError) as error:" in fixed(ERROR_PATH, "subprocess.run", **NODASH)
