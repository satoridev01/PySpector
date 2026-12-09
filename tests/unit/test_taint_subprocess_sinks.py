"""PY102 fires for every subprocess entry point that runs a tainted command (not only ``subprocess.run``):
pygoat's command-injection lab calls ``subprocess.Popen(command, shell=True, ...)`` over several lines."""
from __future__ import annotations

import pytest

from test_taint_engine_extension import findings_for


@pytest.mark.parametrize("call", [
    "subprocess.Popen(cmd, shell=True)",
    "subprocess.call(cmd, shell=True)",
    "subprocess.check_call(cmd, shell=True)",
    "subprocess.check_output(cmd, shell=True)",
    "subprocess.getoutput(cmd)",
    "subprocess.getstatusoutput(cmd)",
])
def test_other_subprocess_calls_fire(call):
    code = f"""
        domain = request.form.get('domain', '')
        cmd = f"dig {{domain}}"
        {call}
    """
    assert findings_for(code, "PY102"), f"PY102 must fire for {call}"


def test_multiline_popen_fires():
    code = """
        domain = request.form.get('domain', '')
        command = f"dig {domain}"
        process = subprocess.Popen(
            command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
    """
    assert findings_for(code, "PY102")


def test_shlex_quoted_popen_does_not_fire():
    code = """
        domain = shlex.quote(request.form.get('domain', ''))
        subprocess.Popen(f"dig {domain}", shell=True)
    """
    assert not findings_for(code, "PY102")


def test_constant_popen_does_not_fire():
    code = """
        subprocess.Popen("dig example.com", shell=True)
    """
    assert not findings_for(code, "PY102")
