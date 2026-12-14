"""A request read that is an operand of an or-default (``data = request.get_json(silent=True) or {}``, the form ten of
122 run43-30d repositories sampled use, 65 times) taints the name it is assigned to, as the bare read does; the
operator's own configuration read the same way (``os.environ.get("X") or "default"``) stays trusted."""
from __future__ import annotations

import pytest

from test_taint_engine_extension import findings_for


@pytest.mark.parametrize("read", ["request.get_json(silent=True) or {}", "request.get_json(force=True) or {}",
                                  "request.get_json(force=True, silent=True) or {}"])
def test_a_json_body_read_with_an_or_default_reaches_a_sql_sink(read):
    code = '''
        data = %s
        cursor.execute("SELECT * FROM users WHERE name = '" + data.get("name") + "'")
    ''' % read
    assert findings_for(code, "PY101"), read


def test_a_json_body_read_with_an_or_default_reaches_a_shell_sink():
    code = '''
        import subprocess
        payload = request.get_json(silent=True) or {}
        subprocess.run(payload["cmd"], shell=True)
    '''
    assert findings_for(code, "PY102")


def test_the_operators_configuration_read_with_an_or_default_stays_trusted():
    code = '''
        import os, subprocess
        command = os.environ.get("BACKUP_COMMAND") or "tar czf /tmp/b.tgz /data"
        subprocess.run(command, shell=True)
    '''
    assert not findings_for(code, "PY102")
