"""An open redirect needs the target's scheme and host.  A target the framework builds for one of the app's own
endpoints (``redirect(url_for("success", name=user))``) or that starts with one of the app's paths
(``redirect(f"/login/?next={path}")``) stays on the app's origin whatever the request adds - 62% of run43-30d's
OPEN_REDIRECT001 findings of a day were such targets, and none could be verified.  A target the request chooses, or
one after a bare "/" (``"/" + target`` is ``//evil.com``), is still an open redirect."""
from __future__ import annotations

import pytest

from test_taint_engine_extension import findings_for


@pytest.mark.parametrize("target", [
    'url_for("success", name=request.args.get("name"))',
    'url_for("main.jobs", status=request.form.get("status"), source="all")',
    'f"/login/?next={request.args.get(\'next\')}"',
    'reverse("ow-launch") + "?" + request.GET.get("query")',
    '"/moods/" + request.args.get("slug") + "/instructions/"',
])
def test_a_target_that_stays_on_the_apps_origin_is_no_open_redirect(target):
    code = '''
        from flask import redirect, url_for
        from django.urls import reverse
        return redirect(%s)
    ''' % target
    assert not findings_for(code, "OPEN_REDIRECT001"), target


@pytest.mark.parametrize("target", [
    'request.args.get("next")',
    '"/" + request.args.get("next")',
    'f"{request.args.get(\'base\')}/done"',
])
def test_a_target_the_request_chooses_is_still_an_open_redirect(target):
    code = '''
        from flask import redirect
        return redirect(%s)
    ''' % target
    assert findings_for(code, "OPEN_REDIRECT001"), target
