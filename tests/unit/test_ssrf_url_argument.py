"""An SSRF needs the request to choose the URL: a tainted ``json=``, ``params=``, ``headers=`` or ``data=`` of a fixed
URL is no SSRF (818 of run43-30d's SSRF_001 findings of a day were such keywords, ``timeout=`` among them).  The
URL itself - positional or passed as ``url=`` - still is."""
from __future__ import annotations

import pytest

from test_taint_engine_extension import findings_for


@pytest.mark.parametrize("call", [
    'requests.post("https://api.example.com/v1/items", json=payload)',
    'requests.get(API_URL, params=params)',
    'httpx.get(API_URL, headers=headers)',
    'requests.post(API_URL, data=value)',
    'httpx.post(API_URL, timeout=value)',
])
def test_a_tainted_option_of_a_fixed_url_is_no_ssrf(call):
    code = '''
        import httpx
        import requests
        API_URL = "https://api.example.com/v1"
        value = request.args.get("q")
        payload = {"q": value}
        params = {"city": value}
        headers = {"X-Token": value}
        return %s
    ''' % call
    assert not findings_for(code, "SSRF_001"), call


@pytest.mark.parametrize("call", [
    'requests.get(target)',
    'requests.get(url=target, timeout=5)',
    'httpx.request("GET", target)',
])
def test_the_url_the_request_chooses_is_still_ssrf(call):
    code = '''
        import httpx
        import requests
        target = request.args.get("url")
        return %s
    ''' % call
    assert findings_for(code, "SSRF_001"), call
