"""RealFetcher egress hardening: no-follow redirects (re-checked) and scheme allowlist."""

import pytest

from adjudge.errors import OutOfScopeError
from adjudge.verify.base import HttpResponse
from adjudge.verify.http import RealFetcher
from adjudge.verify.safety import ScopeGuard


class _ScriptedFetcher(RealFetcher):
    """RealFetcher with the actual network swapped out, to exercise the redirect loop."""

    def __init__(self, guard, responses):
        super().__init__(guard, rate_limit_rps=0)
        self._responses = responses
        self.requested = []

    def _request_once(self, url, host, ip, headers, timeout):
        self.requested.append(url)
        return self._responses[url]


def _guard():
    return ScopeGuard(["acme.com"], resolver=lambda h: {"acme.com": ["93.184.216.34"]}.get(h, []))


def test_redirect_to_metadata_is_refused_before_egress():
    responses = {
        "https://acme.com/": HttpResponse(302, {"location": "http://169.254.169.254/latest/"}),
    }
    fetcher = _ScriptedFetcher(_guard(), responses)
    with pytest.raises(OutOfScopeError):
        fetcher.get("https://acme.com/")
    # only the first (in-scope) hop was requested; the metadata host was never contacted
    assert fetcher.requested == ["https://acme.com/"]


def test_redirect_within_scope_is_followed():
    responses = {
        "https://acme.com/": HttpResponse(302, {"location": "https://acme.com/next"}),
        "https://acme.com/next": HttpResponse(200, {"server": "nginx"}, "ok"),
    }
    fetcher = _ScriptedFetcher(_guard(), responses)
    resp = fetcher.get("https://acme.com/")
    assert resp.status == 200
    assert fetcher.requested == ["https://acme.com/", "https://acme.com/next"]


def test_non_http_scheme_refused():
    fetcher = _ScriptedFetcher(_guard(), {})
    with pytest.raises(OutOfScopeError):
        fetcher.get("file:///etc/passwd")


def test_out_of_scope_first_hop_refused():
    fetcher = _ScriptedFetcher(_guard(), {})
    with pytest.raises(OutOfScopeError):
        fetcher.get("https://evil.com/")
