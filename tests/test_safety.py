"""ScopeGuard: allowlist + anti-rebinding IP checks (no real DNS)."""

from adjudge.verify.safety import ScopeGuard, host_of


def _resolver(mapping):
    return lambda host: mapping.get(host, [])


def test_host_extraction():
    assert host_of("https://acme.com:8443/path?q=1") == "acme.com"
    assert host_of("acme.com:443") == "acme.com"
    assert host_of("acme.com") == "acme.com"


def test_in_scope_public_domain():
    g = ScopeGuard(["acme.com"], resolver=_resolver({"acme.com": ["93.184.216.34"]}))
    assert g.is_in_scope("https://acme.com/login") is True


def test_subdomain_in_scope():
    g = ScopeGuard(["acme.com"], resolver=_resolver({"api.acme.com": ["93.184.216.34"]}))
    assert g.is_in_scope("https://api.acme.com") is True


def test_out_of_scope_domain_refused():
    g = ScopeGuard(["acme.com"], resolver=_resolver({"evil.com": ["93.184.216.34"]}))
    d = g.check("https://evil.com")
    assert d.allowed is False and "not in scope" in d.reason


def test_dns_rebinding_to_private_refused():
    # acme.com is in the allowlist but resolves to an internal address → refuse.
    g = ScopeGuard(["acme.com"], resolver=_resolver({"acme.com": ["10.0.0.5"]}))
    d = g.check("https://acme.com")
    assert d.allowed is False and "blocked address" in d.reason


def test_cloud_metadata_refused():
    g = ScopeGuard(["meta.acme.com"], resolver=_resolver({"meta.acme.com": ["169.254.169.254"]}))
    assert g.is_in_scope("http://meta.acme.com") is False


def test_explicit_private_cidr_allowed():
    # An internal engagement explicitly scopes a private range → allowed.
    g = ScopeGuard(["10.0.0.0/8"], resolver=_resolver({}))
    assert g.is_in_scope("http://10.0.0.5:8080") is True


def test_ip_outside_cidr_refused():
    g = ScopeGuard(["10.0.0.0/8"], resolver=_resolver({}))
    assert g.is_in_scope("http://192.168.1.1") is False


def test_no_scope_configured_refuses_everything():
    g = ScopeGuard([], resolver=_resolver({"acme.com": ["93.184.216.34"]}))
    assert g.is_in_scope("https://acme.com") is False


def test_unresolvable_host_refused():
    g = ScopeGuard(["acme.com"], resolver=_resolver({}))
    d = g.check("https://acme.com")
    assert d.allowed is False and "could not resolve" in d.reason
