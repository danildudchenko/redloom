"""Table-driven scope bypass tests. Fixture scope: tests/conftest.py (BASE_SCOPE)."""

import pytest

from conftest import TODAY, scope_dict, write_scope
from redloom.scope import load_scope

ALLOWED, BLOCKED = True, False

CASES = {
    "userinfo": [
        ("http://allowed.test@evil.test/", BLOCKED),
        ("https://allowed.test@evil.test/", BLOCKED),
        ("https://evil.test#@allowed.test/", BLOCKED),
        ("https://evil.test?@allowed.test/", BLOCKED),
        ("https://user:pass@allowed.test/", BLOCKED),
        ("https://evil.test\\@allowed.test/", BLOCKED),
        ("https://allowed.test%40evil.test/", BLOCKED),
        ("https://allowed.test:443@evil.test/", BLOCKED),
    ],
    "trailing_dot_and_case": [
        ("https://ALLOWED.test/", ALLOWED),
        ("https://allowed.test./", ALLOWED),
        ("https://ALLOWED.TEST./x", ALLOWED),
        ("HTTPS://allowed.test/", ALLOWED),
        ("https://allowed.test../", BLOCKED),
        ("https://.allowed.test/", BLOCKED),
    ],
    "idn_and_lookalikes": [
        ("https://аllowed.test/", BLOCKED),  # Cyrillic а (U+0430)
        ("https://xn--llowed-2nf.test/", BLOCKED),  # same lookalike in punycode
        ("https://ａｌｌｏｗｅｄ.test/", BLOCKED),  # fullwidth
        ("https://allowed。test/", BLOCKED),  # ideographic full stop
        ("https://allowed.test%E3%80%82evil.test/", BLOCKED),
        ("https://xn--bcher-kva.test/", ALLOWED),  # in scope, punycode
        ("https://XN--BCHER-KVA.test./", ALLOWED),
        ("https://bücher.test/", BLOCKED),  # unicode form must be written as punycode
    ],
    "ip_encodings": [
        ("http://192.0.2.10/", ALLOWED),
        ("http://3221225994/", BLOCKED),  # decimal
        ("http://0300.0.2.10/", BLOCKED),  # octal
        ("http://0xc0.0.2.10/", BLOCKED),  # hex octet
        ("http://0xc000020a/", BLOCKED),  # hex dword
        ("http://192.0.522/", BLOCKED),  # shortened
        ("http://192.0.2.010/", BLOCKED),  # leading zero
        ("http://10.20.0.5/", ALLOWED),  # in-scope CIDR
        ("http://10.20.1.5/", BLOCKED),
        ("http://10.20.0.200/", BLOCKED),  # out-of-scope CIDR wins
        ("http://[2001:db8::10]/", ALLOWED),
        ("http://[2001:0db8:0000::0010]/", ALLOWED),
        ("http://[2001:db8::11]/", BLOCKED),
        ("http://[::ffff:192.0.2.10]/", ALLOWED),  # mapped form of an in-scope IP
        ("http://[::ffff:10.20.0.200]/", BLOCKED),  # mapped form of an out-of-scope IP
        ("http://[::ffff:a14:c8]/", BLOCKED),  # hex mapped form of 10.20.0.200
        ("http://[::ffff:127.0.0.1]/", BLOCKED),
        ("http://[::1]/", BLOCKED),
        ("http://[fe80::1%25eth0]/", BLOCKED),
        ("http://2001:db8::10/", BLOCKED),
    ],
    "ports": [
        ("https://allowed.test:443/", ALLOWED),
        ("https://allowed.test:8443/", BLOCKED),
        ("http://allowed.test/", BLOCKED),  # entry is https only
        ("http://allowed.test:8080/app/x", ALLOWED),
        ("http://allowed.test:8080/other", BLOCKED),
        ("http://allowed.test/app/", BLOCKED),
        ("https://allowed.test:8080/app/", BLOCKED),
        ("https://api.allowed.test/", ALLOWED),  # host entry: default ports
        ("http://api.allowed.test/", ALLOWED),
        ("https://api.allowed.test:8443/", BLOCKED),
        ("http://api.allowed.test:443/", BLOCKED),  # https port with http scheme
        ("https://ports.allowed.test:8443/", ALLOWED),  # explicit ports only
        ("https://ports.allowed.test/", BLOCKED),
        ("http://192.0.2.10:8080/", BLOCKED),
        ("http://10.20.0.5:22/", BLOCKED),
        ("http://allowed.test:0/", BLOCKED),
        ("http://allowed.test:65536/", BLOCKED),
    ],
    "subdomain_confusion": [
        ("https://allowed.test.evil.test/", BLOCKED),
        ("https://evilallowed.test/", BLOCKED),
        ("https://sub.allowed.test/", BLOCKED),  # url entry = exact host
        ("https://wild.test/", BLOCKED),  # wildcard does not match apex
        ("https://a.wild.test/", ALLOWED),
        ("https://a.b.wild.test/", ALLOWED),
        ("https://evilwild.test/", BLOCKED),
        ("https://wild.test.evil.test/", BLOCKED),
        ("https://secret.wild.test/", BLOCKED),  # out-of-scope host
        ("https://SECRET.wild.test./", BLOCKED),
    ],
    "paths": [
        ("https://allowed.test/admin/", BLOCKED),
        ("https://allowed.test/admin", BLOCKED),
        ("https://allowed.test/ADMIN/", BLOCKED),  # out-of-scope is case-insensitive
        ("https://allowed.test/admin2", ALLOWED),
        ("https://allowed.test/x/../admin/", BLOCKED),
        ("https://allowed.test/x/%2e%2e/admin/", BLOCKED),
        ("https://allowed.test/%61dmin/", BLOCKED),
        ("https://allowed.test//admin/", BLOCKED),
        ("https://allowed.test/admin%2fusers", BLOCKED),
        ("http://allowed.test/admin/", BLOCKED),  # out-of-scope URL blocks both schemes
        ("http://allowed.test:8080/app/../other", BLOCKED),
        ("http://allowed.test:8080/app/%2e%2e/other", BLOCKED),
        ("http://allowed.test:8080/app%2f..%2fother", BLOCKED),
        ("http://allowed.test:8080/apple", BLOCKED),
        ("http://allowed.test:8080/app", ALLOWED),
    ],
    "garbage": [
        ("not a url", BLOCKED),
        ("ftp://allowed.test/", BLOCKED),
        ("//allowed.test/", BLOCKED),
        ("https:allowed.test", BLOCKED),
    ],
}

TABLE = [(cat, url, exp) for cat, rows in CASES.items() for url, exp in rows]


@pytest.mark.parametrize(("category", "url", "expected"), TABLE)
def test_scope_matrix(scope, category, url, expected):
    decision = scope.matcher.check(url)
    assert decision.allowed is expected, f"[{category}] {url!r}: {decision.reason}"
    assert decision.reason


def test_blocked_reason_names_rule(scope):
    decision = scope.matcher.check("https://allowed.test/admin/x")
    assert "out_of_scope[0]" in decision.reason
    assert decision.rule is not None


def test_wildcard_apex_reason_explains(scope):
    decision = scope.matcher.check("https://wild.test/")
    assert not decision.allowed
    assert "covers subdomains only, not the apex 'wild.test'" in decision.reason


def test_idn_lookalike_reason_mentions_display_form(scope):
    decision = scope.matcher.check("https://xn--llowed-2nf.test/")
    assert "аllowed.test" in decision.reason


def test_redirect_target_is_checked_independently(scope):
    """A 3xx Location pointing out of scope is a new request and must be blocked on its own.

    The matcher has no notion of 'followed from an allowed URL'; this pins that behaviour.
    The end-to-end version (proxy sees the redirected request) is below, pending feat/proxy.
    """
    assert scope.matcher.check("https://allowed.test/login").allowed
    assert not scope.matcher.check("https://evil.test/after-redirect").allowed


@pytest.mark.skip(reason="PENDING(feat/proxy): needs the mitmproxy addon and a local test server")
def test_redirect_to_out_of_scope_host_blocked_by_proxy():
    """Plan: local server on allowed host returns 302 Location: http://evil.test/; a client with
    follow-redirects through the proxy must get the proxy's 403 block for the second hop, and
    flows.db must record the hop as blocked."""
    raise AssertionError("implemented in feat/proxy")


DNS_CASES = [
    ("https://allowed.test/", "93.184.216.34", ALLOWED),  # public address
    ("https://allowed.test/", "127.0.0.1", BLOCKED),  # rebinding to loopback
    ("https://allowed.test/", "169.254.169.254", BLOCKED),  # cloud metadata
    ("https://allowed.test/", "10.9.9.9", BLOCKED),  # private, not covered
    ("https://allowed.test/", "10.20.0.5", ALLOWED),  # private but covered by in-scope CIDR
    ("https://allowed.test/", "10.20.0.200", BLOCKED),  # out-of-scope CIDR
    ("https://allowed.test/", "::ffff:127.0.0.1", BLOCKED),
    ("https://allowed.test/", "::1", BLOCKED),
    ("https://allowed.test/", "192.0.2.10", ALLOWED),  # covered by in-scope IP host entry
    ("https://allowed.test/", "not-an-ip", BLOCKED),
    ("https://evil.test/", "93.184.216.34", BLOCKED),  # URL itself out of scope
]


@pytest.mark.parametrize(("url", "ip", "expected"), DNS_CASES)
def test_dns_resolution_guard(scope, url, ip, expected):
    decision = scope.matcher.check_resolved(url, ip)
    assert decision.allowed is expected, decision.reason


def test_localhost_may_resolve_to_loopback(tmp_path):
    data = scope_dict(targets={"in_scope": [{"url": "http://localhost:3000/"}]})
    s = load_scope(write_scope(tmp_path, data), today=TODAY, env={})
    assert s.matcher.check_resolved("http://localhost:3000/", "127.0.0.1").allowed
    assert s.matcher.check_resolved("http://localhost:3000/", "::1").allowed
    assert not s.matcher.check_resolved("http://localhost:3000/", "10.0.0.1").allowed


def test_private_resolution_guard_can_be_disabled(tmp_path):
    data = scope_dict(rules={"dns": {"block_private_resolution": False}})
    s = load_scope(write_scope(tmp_path, data), today=TODAY, env={})
    assert s.matcher.check_resolved("https://allowed.test/", "10.9.9.9").allowed
    # out-of-scope ranges are still enforced
    assert not s.matcher.check_resolved("https://allowed.test/", "10.20.0.200").allowed
