import pytest

from redloom.scope.urls import UrlRejected, parse_host, parse_url, path_has_prefix, path_variants


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://allowed.test/", "https://allowed.test/"),
        ("HTTPS://ALLOWED.TEST", "https://allowed.test/"),
        ("https://allowed.test./x", "https://allowed.test/x"),
        ("https://allowed.test:443/x?a=1#frag", "https://allowed.test/x?a=1"),
        ("http://allowed.test:8080", "http://allowed.test:8080/"),
        ("http://allowed.test?q", "http://allowed.test/?q"),
        ("http://192.0.2.10/", "http://192.0.2.10/"),
        ("http://[2001:0db8:0:0::10]:8443/", "http://[2001:db8::10]:8443/"),
        ("http://[::ffff:192.0.2.10]/", "http://192.0.2.10/"),  # IPv4-mapped -> IPv4
        ("http://[::ffff:c000:20a]/", "http://192.0.2.10/"),
        ("http://xn--bcher-kva.test/", "http://xn--bcher-kva.test/"),
        ("http://under_score.test/", "http://under_score.test/"),
    ],
)
def test_accepted_and_normalised(url, expected):
    assert str(parse_url(url)) == expected


@pytest.mark.parametrize(
    ("url", "why"),
    [
        ("", "empty"),
        ("allowed.test/", "absolute"),
        ("//allowed.test/", "absolute"),
        ("http:/allowed.test/", "absolute"),
        ("ftp://allowed.test/", "scheme"),
        ("javascript://allowed.test/", "scheme"),
        ("http://", "no host"),
        ("http://user@allowed.test/", "userinfo"),
        ("http://user:pw@allowed.test/", "userinfo"),
        ("http://allowed.test@evil.test/", "userinfo"),
        ("http://allowed.test\\@evil.test/", "backslash"),
        ("http://allowed.test/\\evil", "backslash"),
        ("http://allowed .test/", "whitespace"),
        ("http://allowed.test/\x00", "control"),
        ("http://allowed.test\t/", "control"),
        ("http://allowed.test%40evil.test/", "percent"),
        ("http://аllowed.test/", "non-ASCII"),  # Cyrillic a
        ("http://ａｌｌｏｗｅｄ.test/", "non-ASCII"),  # fullwidth
        ("http://allowed。test/", "non-ASCII"),  # ideographic full stop
        ("http://allowed.test../", "empty labels"),
        ("http://.allowed.test/", "empty labels"),
        ("http://allowed..test/", "empty labels"),
        ("http://xn--zz.test/", "punycode"),
        ("http://-bad.test/", "label"),
        ("http://a*b.test/", "label"),
        ("http://*.allowed.test/", "wildcard"),
        ("http://3221225994/", "numeric"),  # decimal 192.0.2.10
        ("http://0300.0.2.10/", "numeric"),  # octal
        ("http://0xc0.0.2.10/", "numeric"),  # hex label
        ("http://0xc000020a/", "numeric"),  # hex whole
        ("http://192.0.522/", "numeric"),  # shortened
        ("http://192.0.2.010/", "numeric"),  # leading zero
        ("http://192.0.2.10.0/", "numeric"),
        ("http://2001:db8::10/", "brackets"),
        ("http://[2001:db8::10/", "unterminated"),
        ("http://[2001:db8::10]x/", "after IPv6"),
        ("http://[fe80::1%25eth0]/", "zone"),
        ("http://[not-ip]/", "IPv6"),
        ("http://allowed.test:/", "port"),
        ("http://allowed.test:0/", "port"),
        ("http://allowed.test:65536/", "port"),
        ("http://allowed.test:+80/", "port"),
        ("http://allowed.test:8o/", "port"),
    ],
)
def test_rejected(url, why):
    with pytest.raises(UrlRejected) as exc:
        parse_url(url)
    assert why.lower() in str(exc.value).lower()


def test_fragment_at_sign_trick_parses_to_real_host():
    # Everything after '#' is a fragment: the request goes to evil.test.
    assert parse_url("http://evil.test#@allowed.test/").host.value == "evil.test"
    assert parse_url("http://evil.test?@allowed.test/").host.value == "evil.test"


def test_wildcard_host_parsing():
    host = parse_host("*.Example.TEST.", allow_wildcard=True)
    assert (host.kind, host.value) == ("wildcard", "example.test")
    with pytest.raises(UrlRejected):
        parse_host("api.*.example.test", allow_wildcard=True)
    with pytest.raises(UrlRejected):
        parse_host("*", allow_wildcard=True)


def test_idn_display_shows_lookalike():
    assert parse_url("http://xn--llowed-2nf.test/").host.idn_display() == "аllowed.test"


@pytest.mark.parametrize(
    ("path", "must_include"),
    [
        ("/a/../admin/", "/admin/"),
        ("/a/%2e%2e/admin/", "/admin/"),
        ("/a/%2E%2E/admin/", "/admin/"),
        ("//admin/", "/admin/"),
        ("/%61dmin/", "/admin/"),
        ("/admin%2fusers", "/admin/users"),
        ("/../../admin", "/admin"),
    ],
)
def test_path_variants(path, must_include):
    assert must_include in path_variants(path)


@pytest.mark.parametrize(
    ("path", "prefix", "expected"),
    [
        ("/api", "/api/", True),
        ("/api/", "/api/", True),
        ("/api/users", "/api", True),
        ("/apiv2", "/api/", False),
        ("/apiv2", "/api", False),
        ("/", "/", True),
        ("/anything", "/", True),
    ],
)
def test_segment_boundary_prefix(path, prefix, expected):
    assert path_has_prefix(path, prefix) is expected
