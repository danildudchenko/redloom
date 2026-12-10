"""Every refusal condition from docs/scope-file.md, plus the error messages users will see."""

from datetime import date

import pytest

from redloom.scope import ScopeError, load_scope

from conftest import TODAY, scope_dict, write_scope


def problems_for(tmp_path, data, **kwargs):
    path = write_scope(tmp_path, data)
    with pytest.raises(ScopeError) as exc:
        load_scope(path, today=kwargs.get("today", TODAY), env=kwargs.get("env", {}))
    return "\n".join(exc.value.problems)


def test_valid_base_scope_loads(scope):
    assert len(scope.in_scope_rules) == 9
    assert len(scope.out_of_scope_rules) == 3
    assert scope.approval_methods == ()  # staging, no explicit methods


def test_example_scope_file_is_valid():
    s = load_scope("examples/scope.example.yaml", today=TODAY, env={})
    assert s.data.engagement.environment == "lab"
    assert s.matcher.check("http://localhost:3000/rest/products").allowed


# --- file-level refusals ----------------------------------------------------------------------


@pytest.mark.parametrize("path", [None, "", "   "])
def test_no_scope_given(path):
    with pytest.raises(ScopeError, match="refuses to run without"):
        load_scope(path)


def test_missing_file(tmp_path):
    with pytest.raises(ScopeError, match="not found"):
        load_scope(tmp_path / "nope.yaml")


def test_directory_instead_of_file(tmp_path):
    with pytest.raises(ScopeError, match="not a file"):
        load_scope(tmp_path)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("", "empty"),
        ("- a\n- b\n", "mapping"),
        ("version: [1\n", "invalid YAML"),
        ("version: 2\n", "unsupported scope file version 2"),
        ("version: '1'\n", "unsupported scope file version '1'"),
        ("version: true\n", "unsupported scope file version True"),
    ],
)
def test_file_content_refusals(tmp_path, content, message):
    path = tmp_path / "s.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ScopeError, match=message):
        load_scope(path, today=TODAY)


# --- schema refusals with exact locations -----------------------------------------------------


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (lambda d: d.pop("version"), "version: is required but missing"),
        (lambda d: d.update(extra=1), "extra: is not a known field"),
        (
            lambda d: d["engagement"].pop("authorization"),
            "engagement.authorization: is required but missing",
        ),
        (
            lambda d: d["engagement"]["authorization"].update(statement="   "),
            "engagement.authorization.statement",
        ),
        (
            lambda d: d["engagement"]["authorization"].pop("reference"),
            "engagement.authorization.reference: is required but missing",
        ),
        (
            lambda d: d["engagement"]["authorization"].update(authorized_by=""),
            "engagement.authorization.authorized_by",
        ),
        (lambda d: d["engagement"].update(environment="prod"), "engagement.environment"),
        (lambda d: d["targets"].pop("in_scope"), "targets.in_scope: is required but missing"),
        (
            lambda d: d["targets"]["in_scope"].append({"url": "https://a.test/", "host": "a.test"}),
            "exactly one of 'url', 'host' or 'cidr'",
        ),
        (lambda d: d["targets"]["in_scope"].append({}), "exactly one of 'url', 'host' or 'cidr'"),
        (
            lambda d: d["targets"]["in_scope"].append({"url": "https://a.test/", "ports": [1]}),
            "not allowed on 'url' entries",
        ),
        (
            lambda d: d["targets"]["in_scope"].append({"host": "a.test", "ports": [70000]}),
            "targets.in_scope.9.ports.0: Input should be less than or equal to 65535",
        ),
        (lambda d: d.update(rules={"forbidden": [{}]}), "needs 'methods', 'paths' or both"),
        (
            lambda d: d.update(rules={"approval": {"require_for": {"methods": ["FETCH"]}}}),
            "rules.approval.require_for.methods",
        ),
        (
            lambda d: d.update(
                identities=[
                    {"name": "a", "role": "r", "auth": {"type": "header", "value_env": "X"}}
                ]
            ),
            "needs 'header'",
        ),
    ],
)
def test_schema_refusals(tmp_path, mutate, expected):
    data = scope_dict()
    mutate(data)
    assert expected in problems_for(tmp_path, data)


# --- authorization window ----------------------------------------------------------------------


def _auth_window(valid_from, valid_until):
    data = scope_dict()
    data["engagement"]["authorization"].update(valid_from=valid_from, valid_until=valid_until)
    return data


def test_authorization_not_started(tmp_path):
    msg = problems_for(tmp_path, _auth_window(date(2027, 1, 1), date(2027, 2, 1)))
    assert "authorization starts on 2027-01-01; today is 2026-12-09" in msg


def test_authorization_expired(tmp_path):
    msg = problems_for(tmp_path, _auth_window(date(2026, 1, 1), date(2026, 12, 8)))
    assert "authorization expired on 2026-12-08; today is 2026-12-09" in msg


def test_authorization_window_inverted(tmp_path):
    msg = problems_for(tmp_path, _auth_window(date(2026, 12, 10), date(2026, 12, 1)))
    assert "valid_from (2026-12-10) is after valid_until (2026-12-01)" in msg


def test_authorization_window_is_inclusive(tmp_path):
    data = _auth_window(TODAY, TODAY)
    assert load_scope(write_scope(tmp_path, data), today=TODAY, env={})


# --- breadth limits ----------------------------------------------------------------------------


def _with_in_scope(*entries):
    data = scope_dict()
    data["targets"]["in_scope"] = list(entries)
    data["targets"]["out_of_scope"] = []
    return data


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({"cidr": "10.0.0.0/8"}, "is wider than /16 (16,777,216 addresses)"),
        ({"cidr": "10.0.0.0/15"}, "is wider than /16"),
        ({"cidr": "0.0.0.0/0"}, "is wider than /16"),
        ({"cidr": "2001:db8::/64"}, "is wider than /112"),
        ({"cidr": "10.0.0.1/24"}, "has host bits set"),
        ({"cidr": "banana"}, "invalid network"),
        ({"host": "*"}, "bare '*'"),
        ({"host": "*.com"}, "too broad"),
        ({"host": "*.test"}, "too broad"),
        ({"host": "api.*.example.test"}, "only allowed as the whole first label"),
        ({"host": "exa mple.test"}, "whitespace"),
        ({"host": "0x7f000001"}, "ambiguous numeric host"),
        ({"url": "https://a.test/?x=1"}, "query string or fragment"),
        ({"url": "https://a.test/#x"}, "query string or fragment"),
        ({"url": "https://u@a.test/"}, "userinfo"),
        ({"url": "ftp://a.test/"}, "unsupported scheme"),
        ({"url": "a.test"}, "must be absolute"),
    ],
)
def test_entry_refusals(tmp_path, entry, expected):
    msg = problems_for(tmp_path, _with_in_scope(entry))
    assert "targets.in_scope[0]" in msg
    assert expected in msg


@pytest.mark.parametrize(
    "entry",
    [{"cidr": "10.0.0.0/16"}, {"cidr": "2001:db8::/112"}, {"host": "*.example.test"}],
)
def test_entries_at_the_limit_are_accepted(tmp_path, entry):
    assert load_scope(write_scope(tmp_path, _with_in_scope(entry)), today=TODAY, env={})


def test_out_of_scope_may_be_broad(tmp_path):
    data = scope_dict()
    data["targets"]["out_of_scope"] = [{"cidr": "0.0.0.0/0"}, {"host": "*.com"}]
    s = load_scope(write_scope(tmp_path, data), today=TODAY, env={})
    assert not s.matcher.check("http://10.20.0.5/").allowed


def test_empty_in_scope(tmp_path):
    assert "targets.in_scope: must contain at least one entry" in problems_for(
        tmp_path, _with_in_scope()
    )


# --- production rules --------------------------------------------------------------------------


def test_production_with_allow_is_refused(tmp_path):
    data = scope_dict()
    data["engagement"]["environment"] = "production"
    data["rules"] = {"approval": {"mode": "allow"}}
    assert "'allow' is not permitted when engagement.environment is 'production'" in problems_for(
        tmp_path, data
    )


def test_staging_with_allow_is_accepted(tmp_path):
    data = scope_dict(rules={"approval": {"mode": "allow"}})
    assert load_scope(write_scope(tmp_path, data), today=TODAY, env={})


def test_production_defaults_require_approval_for_state_changes(tmp_path):
    data = scope_dict()
    data["engagement"]["environment"] = "production"
    s = load_scope(write_scope(tmp_path, data), today=TODAY, env={})
    assert s.approval_methods == ("POST", "PUT", "PATCH", "DELETE")


def test_explicit_methods_are_uppercased(tmp_path):
    data = scope_dict(rules={"approval": {"require_for": {"methods": ["delete", "Put"]}}})
    s = load_scope(write_scope(tmp_path, data), today=TODAY, env={})
    assert s.approval_methods == ("DELETE", "PUT")


# --- identities --------------------------------------------------------------------------------


def _identity(name, env_var):
    return {
        "name": name,
        "role": "customer",
        "auth": {"type": "header", "header": "Authorization", "value_env": env_var},
    }


def test_identity_without_env_is_disabled_with_warning(tmp_path):
    data = scope_dict(identities=[_identity("alice", "T_ALICE"), _identity("bob", "T_BOB")])
    s = load_scope(write_scope(tmp_path, data), today=TODAY, env={"T_BOB": "Bearer x"})
    assert s.disabled_identities == ("alice",)
    assert any("T_ALICE is not set" in w for w in s.warnings)


def test_duplicate_identity_names(tmp_path):
    data = scope_dict(identities=[_identity("alice", "A"), _identity("alice", "B")])
    assert "duplicate names ['alice']" in problems_for(tmp_path, data)


def test_all_problems_are_reported_together(tmp_path):
    data = _with_in_scope({"cidr": "10.0.0.0/8"}, {"host": "*.com"})
    data["engagement"]["environment"] = "production"
    data["engagement"]["authorization"]["valid_until"] = date(2026, 1, 1)
    data["engagement"]["authorization"]["valid_from"] = date(2025, 1, 1)
    data["rules"] = {"approval": {"mode": "allow"}}
    msg = problems_for(tmp_path, data)
    for fragment in ("expired", "in_scope[0]", "in_scope[1]", "production"):
        assert fragment in msg
