"""Synthetic Mix locks only. No Mix project, package source or repository is opened."""
import json

import pytest

from scripts import hex_lock, polyglot


_INNER, _OUTER = "a" * 64, "b" * 64


def _pin(app="app", name=":gateway", version="2.0.0", deps="", repo="hexpm", outer=_OUTER):
    digest = f', "{outer}"' if outer is not None else ""
    return (f'"{app}": {{:hex, {name}, "{version}", "{_INNER}", [:make, :rebar3], '
            f'[{deps}], "{repo}"{digest}}}')


def _dep(app="codec", name=":public_codec", opts='repo: "hexpm", optional: false'):
    return f'{{:{app}, "~> 1.0", [hex: {name}, {opts}]}}'


def _lock(*pins):
    return "%{\r\n  " + ",\r\n  ".join(pins) + ",\r\n}\r\n"


def _read(text, include_dev=True):
    inv = polyglot._Inventory("hex", include_dev)
    hex_lock.read_hex(inv, text)
    return inv.export(text.encode())


def _reject(text):
    with pytest.raises(ValueError) as error:
        _read(text)
    assert str(error.value) == "Invalid mix.lock or parser limit exceeded"


def test_aliases_link_to_exact_lock_instances_and_never_promote_to_root():
    data = _read(_lock(
        _pin("local_alias", deps=_dep("actual")),
        _pin("other", ":public_codec", "1.2.0"),
        _pin("actual", '"public_codec"', "1.2.0", outer=None),
        _pin("legacy", ":public_codec", "1.0.0-rc.2+linux"),
    ))
    parent, other, child, legacy = data["components"]
    assert other["purl"] == child["purl"] == "pkg:hex/public_codec@1.2.0"
    assert len({p["bom-ref"] for p in (parent, other, child, legacy)}) == 4
    assert legacy["version"] == "1.0.0-rc.2+linux"
    assert data["dependencies"] == [{"ref": parent["bom-ref"], "dependsOn": [child["bom-ref"]]}]
    assert data["depreach"]["completeness"] == "partial"
    assert data["depreach"]["reasons"] == ["hex_requirements_unverified", "hex_roots_unknown"]
    assert not any(token in json.dumps(data) for token in ("local_alias", "actual", _INNER, _OUTER))


def test_runtime_only_retains_unclassified_packages_and_records_scope_gap():
    data = _read(_lock(_pin()), include_dev=False)
    assert data["components"][0]["purl"] == "pkg:hex/gateway@2.0.0"
    assert data["depreach"]["reasons"] == ["dev_scope_not_distinguishable", "hex_roots_unknown"]
    assert not data["dependencies"]


def test_private_repositories_and_non_hex_sources_stay_out_of_public_graph():
    data = _read(_lock(
        _pin(deps=_dep()),
        _pin("codec", ":public_codec", repo="hexpm:internal"),
        _pin("replacement", ":public_codec"),
        '"internal_git": {:git, "https://private.invalid/pkg", "rev", [branch: "private", submodules: true]}',
        '"internal_old": {:hex, :internal_package, "4.2.0"}',
        'private: {:other, [custom: ["internal_token", 10, nil]]}',
    ))
    assert [r["name"] for r in data["components"]] == ["gateway", "public_codec"]
    assert not data["dependencies"]
    assert set(data["depreach"]["reasons"]) == {
        "hex_non_public_registry", "hex_source_unmodeled", "hex_registry_unknown",
        "hex_roots_unknown", "unmodeled_dependency", "hex_requirements_unverified",
    }
    assert all(value not in json.dumps(data) for value in ("internal", "private", "replacement", "4.2.0"))


@pytest.mark.parametrize("dependency, reason", [
    (_dep("missing"), "missing_dependency"),
    (_dep("app", ":gateway"), "self_dependency"),
    (_dep(name=":another"), "hex_dependency_identity_mismatch"),
    (_dep(opts='optional: true, repo: "hexpm"'), "hex_optional_dependency_unresolved"),
    (_dep(opts='optional: false, repo: "private"'), "hex_dependency_source_unmodeled"),
    (_dep(opts='optional: false, repo: :hexpm'), "hex_dependency_source_unmodeled"),
    (_dep(opts="optional: false"), "hex_dependency_source_unmodeled"),
    (_dep(opts='optional: false, repo: "hexpm", override: true'), "hex_dependency_source_unmodeled"),
])
def test_unresolved_declarations_do_not_guess_by_package_name(dependency, reason):
    data = _read(_lock(_pin(deps=dependency), _pin("codec", ":public_codec")))
    assert not data["dependencies"]
    assert reason in data["depreach"]["reasons"]


@pytest.mark.parametrize("name, version", [
    (":badName", "2.0.0"), ('"my-org/package"', "2.0.0"), (":bad", "1.0"),
    (":bad", "01.2.3"), (":bad", "v2.0.0"), (":bad", "2.0.0 "), (":bad", "1.0.0-01"),
    (":bad", "1.0.0+" + "a" * 251), (":bad", "1.0.0-ё"), (":bad", ""),
])
def test_unknown_coordinates_keep_siblings_without_inventing_purls(name, version):
    data = _read(_lock(_pin("invalid", name, version), _pin()))
    assert [p["purl"] for p in data["components"]] == ["pkg:hex/gateway@2.0.0"]
    assert "hex_package_identity_unmodeled" in data["depreach"]["reasons"]


@pytest.mark.parametrize("pin", [_pin(outer=""), _pin(outer="g" * 64), _pin().replace(_INNER, "bad")])
def test_invalid_checksum_cannot_identify_a_package(pin):
    data = _read(_lock(pin))
    assert not data["components"]
    assert data["depreach"]["completeness"] == "unknown"
    assert "hex_invalid_content_hash" in data["depreach"]["reasons"]


def test_empty_lock_does_not_establish_a_complete_inventory():
    data = _read("%{}")
    assert data["depreach"]["reasons"] == ["hex_roots_unknown", "no_versioned_components"]


@pytest.mark.parametrize("text", [
    "", "[]", "%{,}", "%{", _lock(_pin(), _pin()), _lock(_pin(), _pin().replace('"app":', 'app:')),
    _lock(_pin(deps=_dep() + ", " + _dep())), _lock(_pin(deps=_dep(opts='hex: :other, repo: "hexpm"'))),
    _lock(_pin(deps=":unknown")), _lock(_pin().replace(":make", ":rebar3")), _lock('app: false'),
    _lock('app: {:hex}'), _lock('app: {:hex, "name", "1.0.0", "checksum", [1], [], "hexpm"}'),
    _lock(_pin().replace(":hex", '"hex"')), _lock(_pin().replace('": ', '":')),
    _lock(_pin().replace(":gateway", "System.get_env()")), _lock(_pin().replace(":gateway", "variable")),
    _lock(_pin().replace("2.0.0", "#{1 + 1}.0.0")), _lock(_pin().replace("2.0.0", r"\x32.0.0")),
    _lock('app: {:git, "secret", [ref: fn -> :x end]}'), _lock('app: {:git, "#{secret}"}'),
    _lock(_pin()) + "IO.puts(1)", _lock(_pin()) + "%{}", _lock(_pin()) + "\x00",
    _lock('app: {:git, ' + "[" * 100 + "]" * 100 + "}"), _lock('app: {:git, "' + "x" * 4097 + '"}'),
    _lock('app: {:git, "\ud800"}'),
])
def test_only_literal_bounded_documents_are_read(text):
    _reject(text)


def test_global_bounds_apply_across_rows_and_opaque_sources(monkeypatch):
    monkeypatch.setattr(hex_lock, "_MAX_EDGES", 1)
    _reject(_lock(_pin(deps=_dep()), _pin("private", repo="private", deps=_dep())))
    monkeypatch.setattr(hex_lock, "_MAX_PACKAGES", 2)
    _reject(_lock(_pin(), _pin("two"), _pin("three")))
    monkeypatch.setattr(hex_lock, "_MAX_TOKENS", 10)
    _reject(_lock(_pin()))
    monkeypatch.setattr(hex_lock, "_MAX_BYTES", 5)
    _reject("  %{} ")
