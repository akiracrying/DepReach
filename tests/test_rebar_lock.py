"""Literal, authored lock fragments. No Erlang reader or package source is invoked."""
from hashlib import sha256
import json

import pytest

from scripts import polyglot, rebar_lock


_INNER = "A8" * 32
_OUTER = "b9" * 32
_GIT = '{<<"private_source">>,{git,"https://private.invalid/%2F",{ref,"commit"}},0}'


def _pin(alias="local_alias", package="codec", version="1.2.3", level=0):
    return f'{{<<"{alias}">>,{{pkg,<<"{package}">>,<<"{version}">>}},{level}}}'


def _attr(key="pkg_hash_ext", alias="local_alias", digest=_OUTER):
    return f'{{{key},[{{<<"{alias}">>,<<"{digest}">>}}]}}'


def _lock(*pins, attrs=None, tag="1.2.0"):
    items = "[" + ",\r\n".join(pins) + "]"
    head = items if tag is None else f'{{"{tag}",\n{items}}}'
    return head + ".\n" + ("[" + ",\n".join(attrs) + "].\n" if attrs is not None else "")


def _reject(text):
    with pytest.raises(ValueError) as error:
        rebar_lock.parse(text)
    assert str(error.value) == "Invalid rebar.lock or parser limit exceeded"


def test_hashes_bind_to_alias_not_package_or_position():
    hashes = ('{pkg_hash_ext,[{<<"old">>,<<"' + _INNER + '">>},'
              '{<<"local_alias">>,<<"' + _OUTER + '">>}]}')
    rows = rebar_lock.parse(_lock(
        _pin(level=1), _GIT, _pin("codec", level=2), _pin("old", version="1.0.0-rc.2+abi.3", level=63),
        attrs=[hashes, _attr("pkg_hash", digest=_INNER)],
    ))
    assert [row["app"] for row in rows] == ["local_alias", "private_source", "codec", "old"]
    assert rows[0] == {"app": "local_alias", "package": "codec", "version": "1.2.3", "level": 1,
                       "inner_sha256": _INNER.lower(), "outer_sha256": _OUTER}
    assert rows[1] == {"app": "private_source", "package": None, "version": None, "level": 0,
                       "inner_sha256": None, "outer_sha256": None}
    assert rows[2]["package"] == rows[0]["package"] and rows[2]["version"] == rows[0]["version"]
    assert rows[2]["outer_sha256"] is rows[2]["inner_sha256"] is None
    assert (rows[3]["outer_sha256"], rows[3]["version"], rows[3]["level"]) == (
        _INNER.lower(), "1.0.0-rc.2+abi.3", 63,
    )
    assert rebar_lock.counts(rows) == {"pins": 4, "packages": 3, "other": 1, "direct": 1}


def test_raw_inventory_hides_even_pins_with_both_hashes():
    text = _lock(_pin(), _GIT, attrs=[_attr("pkg_hash"), _attr()])
    inv = polyglot._Inventory("rebar", include_dev=True)
    summary = rebar_lock.read_rebar(inv, text)
    data = inv.export(text.encode())
    assert summary == {"pins": 2, "packages": 1, "other": 1, "direct": 2}
    assert data["components"] == data["dependencies"] == []
    assert data["depreach"]["completeness"] == "unknown"
    assert data["depreach"]["reasons"] == [
        "no_versioned_components", "rebar_non_package_source", "rebar_registry_unknown",
    ]
    assert all(value not in json.dumps([data, summary]) for value in (
        "private_source", "private.invalid", "local_alias", "codec", "1.2.3", _OUTER, "commit",
    ))


def test_raw_projection_preserves_the_original_bytes_and_counts_without_public_coordinates(tmp_path):
    source = tmp_path / "rebar.lock"
    raw = _lock(_pin("case"), _pin("Case", level=1), _pin("other", level=3)).encode("utf-8-sig")
    source.write_bytes(raw)
    result = polyglot.read_lock(source)
    assert result["components"] == result["dependencies"] == []
    inventory = result["depreach"]
    assert inventory["provider"] == "rebar" and inventory["input_sha256"] == sha256(raw).hexdigest()
    assert inventory["rebar_counts"] == {"pins": 3, "packages": 3, "other": 0, "direct": 1}
    assert inventory["reasons"] == ["no_versioned_components", "rebar_registry_unknown"]


@pytest.mark.parametrize("text", ["[].", "%% comment\n [ ] . % trailing\n", _lock(attrs=[]), _lock(tag="1.1.0")])
def test_empty_lock_cannot_prove_complete_coverage(text):
    inv = polyglot._Inventory("rebar", include_dev=False)
    assert rebar_lock.read_rebar(inv, text) == {"pins": 0, "packages": 0, "other": 0, "direct": 0}
    assert inv.reasons == {"dev_scope_not_distinguishable", "rebar_registry_unknown"}


@pytest.mark.parametrize("tag", [None, "1.1.0", "1.2.0"])
def test_comments_whitespace_and_optional_hashes(tag):
    attrs = [_attr("pkg_hash", digest=_INNER)] if tag else None
    text = _lock(_pin(), tag=tag, attrs=attrs).replace("<<", "<< % comment\n  ").replace(">>", "\t >>")
    text = "%% \u65e5\u672c\u8a9e\n" + text.replace("pkg,", "pkg,% ignored },]}.\r\n")
    row, = rebar_lock.parse(text)
    assert row["inner_sha256"] == (_INNER.lower() if tag else None)
    assert row["outer_sha256"] is None


@pytest.mark.parametrize("source", [
    '{hg,"https://private.invalid",{branch,"stable"}}',
    '{git_subdir,"ssh://private.invalid",{ref,"commit"},"vendor/leaf"}',
    '{git,<<"https://private.invalid">>,{tag,<<"1.0">>}}',
])
def test_opaque_sources_do_not_retain_coordinates(source):
    row, = rebar_lock.parse(_lock('{<<"local_alias">>,' + source + ',7}'))
    assert row["package"] is row["version"] is None
    assert row["level"] == 7 and "private.invalid" not in json.dumps(row)


@pytest.mark.parametrize("text", [
    _lock(_pin(), _pin(version="9.9.9")), _lock(_pin(), tag="2.0.0"),
    _lock(_pin(), tag="1.0.0"), _lock(_pin(), tag=None, attrs=[_attr()]),
    _lock(_pin(), attrs=[_attr(alias="codec")]), _lock(_GIT, attrs=[_attr(alias="private_source")]),
    _lock(_pin(), attrs=[_attr(), _attr()]), _lock(_pin(), attrs=[_attr("alien")]),
    _lock(_pin(), attrs=[_attr(digest="a" * 63)]), _lock(_pin(), attrs=[_attr(digest="a" * 65)]),
    _lock(_pin(), attrs=[_attr(digest="G" * 64)]),
    _lock(_pin(), _pin("more"), attrs=[_attr().replace("]}", ',{<<"local_alias">>,<<"' + _INNER + '">>}]}')]),
    _lock(_pin(), attrs=[_attr().replace('<<"local_alias">>', '"local_alias"')]),
    _lock(_pin().replace('<<"codec">>', '"codec"')), _lock(_pin().replace("pkg,", '"pkg",')),
    _lock(_pin().replace("pkg,", "pkg_hash,")), _lock(_pin().replace('<<"codec">>', '<<Name/binary>>')),
    _lock(_pin().replace('<<"codec">>', '<<"co","dec">>')),
    _lock(_pin().replace('<<"codec">>', '<<"codec"/utf8>>')),
    _lock(_pin().replace('<<"codec">>', 'os:getenv("SECRET")')),
    _lock(_pin().replace('<<"1.2.3">>', '"1.2.3"')), _lock(_pin(version="")),
    _lock(_pin("..")), _lock(_pin("a/" + "b")), _lock(_pin("a" * 256)),
    _lock(_pin(package="internal:secret")), _lock(_pin(version="1" * 257)),
    _lock(_pin(version=r"1.\x32.3")), _lock(_pin(version="#{1}")),
    _lock(_pin(level=-1)), _lock(_pin(level=64)), _lock(_pin(level="01")), _lock(_pin(level="1.0")),
    _lock(_pin(level="1+1")), _lock(_pin(level="0" * 5000)), _lock(_pin(level="true")),
    _lock(_GIT.replace('"commit"', 'file:read_file("secret")')),
    _lock(_GIT.replace('"commit"', '"#{nested}"')),
    _lock(_GIT.replace('"commit"', '"' + "a" * 4097 + '"')),
    _lock(_GIT.replace('"commit"', "[" * 10000 + "]" * 10000)),
    _lock(_pin(), ""), _lock(_pin(), attrs=[_attr(), ""]), _lock(_pin()) + "os:cmd(\"false\").",
    _lock(_pin()) + "[] . [] .", _lock(_pin()).strip() + "[].", _lock(_pin()).rstrip()[:-1],
    "[]", "", "%% hidden \r[].", "[] . % \ud800", "[] . % \x00", None, b"[].",
], ids=lambda value: "invalid" if not isinstance(value, str) or len(value) > 160 else None)
def test_unsupported_or_ambiguous_terms_are_rejected(text):
    _reject(text)


def test_entry_limit_preserves_the_last_valid_alias():
    pins = [_pin(f"app_{i}") for i in range(10_000)]
    assert rebar_lock.parse(_lock(*pins))[-1]["app"] == "app_9999"
    _reject(_lock(*pins, _pin("extra")))


def test_byte_budget_includes_comments_and_multibyte_text(monkeypatch):
    text = "[]. % \u65e5"
    monkeypatch.setattr(rebar_lock, "_MAX_BYTES", len(text.encode()))
    assert rebar_lock.parse(text) == []
    monkeypatch.setattr(rebar_lock, "_MAX_BYTES", len(text))
    _reject(text)
