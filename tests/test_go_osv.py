"""Synthetic, offline Go OSV records with independent module and import scopes."""
from copy import deepcopy
import json

import pytest

from scripts import go_osv
from scripts.osv import OsvIndex
from tests.test_osv import interval


_MODULE = "example.org/Client"
_PURL = f"pkg:golang/{_MODULE}@v1.2.3"
_CODEC = _MODULE + "/codec"
_READER = _MODULE + "/transport/reader"
_FIX = interval(("introduced", "1.1.0"), ("fixed", "1.3.0"), kind="SEMVER")


def _row(*items, name=_MODULE, version="1.2.3", ranges=()):
    row = {"package": {"ecosystem": "Go", "name": name}, "versions": [version] if version else [],
           "ranges": list(ranges)}
    if items:
        row["ecosystem_specific"] = {"imports": [{"path": item} if type(item) is str else item for item in items]}
    return row


def _record(*rows, identifier="GO-TEST-1", aliases=()):
    return {"id": identifier, "aliases": list(aliases), "affected": list(rows)}


def _lookup(*records, purl=_PURL, server=False):
    # Metadata cannot affect the underlying version evidence or fix hints.
    original = deepcopy(records)
    findings, issues = OsvIndex(list(records)).lookup(purl, server_matched=server)
    assert records == original
    for record in original:
        for row in record["affected"]:
            row.pop("ecosystem_specific", None)
    without = [{key: value for key, value in f.items() if key != "go_import_scope"} for f in findings]
    assert OsvIndex(list(original)).lookup(purl, server_matched=server) == (without, issues)
    finding, = findings
    if "go_import_scope" in finding:
        scope = finding["go_import_scope"]
        assert scope.keys() == {"paths", "complete", "platform_restricted", "symbols_declared", "reasons"}
        assert scope["paths"] == sorted(set(scope["paths"])) and len(scope["paths"]) <= 128
        assert scope["reasons"] == sorted(set(scope["reasons"])) and set(scope["reasons"]) <= go_osv.REASONS
        assert type(scope["complete"]) is bool and scope["complete"] is (not scope["reasons"])
    return finding, issues


def _scope(*items, **kwargs):
    return _lookup(_record(_row(*items)), **kwargs)[0]["go_import_scope"]


@pytest.mark.parametrize("version", ["1.2.3", "v1.2.3"])
@pytest.mark.parametrize("server", [True, False])
def test_exact_version_specific_paths_omit_non_matching_rows_and_private_conditions(version, server):
    restricted = {"path": _READER, "goos": ["linux", "darwin"], "goarch": ["amd64", "386"],
                  "symbols": ["Read", "Reader.Read", "(*Reader).PrivateName"]}
    record = _record(
        _row(_CODEC, _MODULE, _CODEC, version="v1.2.3"), _row(restricted, version=None, ranges=[_FIX]),
        _row(_MODULE + "/other-version", version="1.2.4"),
        _row(_MODULE + "/unrelated", name="example.org/client"),
        _row({"path": "https://private.invalid/"}, version=None,
             ranges=[interval(("introduced", "0"), ("fixed", "v1.2.3"))]),
        aliases=["CVE-2099-0001"])
    finding, issues = _lookup(record, purl=f"pkg:golang/{_MODULE}@{version}", server=server)
    assert not issues and finding["osv_fix_versions"] == ["1.3.0"]
    assert finding["go_import_scope"] == {
        "paths": [_MODULE, _CODEC, _READER], "complete": True, "platform_restricted": True,
        "symbols_declared": True, "reasons": [],
    }
    assert all(value not in json.dumps(finding) for value in ("PrivateName", "linux", "amd64", "private.invalid"))


def test_imports_on_irrelevant_version_do_not_supply_positive_scope():
    record = _record(_row(), _row({"path": _READER, "symbols": ["Unused"]}, version="v0.9.9"))
    finding, issues = _lookup(record)
    assert not issues
    assert finding["go_import_scope"] == {"paths": [], "complete": False, "reasons": ["go_osv_imports_missing"],
                                          "symbols_declared": False, "platform_restricted": False}


def test_no_change_when_imports_absent_withdrawn_or_foreign():
    result, _ = _lookup(_record(_row(), _row(_CODEC, name="example.org/other")),
                        {**_record(_row(_READER)), "withdrawn": "2025-01-02T03:04:05Z"})
    assert "go_import_scope" not in result
    npm = _row(_CODEC, name="client")
    npm["package"]["ecosystem"] = "npm"
    assert "go_import_scope" not in _lookup(_record(npm), purl="pkg:npm/client@1.2.3")[0]
    assert OsvIndex([_record(_row(_CODEC, version="0.9.0"))]).lookup(_PURL) == ([], [])


@pytest.mark.parametrize("module, version", [
    ("gopkg.in/example.v3", "v3.2.1"), ("github.com/Test/Case/v2", "2.3.4"),
    ("example.org/module.go", "v1.4.0"), ("example.org/Client", "v1.4.1-rc.3"),
])
def test_module_identity_and_case_are_preserved(module, version):
    record = _record(_row(module, module + "/HTTP", module + "/http", name=module, version=version))
    finding, issues = _lookup(record, purl=f"pkg:golang/{module}@{version}")
    assert not issues
    assert finding["go_import_scope"] == {"paths": [module, module + "/HTTP", module + "/http"],
                                          "complete": True, "platform_restricted": False,
                                          "symbols_declared": False, "reasons": []}


@pytest.mark.parametrize("purl", [_PURL, f"pkg:golang/{_MODULE}@1.2.3", f"pkg:golang/{_MODULE}"])
def test_optional_affected_package_purl_agrees(purl):
    row = _row(_CODEC)
    row["package"]["purl"] = purl
    scope = _lookup(_record(row))[0]["go_import_scope"]
    assert scope["paths"] == [_CODEC] and scope["complete"]


@pytest.mark.parametrize("purl", [
    None, [], {}, "https://private.invalid/", _PURL.lower(), _PURL + "?metadata=private",
    _PURL + "#private", f"pkg:golang/{_MODULE}@1.2.4", f"pkg:npm/{_MODULE}",
])
def test_conflicting_package_claim_is_omitted_from_scope_only(purl):
    row = _row(_READER)
    row["package"]["purl"] = purl
    result, issues = _lookup(_record(row, _row(_CODEC)))
    assert not issues and result["go_import_scope"]["paths"] == [_CODEC]
    assert result["go_import_scope"]["reasons"] == ["go_osv_imports_invalid"]


@pytest.mark.parametrize("suffix", ["?metadata=private", "#private"])
def test_qualified_or_subpath_identity_cannot_supply_a_precise_scope(suffix):
    scope = _scope(_CODEC, purl=_PURL + suffix)
    assert not scope["paths"] and scope["reasons"] == ["go_osv_imports_invalid"]


def test_aliases_agree_despite_distinct_ordering_and_repeated_rows():
    first = {"path": _CODEC, "symbols": ["Decode", "Encode"], "goos": ["linux", "darwin"]}
    second = {"path": _CODEC, "goos": ["darwin", "linux", "linux"], "symbols": ["Encode", "Decode"]}
    row, issues = _lookup(_record(_row(first, first), _row(_READER), aliases=["A"]),
                          _record(_row(_READER, second), identifier="A"))
    scope = row["go_import_scope"]
    assert not issues and scope["complete"] and scope["paths"] == [_CODEC, _READER]


@pytest.mark.parametrize("other", [
    _READER, {"path": _CODEC, "symbols": ["Other"]}, {"path": _CODEC, "goos": ["linux"]},
    {"path": _CODEC, "goarch": ["amd64"]},
])
def test_alias_disagreement_does_not_change_module_match(other):
    row, issues = _lookup(_record(_row(_CODEC), aliases=["A"]), _record(_row(other), identifier="A"))
    scope = row["go_import_scope"]
    assert not issues and scope["paths"] == ([_CODEC, _READER] if other == _READER else [_CODEC])
    assert scope["reasons"] == ["go_osv_alias_disagreement"]


@pytest.mark.parametrize("alias", [True, False])
def test_partial_metadata_preserves_only_the_known_rows(alias):
    records = ([_record(_row(_CODEC), aliases=["A"]), _record(_row(), identifier="A")]
               if alias else [_record(_row(), _row(_CODEC))])
    finding, issues = _lookup(*records)
    scope = finding["go_import_scope"]
    assert not issues and scope["paths"] == [_CODEC] and scope["reasons"] == ["go_osv_imports_missing"]


@pytest.mark.parametrize("server", [False, True])
def test_nonmatching_alias_cannot_add_paths_even_if_server_selected(server):
    rows = [_record(_row(_CODEC), aliases=["A"]), _record(_row(_READER, version="1.2.4"), identifier="A")]
    finding, issues = _lookup(*rows, server=server)
    scope = finding["go_import_scope"]
    assert issues == ["osv_server_disagreement" if server else "osv_alias_disagreement"]
    assert scope["paths"] == [_CODEC] and "go_osv_alias_disagreement" in scope["reasons"]
    assert ("go_osv_server_unconfirmed" in scope["reasons"]) is server


@pytest.mark.parametrize("server", [False, True])
def test_unknown_range_is_not_a_positive_row(server):
    uncertain = interval(("introduced", "bad"), kind="SEMVER")
    record = _record(_row(_CODEC), _row(_READER, version=None, ranges=[uncertain]))
    finding, issues = _lookup(record, server=server)
    assert issues == ([] if server else ["osv_range_unresolved"])
    scope = finding["go_import_scope"]
    assert scope["paths"] == [_CODEC] and scope["reasons"] == ["go_osv_range_unresolved"]
    standalone = _record(_row(_READER, version=None, ranges=[uncertain]))
    if server:
        finding, issues = _lookup(standalone, server=True)
        scope = finding["go_import_scope"]
        assert not issues and not scope["paths"] and "go_osv_server_unconfirmed" in scope["reasons"]
    else:
        assert OsvIndex([standalone]).lookup(_PURL) == ([], ["osv_range_unresolved"])


@pytest.mark.parametrize("bad", [
    None, 2, [], "", "example.org/client", "example.org/Client2", "example.org/Other/sub", "example.org",
    "../Client", _MODULE + "/..", _MODULE + "/./codec", _MODULE + "//codec", _MODULE + "/codec/",
    _MODULE + "/hidden.go", _MODULE + "/go.mod", _MODULE + "/go.sum", _MODULE + "/go.work",
    _MODULE + "/go.work.sum", _MODULE + "/go.mod?secret", _MODULE + r"\codec", _MODULE + "/codec#fragment",
    _MODULE + "/codec@v1.2.3", _MODULE + "/codec%2fother", _MODULE + "/codec\n", _MODULE + "/.env",
    "https://example.org/Client", "file:///private", _MODULE + "/" + "x" * 215,
])
def test_path_is_never_guessed_or_normalized(bad):
    scope = _scope({"path": bad}, _CODEC)
    assert scope["paths"] == [_CODEC] and scope["reasons"] == ["go_osv_imports_invalid"]


@pytest.mark.parametrize("item", [
    1, None, [], {}, {"path": _READER, "other": "private"}, {"path": _READER, "goos": []},
    {"path": _READER, "goarch": [True]}, {"path": _READER, "symbols": "private"},
    {"path": _READER, "symbols": ["Read", "private/file"]}, {"path": _READER, "goos": ["linux\n"]},
    {"path": _READER, "goos": ["private.conf"]}, {"path": _READER, "symbols": [""]},
])
def test_invalid_condition_does_not_become_unrestricted(item):
    scope = _scope(_CODEC, item)
    assert scope == {"paths": [_CODEC], "complete": False, "platform_restricted": False,
                     "symbols_declared": False, "reasons": ["go_osv_imports_invalid"]}


@pytest.mark.parametrize("metadata", [
    {"imports": []}, {"imports": None}, {"imports": {}}, {"imports": _READER}, None, "private", [],
    {"imports": [{"path": _READER}], "unsupported": True},
])
def test_incomplete_or_incompatible_metadata_is_unknown(metadata):
    bad = {**_row(), "ecosystem_specific": metadata}
    finding, issues = _lookup(_record(_row(_CODEC), bad))
    scope = finding["go_import_scope"]
    assert not issues and scope["paths"] == [_CODEC] and not scope["complete"]


@pytest.mark.parametrize("item", [
    {"path": _READER, "goarch": ["386"] * 129}, {"path": _READER, "goos": ["darwin"] * 129},
    {"path": _READER, "symbols": ["Read"] * 129},
])
def test_nested_array_limit(item):
    scope = _scope(_CODEC, item)
    assert scope["paths"] == [_CODEC] and scope["reasons"] == ["go_osv_imports_limit"]


@pytest.mark.parametrize("field", ["versions", "ranges", "events", "affected"])
def test_additional_row_matching_work_is_limited(field):
    record = _record(_row(_CODEC))
    row, = record["affected"]
    if field == "versions":
        row["versions"] *= 129
    elif field == "ranges":
        row["ranges"] = [_FIX] * 129
    elif field == "events":
        row["ranges"] = [{"type": "SEMVER", "events": [{"introduced": "0"}] + [{"limit": "*"}] * 128}]
    else:
        record["affected"] *= 129
    finding, issues = _lookup(record)
    assert not issues and finding["go_import_scope"]["reasons"] == ["go_osv_imports_limit"]


def test_count_string_and_aggregate_limits_do_not_truncate_to_a_complete_result(monkeypatch):
    paths = [(_MODULE + f"/number{i:03}").ljust(128, "x") for i in range(128)]
    accepted = _scope(*paths)
    assert accepted["complete"] and accepted["paths"] == paths
    assert _scope(*paths, _CODEC)["reasons"] == ["go_osv_imports_limit"]
    assert _scope(*paths[:-1], paths[-1] + "x")["reasons"] == ["go_osv_imports_limit"]
    smaller = [_MODULE + f"/number{i:03}" for i in range(128)]
    scope = _lookup(_record(_row(*smaller), _row(_CODEC)))[0]["go_import_scope"]
    assert scope["reasons"] == ["go_osv_imports_limit"] and scope["paths"] == smaller
    records = [_record(_row(_CODEC), identifier=f"GO-TEST-{i}") for i in range(3)]
    monkeypatch.setattr(go_osv, "_LOOKUP_BYTES", len(_CODEC))
    index = OsvIndex(records)
    for _ in range(2):
        rows, issues = index.lookup(_PURL)
        assert not issues and rows[0]["go_import_scope"]["complete"]
        assert all(row["go_import_scope"]["reasons"] == ["go_osv_imports_limit"] for row in rows[1:])
