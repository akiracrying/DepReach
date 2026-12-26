"""Static authored R snapshots. No project, package archive or external registry is read."""
import json

import pytest

from scripts import polyglot, renv_lock


_CRAN = {"Name": "CRAN", "URL": "https://cloud.r-project.org"}
_ALWAYS = {"renv_roots_unknown", "renv_installation_unverified"}


def _pin(name, version="1.0-1", **changes):
    return {"Package": name, "Version": version, "Source": "Repository", "Repository": "CRAN", **changes}


def _doc(*pins):
    return {"R": {"Version": "4.4.2", "Repositories": [_CRAN]},
            "Packages": {p["Package"]: p for p in pins}}


def _read(doc, include_dev=True):
    inv = polyglot._Inventory("renv", include_dev)
    counts = renv_lock.read_renv(inv, doc)
    result = inv.export(json.dumps(doc).encode())
    reasons = set(result["depreach"]["reasons"])
    assert _ALWAYS <= reasons <= renv_lock.REASONS | {"no_versioned_components", "dev_scope_not_distinguishable"}
    assert counts["packages"] == counts["other"] + counts["public"] == len(doc["Packages"])
    assert counts["public"] == len(result["components"])
    assert counts["edges"] == sum(len(e["dependsOn"]) for e in result["dependencies"])
    assert result["depreach"]["completeness"] == ("partial" if counts["public"] else "unknown")
    assert all(e["ref"] != "depreach:root" for e in result["dependencies"])
    return result, counts


def _links(result):
    names = {node["bom-ref"]: node["name"] for node in result["components"]}
    return {(names[e["ref"]], names[c]) for e in result["dependencies"] for c in e["dependsOn"]}


@pytest.mark.parametrize("host", ["cran", "cloud"])
@pytest.mark.parametrize("suffix", ["", "/"])
def test_sorted_cran_pins_and_deduplicated_classic_parent_edges(host, suffix):
    doc = _doc(_pin("rJava", "1.0-4"), _pin("Demo", Requirements=["R", "rJava", "rJava"], Hash="private_hash"))
    doc["R"]["Repositories"] = [{"Name": "CRAN", "URL": f"https://{host}.r-project.org{suffix}"}]
    original = json.dumps(doc)
    result, counts = _read(doc)
    assert json.dumps(doc) == original
    assert counts == {"packages": 2, "public": 2, "other": 0, "edges": 1, "missing_edges": 0, "optional": 0}
    assert [item["purl"] for item in result["components"]] == ["pkg:cran/Demo@1.0-1", "pkg:cran/rJava@1.0-4"]
    assert result["dependencies"] == [{"ref": "depreach:renv:1", "dependsOn": ["depreach:renv:2"]}]
    assert set(result["depreach"]["reasons"]) == _ALWAYS
    assert "private_hash" not in json.dumps(result)


def test_modern_metadata_preserves_only_required_edges():
    doc = _doc(_pin("Demo", Depends=["R (>= 4.0)", "basePkg"], Imports=["codec (>= 1.0)", "helper"],
                    LinkingTo=["codec (<= 1.0.1)"], Suggests=["tool", "other"], Enhances=["other", "tool"],
                    URL="https://private.invalid", Packaged="untrusted prose", Description="project description"),
               *map(_pin, ("helper", "basePkg", "codec", "tool")))
    result, counts = _read(doc)
    assert _links(result) == {("Demo", "basePkg"), ("Demo", "codec"), ("Demo", "helper")}
    assert counts["optional"] == 2 and counts["missing_edges"] == 0
    assert "renv_optional_dependencies" in result["depreach"]["reasons"]
    assert all(value not in json.dumps(result) for value in ("other", "private.invalid", "project description"))


@pytest.mark.parametrize("constraint,expected", [
    ("== 1.0.1", True), ("== 01.00.01.0", True), (">=1.0.0", True), ("< 1.0-2", True),
    ("<= 1.0-1", True), ("!= 1.0", True), ("> 1.0-0", True), ("< 1.0.1", False),
    ("== 1.0.0", False), (">= 1.1", False), ("!=1.0.1", False), ("<= 1.0", False),
])
def test_version_rules_use_r_package_ordering(constraint, expected):
    doc = _doc(_pin("Container", Imports=[f"codec ({constraint})", "helper"]), _pin("codec"), _pin("helper"))
    result, counts = _read(doc)
    assert (("Container", "codec") in _links(result)) is expected
    assert ("Container", "helper") in _links(result)
    assert counts["missing_edges"] == int(not expected)
    assert ("renv_version_mismatch" in result["depreach"]["reasons"]) is not expected


@pytest.mark.parametrize("settings", [
    None, {}, {"Repositories": None}, {"Repositories": {}}, {"Repositories": []},
    {"Repositories": ["https://cran.r-project.org"]},
    {"Repositories": [_CRAN, _CRAN]}, {"Repositories": [_CRAN, {"Name": "Private", "URL": "secret"}]},
    {"Repositories": [dict(_CRAN, Name="cran")]}, {"Repositories": [dict(_CRAN, Other="secret")]},
    *({"Repositories": [dict(_CRAN, URL=url)]} for url in (
        "https://cloud.r-project.org:443", "https://cran.r-project.org@private.invalid",
        "https://cran.r-project.org/private", "https://cran.r-project.org//", "https://user@cran.r-project.org",
        "http://cloud.r-project.org", "https://cran.r-project.org?token=private", "https://cran.r-project.org.evil",
        "file:///private", "https://cran.r-project.org\n", [], {})),
])
def test_registry_ambiguity_never_yields_public_coordinates(settings):
    doc = _doc(_pin("privatePkg", "7.5-1", Requirements=["other"]), _pin("other"))
    if settings is None:
        del doc["R"]
    else:
        doc["R"] = settings
    result, counts = _read(doc)
    assert not result["components"] and not result["dependencies"]
    assert counts["other"] == 2 and not counts["edges"]
    assert "renv_registry_unknown" in result["depreach"]["reasons"]
    assert all(secret not in json.dumps(result) for secret in ("privatePkg", "7.5-1", "private.invalid"))


@pytest.mark.parametrize("changes", [
    {"Source": "GitHub"}, {"Source": "Bioconductor"}, {"Source": "Local"}, {"Source": None},
    {"Repository": "MyCRAN"}, {"Repository": "https://cran.r-project.org"}, {"Source": "URL"},
    {"Repository": ["CRAN"]}, {"RemoteType": "git"}, {"RemoteSha": "a" * 40}, {"Remotes": "github"},
    {"remoteURL": "https://private.invalid"}, {"git_url": "file://secret"}, {"Path": "secret"},
    {"Repos": "secret"}, {"Repositories": ["secret"]}, {"File": "secret"}, {"Location": "secret"},
    {"RepositoryURL": "secret"}, {"SourcePath": "secret"}, {"source": "other"}, {"Package": "different"},
    {"Version": "../private"}, {"Version": [1, 2]}, {"Version": "1"}, {"Version": None},
])
def test_unmodeled_pin_is_opaque_and_never_replaced_by_a_different_package(changes):
    doc = _doc(_pin("Demo", Requirements=["privatePkg", "absent", "other"]), _pin("privatePkg", "7.9-2"),
               _pin("other"))
    doc["Packages"]["privatePkg"].update(changes)
    result, counts = _read(doc)
    assert [c["name"] for c in result["components"]] == ["Demo", "other"]
    assert _links(result) == {("Demo", "other")} and counts["missing_edges"] == 2 and counts["other"] == 1
    assert {"renv_unverified_package", "renv_missing_dependency"} <= set(result["depreach"]["reasons"])
    assert all(word not in json.dumps(result) for word in ("privatePkg", "different", "7.9-2", "secret"))


def test_wrong_case_conflicting_case_and_self_edges():
    doc = _doc(_pin("Demo", Requirements=["Demo", "Codec", "codec", "rjava"]), _pin("Codec"),
               _pin("codec", "2.0"), _pin("rJava"))
    result, counts = _read(doc, include_dev=False)
    assert not result["dependencies"] and counts["missing_edges"] == 4
    assert [c["name"] for c in result["components"]] == ["Demo", "rJava"]
    assert {"renv_case_conflict", "renv_dependency_conflict", "dev_scope_not_distinguishable"} <= set(
        result["depreach"]["reasons"])


@pytest.mark.parametrize("changes", [
    {"Requirements": ["codec (>= 1.0)"]}, {"Requirements": ["codec", {}]}, {"Requirements": "codec"},
    {"Imports": ["codec", "codec (>= invalid)"]}, {"Imports": ["codec"], "Depends": None},
    {"Imports": ["codec", "codec (>= 1.0); never_run()"]}, {"LinkingTo": [{"name": "codec"}]},
    {"Imports": ["codec", "codec (== 1)"]}, {"Imports": ["codec", "x" * 513]},
])
def test_unsupported_required_data_cannot_weaken_constraints(changes):
    result, counts = _read(_doc(_pin("Demo", **changes), _pin("codec")))
    assert counts["public"] == 2 and not result["dependencies"]
    assert "renv_dependency_unmodeled" in result["depreach"]["reasons"]


def test_conflicting_declarations_do_not_promote_a_weaker_edge():
    result, counts = _read(_doc(_pin("Demo", Requirements=["codec"], Imports=["helper"]),
                                _pin("helper", Depends=["codec (>= 1.0)"], LinkingTo=["codec (>= 2.0)"]),
                                _pin("codec")))
    assert not result["dependencies"] and counts["missing_edges"] == 3
    assert {"renv_dependency_conflict", "renv_version_mismatch"} <= set(result["depreach"]["reasons"])


def test_compatible_combined_declarations_share_a_single_edge():
    result, counts = _read(_doc(_pin("Demo", Requirements=["R", "codec"], Imports=["codec (>= 1.0)"]),
                                _pin("codec")))
    assert counts["edges"] == 1 and _links(result) == {("Demo", "codec")}


def test_empty_snapshot_has_unknown_coverage():
    result, counts = _read(_doc())
    assert result["depreach"]["completeness"] == "unknown" and not any(counts.values())


@pytest.mark.parametrize("doc", [
    None, {}, [], {"Packages": []}, {"Packages": {"Bad": "never_run()"}},
    _doc(_pin("first", Imports=["second"]), _pin("second", Requirements=["first"])),
    {"Packages": {str(i): {} for i in range(10_001)}},
    _doc(_pin("private", Source="Git", Imports=["R"] * 50_001)),
    _doc(_pin("a", Enhances=["R"] * 30_000), _pin("b", LinkingTo=["R"] * 20_001)),
])
def test_invalid_shapes_cycles_and_limits_fail_without_echoing_input(doc):
    with pytest.raises(ValueError, match="^Invalid renv.lock or parser limit exceeded$"):
        _read(doc)


def test_maximum_mentions_can_repeat_without_duplicating_edges():
    result, counts = _read(_doc(_pin("Demo", Imports=["codec"] * 50_000), _pin("codec")))
    assert counts["edges"] == 1 and _links(result) == {("Demo", "codec")}
