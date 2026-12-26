"""Recheck OSV import scopes against captured Go graphs. Never run Go or contact OSV."""
import hashlib

import pytest

from scripts import watch
from tests import test_ci_go_list as go
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_go_list import offline as offline


_MODULE = "example.org/leaf"
_OTHER = _MODULE + "/codec/reader"
_CVE = "CVE-2099-71234"
_LIMITS = {"symbols": ["HiddenCodecEntry"], "goos": ["freebsd"], "goarch": ["riscv64"]}
_KEY = "go_package_evidence"


def _scoped(path, *, limited=False, interval=False):
    data = go._advisory(interval=interval)
    item = {"path": path, **(_LIMITS if limited else {})}
    data["affected"][0]["ecosystem_specific"] = {"imports": [item]}
    return data


def _results(out):
    go._private_data_absent(out)
    for path, data in snapshot(out).items():
        for raw in (b'"go_import_scope"', b"HiddenCodecEntry", b"freebsd", b"riscv64"):
            assert raw not in data, path.relative_to(out)
    findings = read(out / "findings.json")
    results = read(out / "results.sarif")["runs"][0]["results"]
    assert len(findings) == len(results) > 0
    for row, result in zip(findings, results):
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        assert "codeFlows" not in result and "go_import_scope" not in row
        if _KEY in row:
            assert result["properties"][_KEY] == row[_KEY]
        else:
            assert _KEY not in result["properties"]
    for project in read(out / "summary.json")["projects"]:
        directory = out / project["artifacts"]
        expected = [item for item in findings if item["manifest"] == project["manifest"]]
        assert read(directory / "findings.json") == expected
        risks = read(directory / "open-risks.json")
        assert len(risks) == len(expected) and all(item["status"] == "open" for item in risks)
    return findings


def _check(row, status, paths, imported=(), *, complete=True, limited=False):
    evidence = row[_KEY]
    assert evidence["status"] == status
    assert evidence["affected_packages"] == sorted(paths)
    assert evidence["imported_refs"] == sorted(go._ref(path) for path in imported)
    assert evidence["complete"] is complete and evidence["platform_restricted"] is limited
    assert evidence["symbols_declared"] is limited
    assert evidence["reasons"] == sorted(set(evidence["reasons"]))
    if not complete:
        assert evidence["reasons"]
    assert evidence["calls_evaluated"] is evidence["platform_evaluated"] is evidence["runtime_proven"] is False
    assert evidence["is_reachable"] is None


def _watch(previous, name, records, *, expected=0):
    before = snapshot(previous)
    db = write(previous.parent / f"{name}.json", records)
    out = previous.parent / name
    assert watch.main([str(previous), "--offline", "--advisories", str(db), "--require-complete",
                       "--fail-on-event", "any", "-o", str(out)]) == expected
    assert before == snapshot(previous)
    assert read(out / "summary.json")["inventory_reused"]
    assert not read(out / "watch.json")["events"]
    return out


def test_imported_aliases_keep_only_connected_references_and_no_execution_claim(tmp_path):
    root = tmp_path / "source"
    records = go._records()
    records[-1]["Imports"].append(go._PUBLIC)
    records[-1]["Deps"].append(go._PUBLIC)
    records.append(go._package(go._PUBLIC, version="v1.2.3"))
    go._save(root, records[::-1], array=True)
    data = _scoped(go._PUBLIC, interval=True)
    data["affected"].append(_scoped(go._CODEC, limited=True)["affected"][0])
    data["affected"].append(_scoped(_OTHER)["affected"][0])
    data["aliases"] = [_CVE]
    alias = {**data, "id": _CVE, "aliases": [data["id"]], "affected": data["affected"][::-1]}
    out, summary, _ = go._scan(root, "--require-complete", "--fail-on", "high",
                               advisories=[data, alias], expected=1)
    assert summary["coverage"] == "complete_for_inputs" and summary["policy"]["triggered"]
    row, = _results(out)
    assert row["cve"] == _CVE and data["id"] in row["aliases"]
    _check(row, "imported", [go._PUBLIC, go._CODEC, _OTHER], [go._PUBLIC, go._CODEC], limited=True)
    paths = go._paths(out)
    go._assert_route(paths[go._ref(go._PUBLIC)], go._PUBLIC)
    go._assert_route(paths[go._ref(go._CODEC)], go._API, go._CODEC)


@pytest.mark.parametrize("version", ["v1.2.3", "v1.2.4"])
def test_scopes_bind_exact_version_without_module_or_package_prefix_matching(tmp_path, version):
    root = tmp_path / "source"
    go._save(root, go._records(version))
    data = _scoped(_OTHER, interval=True)
    later = _scoped(go._CODEC, limited=True)["affected"][0]
    later["versions"] = ["v1.2.4"]
    data["affected"].append(later)
    out, summary, _ = go._scan(root, "--fail-on", "high", "--require-complete",
                               advisories=[data], expected=1)
    assert summary["policy"]["triggered"]
    row, = _results(out)
    assert row["purl"] == "pkg:golang/" + _MODULE + "@" + version
    if version == "v1.2.3":
        _check(row, "not_in_export", [_OTHER])
    else:
        _check(row, "imported", [go._CODEC], [go._CODEC], limited=True)


def test_separate_advisories_on_one_module_keep_their_own_scope(tmp_path):
    root = tmp_path / "source"
    go._save(root, go._records())
    first = _scoped(go._CODEC)
    second = {**_scoped(go._PUBLIC, limited=True), "id": "TEST-GO-2"}
    out, _, _ = go._scan(root, advisories=[second, first])
    by_id = {row["cve"]: row for row in _results(out)}
    assert len(by_id) == 2
    _check(by_id[first["id"]], "imported", [go._CODEC], [go._CODEC])
    _check(by_id[second["id"]], "not_in_export", [go._PUBLIC], limited=True)


@pytest.mark.parametrize("affected", [go._CODEC, go._PUBLIC, _OTHER])
def test_one_missing_edge_does_not_transfer_an_import_to_a_sibling_package(tmp_path, affected):
    root = tmp_path / "source"
    records = [item for item in go._records() if item["ImportPath"] != go._API]
    records[-1]["Imports"].append(go._PUBLIC)
    records[-1]["Deps"].append(go._PUBLIC)
    records.append(go._package(go._PUBLIC, version="v1.2.3"))
    go._save(root, records)
    db = [_scoped(affected)]
    out, summary, project = go._scan(root, "--require-complete", "--fail-on", "high",
                                       advisories=db, expected=3)
    assert "go_list_import_missing" in project["inventory_reasons"] and summary["policy"]["triggered"]
    root.rename(tmp_path / "retired")
    for run in (out, _watch(out, "repeat", db, expected=3)):
        row, = _results(run)
        paths = go._paths(run)
        assert paths[go._ref(go._CODEC)]["status"] == "unknown"
        go._assert_route(paths[go._ref(go._PUBLIC)], go._PUBLIC)
        if affected == go._PUBLIC:
            _check(row, "imported", [go._PUBLIC], [go._PUBLIC], complete=False)
        else:
            _check(row, "unknown", [affected], complete=False)


def test_missing_imports_on_one_alias_prevents_a_negative_conclusion(tmp_path):
    root = tmp_path / "source"
    go._save(root, go._records())
    data = _scoped(go._PUBLIC)
    data["aliases"] = [_CVE]
    alias = {**go._advisory(), "id": _CVE}
    out, _, _ = go._scan(root, "--fail-on", "any", advisories=[data, alias], expected=1)
    row, = _results(out)
    _check(row, "unknown", [go._PUBLIC], complete=False)


def test_unknown_without_match_even_when_the_missing_edge_is_elsewhere(tmp_path):
    root = tmp_path / "source"
    records = go._records()
    records[-1]["Imports"].append("example.org/unresolved/pkg")
    go._save(root, records)
    db = [_scoped(go._PUBLIC)]
    out, summary, _ = go._scan(root, "--fail-on", "high", advisories=db, expected=1)
    assert summary["coverage"] == "partial"
    for run in (out, _watch(out, "repeat", db, expected=3)):
        go._assert_route(go._paths(run)[go._ref(go._CODEC)], go._API, go._CODEC)
        row, = _results(run)
        _check(row, "unknown", [go._PUBLIC], complete=False)
        assert "go_build_export_incomplete" in row[_KEY]["reasons"]


def test_malformed_scope_does_not_close_or_change_policy_on_a_module_advisory(tmp_path):
    root = tmp_path / "source"
    go._save(root, go._records())
    data = _scoped(_MODULE + "/../private-injected", limited=True)
    out, summary, _ = go._scan(root, "--require-complete", "--fail-on", "high",
                               advisories=[data], expected=1)
    assert summary["policy"]["triggered"] and summary["coverage"] == "complete_for_inputs"
    row, = _results(out)
    _check(row, "unknown", [], complete=False)
    assert "go_osv_imports_invalid" in row[_KEY]["reasons"]
    assert all(b"private-injected" not in data for data in snapshot(out).values())


@pytest.mark.parametrize("condition", ["symbols", "goos", "goarch"])
def test_symbol_and_platform_constraints_are_distinct_and_never_evaluated(tmp_path, condition):
    root = tmp_path / "source"
    go._save(root, go._records())
    data = _scoped(go._CODEC)
    data["affected"][0]["ecosystem_specific"]["imports"][0][condition] = _LIMITS[condition]
    out, _, _ = go._scan(root, "--require-complete", advisories=[data])
    row, = _results(out)
    scope = row[_KEY]
    assert scope["status"] == "imported" and scope["complete"]
    assert scope["platform_restricted"] is (condition != "symbols")
    assert scope["symbols_declared"] is (condition == "symbols")
    assert scope["calls_evaluated"] is scope["platform_evaluated"] is scope["runtime_proven"] is False
    assert scope["is_reachable"] is None


def test_neighbouring_declaration_never_inherits_a_go_list_import(tmp_path):
    root = tmp_path / "source"
    go._save(root, go._records())
    (root / "go.mod").write_bytes(b"module example.org/application\n\ngo 1.22\nrequire example.org/leaf v1.2.3\n")
    db = [_scoped(go._CODEC, limited=True)]
    out, _, _ = go._scan(root, "--fail-on", "any", advisories=db, expected=1)
    root.rename(tmp_path / "retired")
    for run in (out, _watch(out, "repeat", db, expected=3)):
        rows = {row["manifest"]: row for row in _results(run)}
        assert rows[go._FILE]["purl"] == rows["go.mod"]["purl"] == go._LEAF
        assert _KEY not in rows["go.mod"]
        _check(rows[go._FILE], "imported", [go._CODEC], [go._CODEC], limited=True)


def test_watch_reassesses_changed_scope_and_drops_old_evidence_when_no_imports_remain(tmp_path):
    root = tmp_path / "source"
    go._save(root, go._records())
    out, _, _ = go._scan(root, advisories=[go._advisory()])
    original, = _results(out)
    assert _KEY not in original
    root.rename(tmp_path / "retired")
    included = _watch(out, "included", [_scoped(go._CODEC, limited=True)])
    current, = _results(included)
    _check(current, "imported", [go._CODEC], [go._CODEC], limited=True)
    absent = _watch(included, "absent", [_scoped(go._PUBLIC)])
    changed, = _results(absent)
    _check(changed, "not_in_export", [go._PUBLIC])
    dropped = _watch(absent, "dropped", [go._advisory()])
    final, = _results(dropped)
    assert _KEY not in final
    assert original["fingerprint"] == current["fingerprint"] == changed["fingerprint"] == final["fingerprint"]
    assert go._paths(dropped) == go._paths(out)


@pytest.mark.parametrize("change", ["wrong_module", "missing_prefix", "wrong_root"])
def test_watch_rejects_misbound_package_references_even_with_consistent_sbom_digest(tmp_path, change):
    root = tmp_path / "source"
    go._save(root, go._records())
    # No previous finding can tell watch the original component references.
    out, summary, project = go._scan(root, advisories=[])
    path = out / project["artifacts"] / "sbom.json"
    bom = read(path)
    if change == "wrong_root":
        component = bom["metadata"]["component"]
        new = "private-injected-root"
    else:
        component, = [c for c in bom["components"] if c["purl"] == go._LEAF]
        new = ("go-import:example.org/leaflet/private-injected" if change == "wrong_module"
               else "private-injected:" + go._CODEC)
    old = component["bom-ref"]
    component["bom-ref"] = new
    for edge in bom["dependencies"]:
        if edge["ref"] == old:
            edge["ref"] = new
        edge["dependsOn"] = [new if child == old else child for child in edge["dependsOn"]]
    write(path, bom)
    project["sbom_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    write(out / "summary.json", summary)
    db = write(tmp_path / "latest.json", [_scoped(go._CODEC)])
    again = tmp_path / "again"
    assert watch.main([str(out), "--offline", "--advisories", str(db), "-o", str(again)]) == 4
    assert read(again / "watch.json")["error"]["stage"] == "previous_report"
    assert not (again / "findings.json").exists()
    assert all(b"private-injected" not in data for data in snapshot(again).values())
