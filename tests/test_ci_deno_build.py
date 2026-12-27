"""Exercise Deno v5 locks, approved public npm coordinates and checkout-free rechecks."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.deno_fixtures import CODEC, GATEWAY, PURL, ROOT, approval, package, prepare, read, write
from tests.test_ci import advisory
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_PARENT = "pkg:npm/gateway@2.0.0"


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _capture(tmp_path, data, roots, excluded=()):
    lock = write(tmp_path / "inventory/deno.lock", data)
    selected = {name: item for name, item in data["npm"].items() if name not in excluded}
    write(tmp_path / "approval.json", approval(lock, selected, roots))


@pytest.mark.parametrize("case", ["transitive", "conflicting", "unknown", "excluded", "raw"])
def test_selected_deno_instances_and_rechecks(tmp_path, case, monkeypatch):
    raw = case == "raw"
    argv = prepare(tmp_path, "transitive" if raw else case)
    if raw:
        del argv[4:6]
    inventory, saved = Path(argv[0]), Path(argv[-1])
    assert "deno" in detect_project_type(str(inventory))
    assert discover(inventory) == ([inventory / "deno.lock"], [])
    calls = []
    original = ci.Advisories.lookup

    def trace(self, purl):
        calls.append(purl)
        return original(self, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", trace)
    matched = case not in ("raw", "excluded")
    assert ci.main(argv) == (1 if matched else 3 if raw else 0)
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "deno" and project["manifest"] == "deno.lock"
    assert project["update"] == "not_requested" and summary["coverage"] == "partial"
    assert project["completeness"] == ("unknown" if raw else "partial")
    expected = [] if raw else [_PARENT]
    if matched:
        expected.append(PURL)
    if case == "conflicting":
        expected.extend(["pkg:npm/codec@1.2.4", "pkg:npm/second@1.0.0"])
    assert calls == project["packages"] == sorted(expected)
    assert project["versions_checked"] == len(expected)
    counts = project["deno_counts"]
    assert counts["npm"] == (4 if case == "conflicting" else 2)
    assert counts["approved"] == len(expected)
    assert counts["roots"] == (2 if case == "conflicting" else int(case not in ("raw", "unknown")))
    assert counts["edges"] == (2 if case == "conflicting" else int(matched))
    assert counts["aliases"] == int(matched) and counts["missing"] == int(case == "excluded")
    assert ("deno_build" in project) != raw
    assert "deno_installation_unverified" in project["inventory_reasons"]
    html = (saved / "index.html").read_text(encoding="utf-8")
    assert "Deno" in html and "npm instances approved" in (saved / "summary.md").read_text(encoding="utf-8")
    rows = read(saved / "findings.json")
    if matched:
        row, = rows
        assert row["purl"] == PURL and row["package"] == "codec" and row["osv_fix_versions"] == ["1.2.4"]
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        assert "installation_paths" not in row
        path, = row["dependency_paths"]
        assert path["deno"]["deno_id"] == hashlib.sha256(CODEC.encode()).hexdigest()
        assert path["deno"]["root"] is path["deno"]["peer"] is False
        if case == "unknown":
            assert path["status"] == "unknown" and not path["steps"]
            assert [item["purl"] for item in path["locked_parents"]] == [_PARENT]
            assert "Recorded parents in deno.lock" in html
        else:
            assert path["status"] == "resolved"
            assert [s["purl"] for s in path["steps"]] == [_PARENT, PURL]
            assert path["steps"][-1]["deno_aliases"] == ["alias"]
            assert "Alias · <code>alias</code>" in html
        result, = read(saved / "results.sarif")["runs"][0]["results"]
        assert result["properties"]["dependency_paths"] == [path]
        assert dependency_explain.packets(saved, 1)[1]
    else:
        assert not rows
        for file in saved.rglob("*"):
            if file.is_file():
                assert b"codec" not in file.read_bytes()
                if raw:
                    assert b"gateway" not in file.read_bytes()
    assert bool(watch._load(saved)[0]["findings"]) == matched
    output = tmp_path / "watch"
    flags = [str(saved), *argv[1:4], "--previous-advisories", argv[3], "-o", str(output)]
    assert watch.main(flags) == (3 if raw else 0)
    assert not read(output / "watch.json")["events"]
    assert read(output / "findings.json") == rows
    refreshed, = read(output / "summary.json")["projects"]
    for key in ("deno_build", "deno_counts", "deno_graph_sha256", "packages"):
        assert refreshed.get(key) == project.get(key)
    assert bool(watch._load(output)[0]["findings"]) == matched


def test_strict_gate_catches_excluded_package(tmp_path):
    argv = prepare(tmp_path, "excluded")
    assert ci.main([*argv, "--require-complete"]) == 3
    project, = read(tmp_path / "out/summary.json")["projects"]
    assert project["versions_checked"] == 1 and project["deno_counts"]["missing"] == 1


@pytest.mark.parametrize("roots", [True, False])
def test_scoped_name_peer_instances_and_private_inputs(tmp_path, roots):
    argv = prepare(tmp_path)
    name = "@scope/codec"
    first, second = [f"{name}@1.2.3_peer@{version}.0.0" for version in (1, 2)]
    private = "private-example@8.0.0"
    data = {"version": "5", "specifiers": {ROOT: "2.0.0"}, "npm": {
        GATEWAY: package(GATEWAY, "one@npm:" + first, "two@npm:" + second, private),
        first: package(CODEC), second: package(CODEC), private: package(private)},
        "jsr": {"@hidden/example@1.0.0": {"integrity": "a" * 64}},
        "remote": {"https://private.invalid/module.ts": "a" * 64},
        "redirects": {"https://private.invalid/module": "https://private.invalid/module.ts"}}
    _capture(tmp_path, data, [ROOT] if roots else [], [private])
    write(Path(argv[3]), [advisory("npm", name, "1.2.4"), dict(advisory("npm", "codec"), id="WRONG", aliases=[]),
                          dict(advisory("npm", "private-example", "9.0.0"), id="HIDDEN", aliases=[])])
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    project, = read(saved / "summary.json")["projects"]
    assert project["instances"] == 3 and project["versions_checked"] == 2
    counts = project["deno_counts"]
    assert counts["peers"] == 2 and counts["aliases"] == 2
    assert counts["missing"] == counts["remote"] == counts["redirects"] == counts["jsr"] == 1
    row, = read(saved / "findings.json")
    assert row["package"] == name and row["purl"] == "pkg:npm/%40scope/codec@1.2.3"
    assert len(set(row["component_refs"])) == len(row["dependency_paths"]) == 2
    assert {p["deno"]["deno_id"] for p in row["dependency_paths"]} == {
        hashlib.sha256(i.encode()).hexdigest() for i in (first, second)}
    assert all(p["deno"]["peer"] and p["status"] == ("resolved" if roots else "unknown")
               for p in row["dependency_paths"])
    if roots:
        assert sorted(p["steps"][-1]["deno_aliases"] for p in row["dependency_paths"]) == [["one"], ["two"]]
    assert watch._load(saved)[0]["findings"]
    assert dependency_explain.packets(saved, 1)[1]
    for file in saved.rglob("*"):
        if file.is_file():
            assert all(value not in file.read_bytes() for value in
                       (b"private-example", b"private.invalid", b"@hidden", b"peer@1", b"peer@2"))


@pytest.mark.parametrize("extra", [["--exclude-dev"], ["--deno-build", "other"], ["--apply"], ["--base-root", "."],
                                   ["--opam-build", "other"], ["--npm-entry-file", "app.ts"], ["--target-os", "linux"]])
def test_selection_is_read_only(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*prepare(tmp_path), *extra])
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("case", ["stale", "mixed", "unknown", "registry", "integrity", "conflict", "patch",
                                  "private", "foreign", "root", "duplicate", "overlap"])
def test_contradiction_precedes_advisory_access(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path)
    path, lock = Path(argv[5]), Path(argv[0]) / "deno.lock"
    build, data = read(path), read(lock)
    if case == "stale":
        build["lock_sha256"] = "0" * 64
    elif case == "mixed":
        (lock.parent / "requirements.txt").write_text("example==1.0", encoding="ascii")
    elif case == "unknown":
        build["packages"][1]["id"] = "wrong@1.2.3"
    elif case == "registry":
        build["registry"] = "https://private.invalid"
    elif case == "integrity":
        build["packages"][1]["integrity"] = build["packages"][0]["integrity"]
    elif case == "foreign":
        build["roots"] = ["jsr:gateway@^2"]
    elif case == "overlap":
        argv[5] = str(lock.parent / "approval.json")
        write(Path(argv[5]), build)
    elif case == "root":
        build["roots"] = ["npm:codec@1.2.3"]
    elif case == "duplicate":
        build["packages"].append(build["packages"][0])
    else:
        if case == "conflict":
            data["specifiers"][ROOT] = "2.0.1"
        elif case == "patch":
            data["workspace"] = {"links": {"./local": {}}}
        else:
            data["npm"][CODEC]["tarball"] = "https://private.invalid/archive.tgz"
        build["lock_sha256"] = _digest(write(lock, data))
    write(path, build)
    monkeypatch.setattr(ci, "Advisories", lambda *args, **kw: pytest.fail("unexpected provider"))
    assert ci.main(argv) == 4
    assert not read(tmp_path / "out/summary.json")["projects"]


@pytest.mark.parametrize("filename", ["deno.lock", "approval.json"])
def test_verify_selected_bytes_after_lookup(tmp_path, filename, monkeypatch):
    argv = prepare(tmp_path)
    target = Path(argv[0]) / filename if filename == "deno.lock" else tmp_path / filename
    original = ci.write_json

    def change(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            target.write_bytes(target.read_bytes() + b" ")

    monkeypatch.setattr(ci, "write_json", change)
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


def _replace(saved, mutate):
    findings = saved / "findings.json"
    row, = read(findings)
    mutate(row)
    write(saved / "project-0001/findings.json", [row])
    write(findings, [row])
    summary = saved / "summary.json"
    write(summary, dict(read(summary), findings_sha256=_digest(findings)))


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(package="alias"),
    lambda r: r.update(installed_version="1.2.4"),
    lambda r: r.update(osv_fix_versions=["1.2.5"]),
    lambda r: r.update(installation_paths=[]),
    lambda r: r.update(deno_call_evidence={}),
    lambda r: r["source_records"][0].update(matched=False),
    lambda r: r["source_records"][0].update(ranges=[], versions=["2.0.0"]),
    lambda r: r["dependency_paths"][0]["deno"].update(peer=0),
    lambda r: r["dependency_paths"][0]["deno"].update(deno_id="c" * 64),
    lambda r: r["dependency_paths"][0]["steps"][-1].update(deno_aliases=["untrusted"]),
    lambda r: r["dependency_paths"][0]["steps"][-1].update(omitted_aliases=True),
    lambda r: r["dependency_paths"][0].update(steps=[]),
])
def test_watch_rechecks_identity_and_aliases_before_lookup(tmp_path, mutate, monkeypatch):
    argv = prepare(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    _replace(saved, mutate)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("unexpected lookup"))
    output = tmp_path / "rejected"
    assert watch.main([str(saved), *argv[1:4], "-o", str(output)]) == 4
    assert read(output / "watch.json")["error"]["stage"] == "previous_report"
    assert not (output / "findings.json").exists()


@pytest.mark.parametrize("versions,issues", [
    (["1.2.3"], []), (["2.0.0"], ["osv_server_disagreement"]), ([], ["osv_affected_versions_missing"]),
])
def test_server_matched_scoped_npm_and_local_gaps(tmp_path, monkeypatch, versions, issues):
    argv = prepare(tmp_path)
    name = "@scope/codec"
    data = {"version": "5", "specifiers": {"npm:" + name + "@1": "1.2.3"},
            "npm": {name + "@1.2.3": package(CODEC), GATEWAY: package(GATEWAY)}}
    _capture(tmp_path, data, list(data["specifiers"]), [GATEWAY])
    calls = []

    def query(url, payload):
        calls.append(payload)
        return {"vulns": [{"id": "CVE-2000-0001",
                           "affected": [{"package": {"ecosystem": "npm", "name": name}, "versions": versions}]}]}

    monkeypatch.setattr("scripts.ci_data._fetch_json", query)
    assert ci.main([argv[0], "--source", "osv", *argv[4:]]) == 1
    assert calls == [{"package": {"ecosystem": "npm", "name": name}, "version": "1.2.3"}]
    saved = Path(argv[-1])
    path = saved / "summary.json"
    summary = read(path)
    assert summary["projects"][0]["lookup_issues"] == issues
    assert watch._load(saved)[0]["findings"]
    if issues:
        summary["projects"][0]["lookup_issues"] = []
        write(path, summary)
        with pytest.raises(ValueError):
            watch._load(saved)


def test_switch_advisory_sources_preserves_deno_identity(tmp_path, monkeypatch):
    from scripts import composition_analysis as vdb

    argv = prepare(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    calls = []

    def lookup(purl, *, with_data):
        assert with_data
        calls.append(purl)
        if purl != PURL:
            return []
        cna = {"metrics": [{"cvssV3_1": {"baseSeverity": "HIGH", "baseScore": "8.0"}}]}
        return [{"cve_id": "CVE-2000-0001", "source_data": {"containers": {"cna": cna}}}]

    monkeypatch.setattr(vdb, "search_by_any", lookup)
    monkeypatch.setattr(vdb, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr("scripts.update_db.snapshot_time", lambda: None)
    out = tmp_path / "vdb"
    assert watch.main([str(saved), "--offline", "--source", "vdb", "-o", str(out)]) == 0
    assert calls == [PURL, _PARENT]
    assert watch._load(out)[0]["findings"]
    assert read(out / "findings.json")[0]["dependency_paths"] == read(saved / "findings.json")[0]["dependency_paths"]
    replay = tmp_path / "again"
    assert watch.main([str(out), *argv[1:4], "-o", str(replay)]) == 0
    assert read(replay / "findings.json") == read(saved / "findings.json")
    _replace(out, lambda r: r.update(package="alias"))
    with pytest.raises(ValueError):
        watch._load(out)
