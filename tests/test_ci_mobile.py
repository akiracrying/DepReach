"""Automatic Dart and Swift inventory, local OSV and watch interoperability."""
import pytest

from scripts import ci, ci_data, watch
from scripts.discovery import discover
from scripts.osv import OsvIndex
from scripts.osv_batch import query_key
from scripts.polyglot import read_lock
from tests.test_ci import read, write


SWIFT = "pkg:swift/github.com/Team/ExampleKit@1.2.3"
URL = "https://github.com/Team/ExampleKit"
PUB = "pkg:pub/example_lib@1.2.3"
SWIFT_PIN = {"identity": "examplekit", "kind": "remoteSourceControl",
             "location": URL + ".git", "state": {"version": "1.2.3", "revision": "a" * 40}}
DART = """packages:
  example_lib:
    dependency: "direct main"
    description:
      name: example_lib
      url: "https://pub.dev"
    source: hosted
    version: "1.2.3"
  other:
    dependency: transitive
    description: {name: other, url: "https://pub.dev"}
    source: hosted
    version: "2.3.4"
  private:
    dependency: transitive
    description: {name: private, url: "https://private-registry.invalid"}
    source: hosted
    version: "1.2.3"
"""


def record(kind, name, version="1.2.3"):
    return {"id": "TEST-" + kind, "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": kind, "name": name}, "versions": [version]}]}


def project(root):
    flutter = root / "frontend"
    flutter.mkdir(parents=True)
    (flutter / "pubspec.yaml").write_bytes(b"name: app")
    (flutter / "pubspec.lock").write_text(DART, encoding="utf-8")
    folder = root / "swift"
    write(folder / "Package.resolved", {"version": 3, "pins": [SWIFT_PIN, {
        "identity": "local", "kind": "localSourceControl", "location": "/private/source",
        "state": {"version": "1.2.3"}}]})
    (folder / "Package.swift").write_bytes(b"// synthetic, never execute\n")


def test_ci_mobile(tmp_path):
    root, out = tmp_path / "app", tmp_path / "report"
    project(root)
    db = write(tmp_path / "osv.json", [record("Pub", "example_lib"), record("SwiftURL", URL + ".git"),
                                      record("Pub", "other", "2.3.4"), record("Pub", "private")])
    assert ci.main([str(root), "--offline", "--advisories", str(db), "--fail-on", "high", "-o", str(out)]) == 1
    summary = read(out / "summary.json")
    assert summary["skipped"] == [] and summary["errors"] == []
    assert summary["projects_scanned"] == 2 and summary["versions_checked"] == 3
    assert summary["coverage"] == "partial"
    findings = {r["purl"]: r for r in read(out / "findings.json")}
    assert set(findings) == {PUB, SWIFT, "pkg:pub/other@2.3.4"}
    assert findings[PUB]["dependency_paths"][0]["status"] == "resolved"
    assert findings[SWIFT]["dependency_paths"][0]["status"] == "unknown"
    assert findings["pkg:pub/other@2.3.4"]["dependency_paths"][0]["status"] == "unknown"
    for row in findings.values():
        assert row["reachability"]["is_reachable"] is None
        assert row["reachability"]["status"] == "unsupported"
    for path in out.rglob("*"):
        if path.is_file():
            assert b"private-registry" not in path.read_bytes() and b"/private/source" not in path.read_bytes()
    for entry in summary["projects"]:
        original = read(out / entry["artifacts"] / "sbom.json")
        cdx = write(tmp_path / f"{entry['provider']}.cdx.json", original)
        assert [p["purl"] for p in read_lock(cdx)["components"]] == [p["purl"] for p in original["components"]]
    again = tmp_path / "watch"
    assert watch.main([str(out), "--offline", "--advisories", str(db), "-o", str(again)]) == 0
    assert {r["purl"] for r in read(again / "findings.json")} == set(findings)


def test_missing_locks_visible(tmp_path):
    for name in ("Package.swift", "pubspec.yaml"):
        (tmp_path / name).write_bytes(b"")
    inputs, gaps = discover(tmp_path)
    assert not inputs
    assert {r["path"] for r in gaps} == {"Package.swift", "pubspec.yaml"}


@pytest.mark.parametrize("purl,kind,name", [(PUB, "Pub", "example_lib"), (SWIFT, "SwiftURL", URL)])
def test_network_queries_use_only_valid_package_identities(purl, kind, name, monkeypatch):
    queries = []
    def fetch(url, payload):
        assert url == "https://api.osv.dev/v1/query"
        queries.append(payload)
        return {"vulns": [record(kind, name)]}
    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    rows, gaps = ci_data.Advisories("osv").lookup(purl)
    assert not gaps and rows[0]["purl"] == purl
    assert queries == [{"package": {"ecosystem": kind, "name": name}, "version": "1.2.3"}]


@pytest.mark.parametrize("purl,kind,name", [(PUB, "Pub", "example_lib"), (SWIFT, "SwiftURL", URL)])
def test_osv_semver_and_exact(purl, kind, name):
    item = record(kind, name, "1.2.4")
    assert OsvIndex([item]).lookup(purl) == ([], [])
    item["affected"][0]["ranges"] = [{"type": "SEMVER", "events": [{"introduced": "1.2.0"}, {"fixed": "1.2.4"}]}]
    rows, issues = OsvIndex([item]).lookup(purl)
    assert not issues and rows[0]["osv_fix_versions"] == ["1.2.4"]
    assert OsvIndex([record(kind, name + "2")]).lookup(purl) == ([], [])


@pytest.mark.parametrize("purl", [SWIFT, PUB])
def test_local_vdb_uses_same_purl(monkeypatch, purl):
    from scripts import composition_analysis as analysis, update_db
    monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    queries = []
    monkeypatch.setattr(analysis, "search_by_any", lambda name, **_: queries.append(name) or [])
    assert ci_data.Advisories(offline=True).lookup(purl) == ([], [])
    assert queries == [purl]


@pytest.mark.parametrize("purl", [
    "pkg:swift/git.example.org/Team/Lib@1.0.0", "pkg:swift/Lib@1.0.0", "pkg:swift/github.com/Team/Lib.git@1.0.0",
    SWIFT + "?type=other", PUB + "#secret/path", "pkg:pub/local/demo@1.0.0", "pkg:pub/demo@latest",
    "pkg:pub/example_lib@1.2.3?repository_url=https%3A%2F%2Fexample.org",
])
def test_non_public_or_unknown_identity_skipped(purl):
    assert query_key(purl) is None
    assert OsvIndex([]).lookup(purl) == ([], ["osv_unsupported_package"])


def test_ambiguous_documents_refused(tmp_path):
    swift = tmp_path / "Package.resolved"
    swift.write_text('{"version":2, "pins":[], "pins":[]}', encoding="utf-8")
    pub = tmp_path / "pubspec.lock"
    pub.write_text("packages: {}\npackages: {}", encoding="utf-8")
    for path in (swift, pub):
        with pytest.raises(ValueError):
            read_lock(path)


@pytest.mark.parametrize("purl", [SWIFT, PUB])
def test_spdx_mobile_identity(tmp_path, purl):
    doc = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": [
        {"SPDXID": "SPDXRef-lib", "name": purl.split("/")[-1].split("@")[0], "versionInfo": "1.2.3",
         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                           "referenceLocator": purl}]}]}
    inventory = read_lock(write(tmp_path / "build.spdx.json", doc))
    assert [r["purl"] for r in inventory["components"]] == [purl]
