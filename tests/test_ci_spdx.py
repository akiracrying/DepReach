"""Follow duplicate installations from an authored SPDX export through CI and watch."""
import hashlib

import pytest

from scripts import ci, watch
from tests.test_ci import advisory, read, write


def package(label, name, version):
    return {"SPDXID": "SPDXRef-" + label, "name": name, "versionInfo": version,
            "downloadLocation": "https://private-url.invalid/" + name,
            "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                              "referenceLocator": f"pkg:npm/{name}@{version}"}]}


def relationship(previous, kind, current):
    return {"spdxElementId": "SPDXRef-" + previous, "relationshipType": kind,
            "relatedSpdxElement": "SPDXRef-" + current}


def document():
    return {
        "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "private-url",
        "documentNamespace": "https://private-url.invalid/sbom",
        "packages": [
            {"SPDXID": "SPDXRef-App", "name": "fixture/app", "downloadLocation": "NOASSERTION"},
            package("L", "left", "2.0.0"), package("R", "right", "1.5.0"),
            package("First", "demo", "1.2.0"), package("Second", "demo", "1.2.0"),
        ],
        "relationships": [
            relationship("DOCUMENT", "DESCRIBES", "App"),
            relationship("App", "DEPENDS_ON", "L"), relationship("R", "DEPENDENCY_OF", "App"),
            relationship("L", "DEPENDS_ON", "First"), relationship("Second", "DEPENDENCY_OF", "R"),
            relationship("App", "CONTAINS", "First"),
        ],
    }


def _scan(tmp_path, filename, data, *args):
    root, out = tmp_path / "source", tmp_path / "out"
    artifact = write(root / filename, data)
    db = write(tmp_path / "db.json", [advisory("npm", "demo")])
    code = ci.main([str(root), "--offline", "--advisories", str(db), "-o", str(out), *args])
    return artifact, out, db, code


@pytest.mark.parametrize("filename,wrapped", [
    ("spdx.json", False), ("repo.spdx.json", True), ("sbom.json", True),
    ("org-name.sbom.json", False), ("bom.json", False),
])
def test_export_preserves_two_real_paths_and_one_lookup_across_watch(tmp_path, monkeypatch, filename, wrapped):
    monkeypatch.setattr("requests.Session.request", lambda *a, **k: pytest.fail("No network"))
    data = document()
    if wrapped:
        data = {"sbom": data}
    path, out, db, code = _scan(tmp_path, filename, data, "--fail-on", "high")
    summary = read(out / "summary.json")
    assert code == 1, summary
    project, = summary["projects"]
    assert project["provider"] == "spdx" and project["completeness"] == "partial"
    assert project["instances"] == 4 and project["versions_checked"] == 3 and project["findings"] == 1
    assert project["input_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert "sbom_coverage_not_verified" in project["inventory_reasons"]
    assert project["update"] == "not_requested"
    assert read(out / "project-0001/inventory.json")["evidence"] == "sbom"
    check = tmp_path / "recheck"
    assert watch.main([str(out), "--offline", "--advisories", str(db), "-o", str(check)]) == 0
    assert read(check / "watch.json")["events"] == []
    for destination in (out, check):
        row, = read(destination / "findings.json")
        assert row["reachability"]["is_reachable"] is None
        assert row["reachability"]["status"] == "unsupported"
        assert len(set(row["component_refs"])) == 2
        paths = row["dependency_paths"]
        assert len(paths) == 2 and all(len(p["steps"]) == 2 for p in paths)
        assert sorted(p["steps"][0]["purl"] for p in paths) == ["pkg:npm/left@2.0.0", "pkg:npm/right@1.5.0"]
        for file in destination.rglob("*"):
            if file.is_file():
                assert b"private-url" not in file.read_bytes()
                assert b"SPDXRef-First" not in file.read_bytes()


def test_no_root_never_invents_direct_installations(tmp_path):
    data = document()
    data["relationships"].pop(0)
    _, out, _, code = _scan(tmp_path, "sbom.json", data, "--require-complete")
    assert code == 3
    row, = read(out / "findings.json")
    assert len(row["dependency_paths"]) == 2 and all(p["status"] == "unknown" for p in row["dependency_paths"])


@pytest.mark.parametrize("name,data", [
    ("bad.spdx.json", {"spdxVersion": "SPDX-3.0", "packages": []}),
    ("sbom.json", {"bomFormat": "CycloneDX", "specVersion": "1.5", "sbom": document()}),
    ("bad.cdx.json", document()), ("bad.spdx.json", {"bomFormat": "CycloneDX", "specVersion": "1.5"}),
])
def test_ambiguous_or_mislabeled_sbom_is_an_input_error(tmp_path, name, data):
    _, out, _, code = _scan(tmp_path, name, data)
    assert code == 4
    assert read(out / "summary.json")["errors"][0]["stage"] == "scan"
