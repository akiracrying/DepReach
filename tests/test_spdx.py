"""Synthetic SPDX documents. No registry access or package manager."""
from copy import deepcopy
import json

import pytest

from scripts import polyglot, spdx
from scripts.discovery import DependencyPaths


DOCUMENT = "SPDXRef-DOCUMENT"
APP = "SPDXRef-private-app"
PARENT = "SPDXRef-private-parent"
CHILD = "SPDXRef-private-child"
OTHER = "SPDXRef-private-other"
SECRET = "private-token"


@pytest.fixture(autouse=True)
def forbid_external_io(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("SPDX parsing should be entirely declarative")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)


def _ref(locator):
    return {"referenceType": "purl", "referenceCategory": "PACKAGE-MANAGER", "referenceLocator": locator}


def _pkg(key, name="demo", locator="pkg:npm/demo@1.2.3", **kwargs):
    return {"SPDXID": key, "name": name, "externalRefs": [_ref(locator)] if locator else [], **kwargs}


def _rel(left, kind, right):
    return {"spdxElementId": left, "relationshipType": kind, "relatedSpdxElement": right,
            "comment": SECRET}


def _doc(*rows, **kwargs):
    return {"spdxVersion": "SPDX-2.3", "SPDXID": DOCUMENT, "packages": list(rows),
            "documentNamespace": f"https://{SECRET}@example.invalid/repository", **kwargs}


def _read(doc, *, include_dev=True):
    before = deepcopy(doc)
    inv = polyglot._Inventory("spdx", include_dev)
    assert spdx.read_spdx(inv, doc) is None
    result = inv.export(json.dumps(doc).encode())
    assert doc == before
    text = json.dumps(result)
    assert not any(token in text for token in ("SPDXRef-", "DocumentRef-", "https://", SECRET))
    assert all("properties" not in row for row in result["components"])
    reasons = result["depreach"]["reasons"]
    assert "sbom_coverage_not_verified" in reasons
    assert result["depreach"]["completeness"] == ("partial" if result["components"] else "unknown")
    assert not result["depreach"]["source_artifacts_verified"]
    assert not result["depreach"]["installed_tree_verified"]
    return result


def _purls(bom):
    return [item["purl"] for item in bom["components"]]


def _edges(bom):
    refs = {item["bom-ref"]: i for i, item in enumerate(bom["components"])}
    refs[polyglot._ROOT] = "root"
    return {(refs[row["ref"]], refs[target]) for row in bom["dependencies"] for target in row["dependsOn"]}


@pytest.mark.parametrize("version", ["SPDX-2.2", "SPDX-2.3"])
@pytest.mark.parametrize("root_style", ["documentDescribes", "DESCRIBES", "DESCRIBED_BY", "all"])
def test_github_and_plain_docs_preserve_repeated_instances_and_direction(version, root_style):
    app = _pkg(APP, "github.com/owner/project", "pkg:github/owner/project@abcdef0",
               downloadLocation=f"https://example.invalid/{SECRET}")
    wrapper = _pkg(PARENT, "npm:@team/lib", "pkg:npm/%40team/lib@1.0.0", versionInfo="1.0.0")
    edges = [_rel(APP, "DEPENDS_ON", PARENT), _rel(CHILD, "DEPENDENCY_OF", PARENT),
             _rel(PARENT, "DEPENDS_ON", CHILD), _rel(OTHER, "DEPENDENCY_OF", APP)]
    doc = _doc(app, wrapper, _pkg(CHILD), _pkg(OTHER), relationships=edges, spdxVersion=version)
    if root_style in ("DESCRIBES", "all"):
        edges.append(_rel(DOCUMENT, "DESCRIBES", APP))
    if root_style in ("DESCRIBED_BY", "all"):
        edges.append(_rel(APP, "DESCRIBED_BY", DOCUMENT))
    if root_style in ("documentDescribes", "all"):
        doc["documentDescribes"] = [APP]
    bom = _read({"sbom": doc} if version == "SPDX-2.3" else doc, include_dev=False)
    assert _purls(bom) == ["pkg:npm/%40team/lib@1.0.0", "pkg:npm/demo@1.2.3", "pkg:npm/demo@1.2.3"]
    assert _edges(bom) == {("root", 0), (0, 1), ("root", 2)}
    assert set(bom["depreach"]["reasons"]) == {"sbom_coverage_not_verified", "dev_scope_not_distinguishable"}
    paths = DependencyPaths(bom)
    assert [len(paths.path(item["bom-ref"])["steps"]) for item in bom["components"]] == [1, 2, 1]


def test_described_registry_package_does_not_disappear_or_become_its_own_dependency():
    doc = _doc(_pkg(APP), documentDescribes=[APP])
    bom = _read(doc)
    assert _purls(bom) == ["pkg:npm/demo@1.2.3"] and not _edges(bom)
    assert "sbom_dependency_graph_incomplete" in bom["depreach"]["reasons"]
    doc["packages"].append(_pkg(CHILD, "other", "pkg:pypi/other@1"))
    doc["relationships"] = [_rel(APP, "DEPENDS_ON", CHILD)]
    bom = _read(doc)
    assert _purls(bom) == ["pkg:npm/demo@1.2.3", "pkg:pypi/other@1"]
    assert _edges(bom) == {("root", 1)}
    assert DependencyPaths(bom).path(bom["components"][0]["bom-ref"])["status"] == "unknown"


@pytest.mark.parametrize("roots", [[], [APP, PARENT], [OTHER], [APP, "NOASSERTION"],
                                    ["DocumentRef-elsewhere:SPDXRef-A"], [None]])
def test_missing_or_multiple_roots_never_infer_a_path(roots):
    doc = _doc(_pkg(APP, "app", None), _pkg(PARENT), _pkg(CHILD), documentDescribes=roots,
               relationships=[_rel(APP, "DEPENDS_ON", PARENT), _rel(PARENT, "DEPENDS_ON", CHILD)])
    bom = _read(doc)
    assert _edges(bom) == {(0, 1)}
    assert "sbom_root_unknown" in bom["depreach"]["reasons"]
    assert all(DependencyPaths(bom).path(row["bom-ref"])["status"] == "unknown" for row in bom["components"])


def test_conflicting_descriptions_and_file_targets_do_not_create_roots():
    doc = _doc(_pkg(APP, "app", None), _pkg(CHILD), documentDescribes=[APP],
               files=[{"SPDXID": OTHER, "fileName": SECRET}],
               relationships=[_rel(APP, "DEPENDS_ON", CHILD), _rel(DOCUMENT, "DESCRIBES", OTHER)])
    bom = _read(doc)
    assert not _edges(bom) and "sbom_root_unknown" in bom["depreach"]["reasons"]


def test_containment_and_external_documents_never_authorize_edges():
    foreign = "DocumentRef-private:SPDXRef-child"
    doc = _doc(_pkg(APP, "app", None), _pkg(CHILD), _pkg(foreign, "other", "pkg:pypi/other@1"),
               documentDescribes=[APP],
               externalDocumentRefs=[{"externalDocumentId": "DocumentRef-private",
                                      "spdxDocument": f"https://example.invalid/{SECRET}"}],
               relationships=[_rel(APP, "CONTAINS", CHILD), _rel(CHILD, "CONTAINED_BY", APP),
                              _rel(APP, "DEPENDS_ON", foreign), _rel(foreign, "DEPENDS_ON", CHILD),
                              _rel(APP, "BUILD_DEPENDENCY_OF", CHILD), _rel(CHILD, "DEPENDS_ON", CHILD)])
    bom = _read(doc)
    assert _purls(bom) == ["pkg:npm/demo@1.2.3"]
    assert not _edges(bom)
    assert {"spdx_relationship_unmodeled", "spdx_external_reference", "missing_dependency",
            "sbom_dependency_source_unknown", "self_dependency",
            "sbom_dependency_graph_incomplete"} <= set(bom["depreach"]["reasons"])


def test_unmodeled_intermediate_cannot_be_bypassed_and_missing_ids_remain_unlinked():
    anonymous = _pkg(None)
    del anonymous["SPDXID"]
    doc = _doc(_pkg(APP, "app", None), _pkg(PARENT, "wrapper", "pkg:npm/wrapper"),
               _pkg(CHILD), anonymous, documentDescribes=[APP],
               relationships=[_rel(APP, "DEPENDS_ON", PARENT), _rel(PARENT, "DEPENDS_ON", CHILD)])
    bom = _read(doc)
    assert _purls(bom) == ["pkg:npm/demo@1.2.3"] * 2 and not _edges(bom)
    assert {"unmodeled_dependency", "sbom_dependency_source_unknown", "sbom_component_identity_unmodeled",
            "sbom_component_ref_missing"} <= set(bom["depreach"]["reasons"])


@pytest.mark.parametrize("name,locator,version,expected", [
    ("pypi:My_Pkg", "pkg:pypi/my-pkg@1.0", "1.0", "pkg:pypi/my-pkg@1.0"),
    ("com.example:module", "pkg:maven/com.example/module@1.2.0", "1.2.0", "pkg:maven/com.example/module@1.2.0"),
    ("npm:@org/pkg", "pkg:npm/@org/pkg@1.0.0", "1.0.0", "pkg:npm/%40org/pkg@1.0.0"),
    ("go:example.org/mod", "pkg:golang/example.org/mod@v1.2.3", "1.2.3", "pkg:golang/example.org/mod@v1.2.3"),
    ("example.org/mod", "pkg:golang/example.org/mod@1.2.3", "v1.2.3", "pkg:golang/example.org/mod@1.2.3"),
    ("rubygems:example", "pkg:gem/example@1.0", "1.0", "pkg:gem/example@1.0"),
    ("cargo:example", "pkg:cargo/example@1.0.0", "1.0.0", "pkg:cargo/example@1.0.0"),
    ("vendor/example", "pkg:composer/vendor/example@1.0", "1.0", "pkg:composer/vendor/example@1.0"),
    ("nuget:DEMO", "pkg:nuget/Demo@1.0", "1.0", "pkg:nuget/Demo@1.0"),
])
def test_only_corroborated_package_coordinates_are_exported(name, locator, version, expected):
    row = _pkg(CHILD, name, locator, versionInfo=version, properties={"token": SECRET},
               filesAnalyzed=True, description=SECRET)
    row["externalRefs"] += [_ref(locator), {"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                                           "referenceLocator": SECRET}]
    assert _purls(_read(_doc(row))) == [expected]


@pytest.mark.parametrize("locator", [
    None, "", "pkg:npm/demo", "pkg:npm/demo@1.x", "pkg:npm/demo@1.2",
    "pkg:npm/demo@^1.0.0", "pkg:npm/unscoped/demo@1.2.3", "pkg:pypi/owner/demo@1.2.3",
    "pkg:npm/demo@1.2.3?token=private-token", "pkg:npm/demo@1.2.3?arch=private-token",
    "pkg:npm/demo@1.2.3#private-token", "pkg:npm/demo@1.2.3/../other", "pkg:generic/demo@1.2.3",
    "pkg:github/project/demo@1.2.3", "pkg:maven/demo@1.2.3", "pkg:npm/demo%2fother@1.2.3",
    "pkg:npm/other@1.2.3", "pkg:npm/demo@1.2.4", "https://private-token@example.invalid",
])
def test_invalid_or_inconsistent_purl_does_not_suppress_valid_neighbors(locator):
    bom = _read(_doc(_pkg(CHILD, locator=locator, versionInfo="1.2.3"), _pkg(OTHER)))
    assert _purls(bom) == ["pkg:npm/demo@1.2.3"]
    assert "sbom_component_identity_unmodeled" in bom["depreach"]["reasons"]


@pytest.mark.parametrize("locator", [
    "pkg:nuget/demo@1..3", "pkg:gem/demo@1.-", "pkg:nuget/demo@1.2.3:private-token",
    "pkg:golang/example.org/demo@v1", "pkg:maven/example/demo@1.+",
])
def test_invalid_version_in_a_described_package_is_not_silently_discarded(locator):
    bom = _read(_doc(_pkg(APP, locator=locator), documentDescribes=[APP]))
    assert not _purls(bom)
    assert "sbom_component_identity_unmodeled" in bom["depreach"]["reasons"]


@pytest.mark.parametrize("refs", [
    [_ref("pkg:npm/demo@1.2.3"), _ref("pkg:npm/demo@1.2.4")],
    [_ref("pkg:npm/demo@1.2.3"), _ref("pkg:pypi/demo@1.2.3")],
    [{**_ref("pkg:npm/demo@1.2.3"), "referenceCategory": "OTHER"}],
    [{**_ref("pkg:npm/demo@1.2.3"), "referenceType": "npm"}],
    [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl"}], None, {}, [None],
])
def test_conflicting_or_untrusted_external_refs_never_guess(refs):
    doc = _doc(_pkg(CHILD, externalRefs=refs))
    assert not _purls(_read(doc))


@pytest.mark.parametrize("doc", [
    _doc(_pkg(APP), _pkg(APP)), _doc(_pkg(DOCUMENT)), _doc(_pkg(CHILD), files=[{"SPDXID": CHILD}]),
    _doc(_pkg(CHILD), snippets=[{"SPDXID": CHILD}]), _doc(spdxVersion="SPDX-3.0"),
    _doc(spdxVersion="SPDX-2.1"), _doc(relationships={}), _doc(relationships=[None]),
    {"sbom": _doc(), "packages": []}, {"sbom": _doc(bomFormat="CycloneDX")}, {"sbom": []}, {},
])
def test_malformed_documents_and_ambiguous_ids_fail_with_fixed_diagnostics(doc):
    with pytest.raises(ValueError) as error:
        _read(doc)
    assert SECRET not in str(error.value) and "SPDXRef" not in str(error.value)


def test_limits_cover_relationships_packages_and_refs(monkeypatch):
    monkeypatch.setattr(spdx, "_MAX_PACKAGES", 1)
    with pytest.raises(ValueError):
        _read(_doc(_pkg(CHILD), _pkg(OTHER)))
    monkeypatch.setattr(spdx, "_MAX_RELATIONSHIPS", 0)
    with pytest.raises(ValueError):
        _read(_doc(_pkg(CHILD), relationships=[_rel(APP, "DEPENDS_ON", CHILD)]))
    monkeypatch.setattr(spdx, "_MAX_REFS", 0)
    assert not _purls(_read(_doc(_pkg(CHILD))))
