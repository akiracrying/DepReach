"""Replay GitHub Actions release approvals using only authored declarations."""
from hashlib import sha256
import json

import pytest

from scripts import actions_inventory as actions


_COMMIT = "abcd" * 10
_OTHER = "0123" * 10
_REPO = "example/tool"
_PURL = "pkg:github/example/tool@1.2.3"
_RELEASE = {"repository": _REPO, "commit": _COMMIT, "version": "1.2.3"}
_WORKFLOW = f"""name: PrivateLabel
on: push
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: Example/Tool@{_COMMIT.upper()} # v8.4.0
      - uses: example/tool/Actions/Build@{_COMMIT}
      - uses: example/tool@1.2.3
      - uses: example/tool@{_OTHER}
      - uses: example/fork@{_COMMIT}
      - uses: ./privateDirectory
      - uses: docker://privateImage:latest
      - uses: privateExpression
      - run: privateScript
  reuse:
    uses: example/tool/.github/workflows/Build.yml@{_COMMIT}
""".encode()


def _catalog(*rows):
    return json.dumps({"schema": 1, "releases": rows}).encode()


def _project(raw=_WORKFLOW, *, catalog=_catalog(_RELEASE), action=False):
    releases = actions.approval(catalog) if catalog else {}
    receipt = sha256(catalog).hexdigest() if catalog else None
    bom = actions.project(raw, action=action, releases=releases, approval_sha256=receipt)
    info = bom.pop("depreach")
    assert info["input_sha256"] == sha256(raw).hexdigest() and info["evidence"] == "declaration"
    assert info["include_dev"] is True and info["installed_tree_verified"] is info["source_artifacts_verified"] is False
    project = dict(manifest="action.yaml" if action else ".github/workflows/ci.yml",
                   provider=info["provider"], input_sha256=info["input_sha256"], manifest_sha256=None,
                   actions_inventory=info["actions_inventory"], inventory_reasons=info["reasons"],
                   packages=sorted({c["purl"] for c in bom["components"]}), instances=len(bom["components"]),
                   completeness=info["completeness"], update="not_requested")
    actions.validate_saved(project, bom)
    return project, bom


def test_project_tracks_occurrences_and_omits_mutable_ref_values():
    project, bom = _project()
    saved = project["actions_inventory"]
    assert project["provider"] == "github-actions" and project["completeness"] == "partial"
    assert project["packages"] == [_PURL] and project["instances"] == 3
    assert saved["approval_sha256"] == sha256(_catalog(_RELEASE)).hexdigest()
    assert saved["counts"] == dict(approved=3, unapproved=2, mutable=1, local=1, docker=1, unsupported=1)
    assert project["inventory_reasons"] == sorted(
        "github_actions_" + reason for reason in
        ["execution_unverified", "mutable", "unapproved", "local", "docker", "unsupported"])
    refs = saved["references"]
    assert [r["version"] for r in refs] == ["1.2.3", "1.2.3", *([None] * 6), "1.2.3"]
    expected = [(7, "step", ""), (8, "step", "Actions/Build"), (17, "workflow", ".github/workflows/Build.yml")]
    assert [(r["line"], r["kind"], r["subpath"]) for r in refs if r["version"]] == expected
    assert refs[2]["state"] == "mutable" and refs[2]["commit"] is None
    assert refs[3]["commit"] == _OTHER and refs[4]["repository"] == "example/fork"
    ids = []
    for component, (line, kind, path) in zip(bom["components"], expected, strict=True):
        assert component["purl"] == _PURL and component["group"] == "example" and component["name"] == "tool"
        ids.append(component["bom-ref"])
        assert {p["name"]: p["value"] for p in component["properties"]} == {
            "depreach:commit": _COMMIT, "depreach:line": str(line), "depreach:kind": kind, "depreach:subpath": path}
    assert ids == [f"depreach:github-actions:{i}" for i in range(1, 4)]
    assert bom["dependencies"] == [{"ref": "depreach:root", "dependsOn": ids}]
    encoded = json.dumps([project, bom]).lower()
    assert "private" not in encoded and "8.4.0" not in encoded


def test_composite_two_releases_on_the_same_line_are_distinct():
    raw = (f"runs: {{using: composite, steps: [{{uses: 'Example/Tool@{_COMMIT}'}}, "
           f"{{uses: 'Example/Tool@{_OTHER}'}}]}}").encode()
    catalog = _catalog(_RELEASE, dict(_RELEASE, commit=_OTHER, version="1.2.4"))
    project, bom = _project(raw, catalog=catalog, action=True)
    project["manifest"] = ".github/actions/check/action.yml"
    actions.validate_saved(project, bom)
    refs = project["actions_inventory"]["references"]
    assert [(r["line"], r["kind"], r["version"]) for r in refs] == [
        (1, "composite", "1.2.3"), (1, "composite", "1.2.4")]
    assert project["packages"] == [_PURL, "pkg:github/example/tool@1.2.4"]


@pytest.mark.parametrize("catalog", [None, _catalog(dict(_RELEASE, repository="other/tool"))])
def test_unapproved_pins_have_no_public_versions_or_edges(catalog):
    project, bom = _project(catalog=catalog)
    assert not bom["components"] and not bom["dependencies"] and not project["packages"]
    assert project["completeness"] == "unknown" and "no_versioned_components" in project["inventory_reasons"]
    assert project["actions_inventory"]["counts"]["unapproved"] == 5
    assert all(r["version"] is None for r in project["actions_inventory"]["references"])


def test_empty_action_does_not_infer_execution_or_dependencies():
    project, bom = _project(b"runs: {using: node24, main: private.js}", action=True)
    assert not project["actions_inventory"]["references"] and not bom["components"]
    assert project["inventory_reasons"] == ["github_actions_execution_unverified", "no_versioned_components"]


def test_one_commit_can_have_different_releases_in_separate_repositories():
    second = dict(_RELEASE, repository="example/fork", version="999999999.0.0")
    assert actions.approval(_catalog(_RELEASE, second)) == {
        (_REPO, _COMMIT): "1.2.3", ("example/fork", _COMMIT): "999999999.0.0"}


@pytest.mark.parametrize("raw", [
    b"", b"[", b"[]", b"\xff", b"[" * 5000 + b"]" * 5000, b'{"schema":NaN,"releases":[]}',
    _catalog(), _catalog(None), _catalog({}), _catalog(dict(_RELEASE, extra=True)),
    _catalog(_RELEASE).replace(b'"schema": 1', b'"schema": true'),
    _catalog(_RELEASE).replace(b'"schema": 1', b'"schema": 1.0'),
    _catalog(_RELEASE).replace(b'"schema": 1', b'"schema": 1, "schema": 1'),
    _catalog(_RELEASE).replace(b'"version":', b'"version":"0.0.1","version":'),
    _catalog(_RELEASE, _RELEASE), _catalog(_RELEASE, dict(_RELEASE, version="2.0.0")),
    _catalog(_RELEASE, dict(_RELEASE, commit=_OTHER)),
], ids=lambda raw: sha256(raw).hexdigest()[:10])
def test_invalid_approval_documents(raw):
    with pytest.raises(ValueError):
        actions.approval(raw)


def test_approval_size_and_count_limits():
    rows = [dict(_RELEASE, version=f"1.0.{i}", commit=f"{i:040x}") for i in range(1, 10_002)]
    assert len(actions.approval(_catalog(*rows[:-1]))) == 10_000
    with pytest.raises(ValueError):
        actions.approval(_catalog(*rows))
    with pytest.raises(ValueError):
        actions.approval(_catalog(_RELEASE).ljust((4 << 20) + 1))


@pytest.mark.parametrize("change", [
    *[dict(repository=value) for value in (None, {}, "Example/Tool", "example/tool.git", "x/y/z", "/tool", "x/..")],
    *[dict(commit=value) for value in (True, [], _COMMIT.upper(), "0" * 40, _COMMIT[:-1], "g" * 40)],
    *[dict(version=value) for value in (1, {}, "1", "v1.2.3", "1.2.3+1", "0.1.2-rc", "1.2.03", "1.2.3\n",
                                        "1.2.３", "1.1000000000.1")],
])
def test_approval_only_accepts_canonical_public_releases(change):
    with pytest.raises(ValueError):
        actions.approval(_catalog(dict(_RELEASE, **change)))


@pytest.mark.parametrize("path,value", [
    ("manifest", "action.yml"), ("manifest", "notes.yml"), ("manifest", "../action.yml"),
    ("manifest_sha256", "0" * 64), ("input_sha256", "a" * 64), ("provider", "github"), ("instances", 3.0),
    ("packages", []), ("completeness", "complete"), ("inventory_reasons", []), ("update", "applied"),
    ("actions_inventory.approval_sha256", None), ("actions_inventory.approval_sha256", "f" * 64),
    ("actions_inventory.selection_sha256", "a" * 64), ("actions_inventory.format", "other"),
    ("actions_inventory.counts.local", True), ("actions_inventory.counts.approved", 2),
    ("actions_inventory.counts.unapproved", 2.0), ("actions_inventory.references", []),
    ("bom.version", True), ("bom.components.0.bom-ref", "other"), ("bom.components.0.group", "fork"),
    ("bom.components.0.properties.0.value", _OTHER), ("bom.components.0.properties.1.value", 7),
    ("bom.components.0.purl", "pkg:github/example/tool@1.2.4"), ("bom.metadata.component.name", "untrusted"),
    ("bom.dependencies.0.dependsOn", ["depreach:github-actions:1"]), ("bom.dependencies", []),
])
def test_saved_inventory_rejects_changes(path, value):
    project, bom = _project()
    fields = path.split(".")
    obj = bom if fields[0] == "bom" else project
    for part in fields[int(obj is bom):-1]:
        obj = obj[int(part)] if type(obj) is list else obj[part]
    obj[fields[-1]] = value
    with pytest.raises(ValueError):
        actions.validate_saved(project, bom)


@pytest.mark.parametrize("index,change", [
    (0, {"kind": "composite"}), (0, {"line": True}), (0, {"line": 0}), (0, {"line": 1 << 21}),
    (1, {"line": 5}), (1, {"version": None}), (1, {"version": "2.0.0"}), (1, {"subpath": "../remote"}),
    (2, {"commit": _COMMIT}), (2, {"version": "1.2.3"}), (2, {"state": "approved"}),
    (3, {"version": "1.2.3"}), (3, {"commit": "f" * 40}), (4, {"repository": []}),
    (5, {"subpath": "local"}), (6, {"kind": "workflow"}), (7, {"repository": _REPO}),
    (8, {"subpath": "invalid.yml"}), (8, {"extra": True}),
])
def test_recheck_covers_withheld_references_too(index, change):
    project, bom = _project()
    project["actions_inventory"]["references"][index].update(change)
    with pytest.raises(ValueError):
        actions.validate_saved(project, bom)
