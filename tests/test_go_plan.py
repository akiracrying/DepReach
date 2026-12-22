"""Review only module-version hints and recorded import edges, with no Go toolchain."""
import copy
import json

import pytest

from scripts import remediation
from scripts.mitigations import open_risks


_MODULE = "pkg:golang/example.org/leaf"
_LEAF = _MODULE + "@v1.2.3"
_BRIDGE = "pkg:golang/example.org/bridge@v0.2.0"
_ROOT = "depreach:root"
_CODEC = "go-import:example.org/leaf/codec"
_PUBLIC = "go-import:example.org/leaf/public"
_API = "go-import:example.org/bridge/api"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The plan must not request metadata, run tools or execute code")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo",
                      "subprocess.Popen", "os.system"):
        monkeypatch.setattr(operation, forbidden)


def _finding(purl=_LEAF, *hints, source="osv", advisory="TEST-GO-1", **fields):
    return {"purl": purl, "source": source, "cve": advisory, source + "_fix_versions": list(hints), **fields}


def _action(*findings):
    before = copy.deepcopy(findings)
    plan = remediation.build_plan(list(findings))
    assert findings == before
    assert plan["schema_version"] == 1 and plan["mode"] == "dry_run"
    assert plan["scope"] == "reported_findings_only"
    result, = plan["actions"]
    assert result["verification"] == "not_run"
    assert not {"pin_preview", "pin_preview_unavailable", "command", "target_purl"} & result.keys()
    return result


@pytest.mark.parametrize("module,installed,hint,expected", [
    ("example.org/leaf", "v1.0.0", "1.0.2", "v1.0.2"),
    ("example.org/leaf", "v1.2.9", "v1.2.10", "v1.2.10"),
    ("example.org/leaf", "v0.9.9", "0.10.0", "v0.10.0"),
    ("example.org/leaf/v2", "v2.0.0", "2.0.1", "v2.0.1"),
    ("github.com/Team/Mixed/v11", "v11.2.0", "v11.3.1", "v11.3.1"),
    ("gopkg.in/owner/demo.v3", "v3.0.0", "3.1.0", "v3.1.0"),
    ("gopkg.in/demo.v1", "v1.0.0", "1.0.1", "v1.0.1"),
])
def test_stable_release_in_the_same_module_major(module, installed, hint, expected):
    prefix = "pkg:golang/" + module
    purl = prefix + "@" + installed
    assert remediation.version_hint(purl, prefix, hint) == expected
    action = _action(_finding(purl, hint, expected, installed_version=installed))
    assert action["status"] == "review_candidate" and action["candidate_version"] == expected
    assert action["advisories"] == [{"id": "TEST-GO-1", "osv_fix_versions": [expected]}]
    assert all(term in action["next_action"] for term in
               ("build list", "go.mod", "go.sum", "trusted build", "tests", "re-export", "rescan"))
    assert "go get" not in action["next_action"] and action["instances"] == []


@pytest.mark.parametrize("hint", [
    "v1.2.3", "1.2.3", "v1.2.2", "v0.9.0", "v2.0.0", "V1.3.0", "vv1.3.0", "1.3",
    "1.3.0.1", "v01.3.0", "1.03.0", "1.3.00", "1.3.0-beta.1", "1.3.0+build",
    "v1.3.0-0.20250101020304-abcdef123456", "1.3.0+incompatible", "1.3.0\n", " 1.3.0",
    "latest", ">=1.2.4", "https://private.invalid/", "1.2.4 && command", "v1.2." + "4" * 100,
    "", None, 2, {}, [], True,
])
def test_unsupported_or_non_newer_hint_never_becomes_a_suggested_version(hint):
    assert remediation.version_hint(_LEAF, _MODULE, hint) is None
    action = _action(_finding(_LEAF, hint))
    assert action["status"] == "no_version_evidence" and action["candidate_version"] is None
    assert action["advisories"][0]["osv_fix_versions"] == []


@pytest.mark.parametrize("prefix", [
    _LEAF, _MODULE + "?type=custom", _MODULE + "#sub", _MODULE + "-other", "pkg:golang/other.org/leaf",
    "pkg:golang/example.org/Leaf", "pkg:pypi/leaf", "pkg:golang/leaf", "example.org/leaf", None,
])
def test_prefix_is_bound_to_the_complete_case_sensitive_module_path(prefix):
    assert remediation.version_hint(_LEAF, prefix, "1.3.0") is None


@pytest.mark.parametrize("purl,target", [
    ("pkg:golang/leaf@v1.2.3", "v1.2.4"), ("pkg:golang/local/leaf@v1.2.3", "v1.2.4"),
    ("pkg:golang/ex_ample.org/leaf@v1.2.3", "v1.2.4"),
    ("pkg:golang/example.org/x/../leaf@v1.2.3", "v1.2.4"),
    ("pkg:golang/example.org/leaf/v1@v1.2.3", "v1.2.4"),
    ("pkg:golang/example.org/leaf/v3@v2.2.3", "v2.2.4"),
    ("pkg:golang/example.org/leaf/v02@v2.2.3", "v2.2.4"),
    ("pkg:golang/gopkg.in/leaf@v1.2.3", "v1.2.4"),
    ("pkg:golang/gopkg.in/leaf.v2@v1.2.3", "v1.2.4"),
    ("pkg:golang/example.org/demo/v99@v99.1.0", "v99.99.9"),
    ("pkg:golang/example.org/demo/v88@v88.0.0", "88.88.8"),
    (_MODULE + "@v2.0.0", "v2.1.0"), (_MODULE + "@v2.0.0%2Bincompatible", "v2.1.0"),
    (_MODULE + "@v0.9.0", "v1.0.0"), (_MODULE + "@v1.0.0-rc.1", "1.2.4"),
    (_MODULE + "@v1.2.3-0.20250101020304-abcdef123456", "1.2.4"),
    (_MODULE + "@v1.02.3", "v1.2.4"), (_MODULE + "@1.2.3", "1.2.4"),
    (_MODULE + "@v1.2", "1.2.4"), (_LEAF + "?arch=amd64", "1.2.4"), (_LEAF + "#sub", "1.2.4"),
])
def test_unsupported_version_or_namespace_keeps_the_go_finding_without_action(purl, target):
    action = _action(_finding(purl, target, manifest="app.cdx.json", component_refs=["sbom-node"]))
    assert action["purl"] == purl and action["status"] == "no_version_evidence"
    assert action["candidate_version"] is None
    assert action["instances"] == [{"component_ref": "sbom-node", "relationship": "unknown"}]


@pytest.mark.parametrize("target", ["1.2.4", "v1.2.4"])
def test_raw_sbom_versions_can_block_a_candidate_without_rewriting_purl_identities(target):
    target_purl = _MODULE + "@" + target
    rows = [_finding(_LEAF, "v1.2.4"), _finding(target_purl, advisory="TEST-GO-2")]
    plan = remediation.build_plan(rows)
    actions = {a["purl"]: a for a in plan["actions"]}
    assert set(actions) == {_LEAF, target_purl}
    assert actions[_LEAF]["status"] == "candidate_has_findings" and actions[_LEAF]["candidate_version"] is None
    assert actions[target_purl]["status"] == "no_version_evidence"


def test_osv_and_vdb_normalize_evidence_without_creating_a_release_check():
    rows = [_finding(_LEAF, "v1.2.4"), _finding(_LEAF, "1.2.4", source="vdb", advisory="TEST-GO-2")]
    plan = remediation.build_plan(rows, requirements=b"leaf==1.2.3")
    assert plan["candidate_source"] == "mixed_hints"
    action, = plan["actions"]
    assert action["advisories"] == [{"id": "TEST-GO-1", "osv_fix_versions": ["v1.2.4"]},
                                    {"id": "TEST-GO-2", "vdb_fix_versions": ["v1.2.4"]}]
    assert action["candidate_version"] == "v1.2.4" and "pin_preview" not in action
    assert all(r["candidate_version"] == "v1.2.4" and r["status"] == "open" for r in open_risks(rows, plan))
    rows[-1]["vdb_fix_versions"] = ["v1.2.5"]
    assert _action(*rows)["status"] == "conflicting_versions"
    rows[-1]["vdb_fix_versions"] = ["2.0.0"]
    assert _action(*rows)["status"] == "no_version_evidence"


def _path(*links):
    steps = []
    previous = _ROOT
    for ref, purl in links:
        steps.append({"from": previous, "to": ref, "purl": purl, "alternate_parents": []})
        previous = ref
    return {"component_ref": previous, "status": "resolved", "steps": steps}


def _paths(*paths, manifest="subdir/go-deps.json"):
    finding = _finding(_LEAF, "1.2.4", manifest=manifest, dependency_paths=list(paths),
                       component_refs=sorted({path["component_ref"] for path in paths}))
    return {i["component_ref"]: i for i in _action(finding)["instances"]}


def test_package_steps_retain_real_instances_and_distinguish_module_from_import_depth():
    direct = _path((_PUBLIC, _LEAF))
    same = _path((_PUBLIC, _LEAF), (_CODEC, _LEAF))
    transitive = _path((_API, _BRIDGE), ("go-import:example.org/bridge/internal", _BRIDGE),
                       ("go-import:example.org/leaf/client", _LEAF))
    transitive["steps"][1]["alternate_parents"] = ["go-import:example.org/bridge/another"]
    instances = _paths(direct, same, transitive)
    assert len(instances) == 3
    for ref in (_PUBLIC, _CODEC):
        assert instances[ref] == {"component_ref": ref, "relationship": "direct", "root_dependency": _LEAF,
                                  "review_other_parents": False, "declaration_group": "imports", "partial": True}
    linked = instances[transitive["component_ref"]]
    assert linked["root_dependency"] == _BRIDGE and linked["relationship"] == "transitive"
    assert linked["review_other_parents"] and linked["partial"]


def test_go_mod_keeps_the_minimum_version_context_and_no_parent_guess_for_indirect_requirements():
    ref = "depreach:gomod:1"
    direct = _path((ref, _LEAF))
    unattached = {"component_ref": "depreach:gomod:2", "status": "unknown", "steps": []}
    items = _paths(direct, unattached, manifest="go.mod")
    assert items[ref] == {"component_ref": ref, "relationship": "direct", "root_dependency": _LEAF,
                          "review_other_parents": False, "declaration_group": "require", "partial": True}
    assert items["depreach:gomod:2"] == {"component_ref": "depreach:gomod:2", "relationship": "unknown"}


@pytest.mark.parametrize("invalid", [
    "root", "path", "foreign", "component", "target", "install", "cycle", "version", "ambiguous",
    "unknown", "truncated", "depth", "empty", "wrong_manifest",
])
def test_disconnected_or_untrusted_path_abstains_without_hiding_the_advisory(invalid):
    path = _path((_API, _BRIDGE), (_CODEC, _LEAF))
    paths = [path]
    first, last = path["steps"]
    manifest = "go-deps.json"
    if invalid == "root":
        first["from"] = "elsewhere"
    elif invalid == "path":
        last["from"] = "unrelated"
    elif invalid == "foreign":
        first["purl"] = "pkg:npm/demo@1.2.3"
    elif invalid == "component":
        first["to"] = last["from"] = "go-import:example.org/another/api"
    elif invalid == "target":
        last["to"] = _PUBLIC
    elif invalid == "install":
        last["purl"] = _MODULE + "@v1.3.0"
    elif invalid == "cycle":
        first["to"] = last["from"] = _CODEC
        first["purl"] = _LEAF
    elif invalid == "version":
        first["to"] = last["from"] = _PUBLIC
        first["purl"] = _MODULE + "@v1.2.2"
    elif invalid == "ambiguous":
        paths.append(_path((_CODEC, _LEAF)))
    elif invalid == "unknown":
        path.update(status="unknown")
    elif invalid == "truncated":
        path.update(truncated=True)
    elif invalid == "depth":
        path["steps"] *= 40
    elif invalid == "empty":
        path["steps"] = []
    else:
        manifest = "app.cdx.json"
    assert _paths(*paths, manifest=manifest) == {_CODEC: {"component_ref": _CODEC, "relationship": "unknown"}}


def test_cli_preview_only_writes_a_candidate_to_stdout(tmp_path, capsys):
    report = tmp_path / "findings.json"
    source = json.dumps([_finding(_LEAF, "1.2.4")]).encode()
    report.write_bytes(source)
    assert remediation.main(["-i", str(report), "--dry-run"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["actions"][0]["candidate_version"] == "v1.2.4"
    assert report.read_bytes() == source and list(tmp_path.iterdir()) == [report]
