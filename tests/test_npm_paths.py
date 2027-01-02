import json

import pytest

from scripts import composition_analysis, npm_paths
from scripts.npm_inventory import main, npm_sbom, read_npm_inventory
from scripts.npm_paths import InstallationPaths, instance_ref


def inventory(tmp_path, root, entries, **selection):
    package = {"name": "fixture", "version": "1.0.0", **root}
    lock = {"lockfileVersion": 3, "packages": {"": package, **entries}}
    (tmp_path / "package.json").write_text(json.dumps(package), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    return read_npm_inventory(tmp_path, **selection)


def paths_for(tree, *locations, purl="pkg:npm/leaf@1.0.0"):
    finding = {"purl": purl, "component_refs": [instance_ref(loc) for loc in locations]}
    return InstallationPaths(tree).for_finding(finding)


def test_scan_retains_each_instance_of_a_version_and_keeps_versions_separate(tmp_path, monkeypatch):
    tree = inventory(tmp_path, {"dependencies": {"a": "^1", "b": "^1", "c": "^1"}}, {
        "node_modules/a": {"version": "1.0.0", "dependencies": {"leaf": "^1"}},
        "node_modules/b": {"version": "1.0.0", "dependencies": {"leaf": "^1"}},
        "node_modules/c": {"version": "1.0.0", "dependencies": {"leaf": "^2"}},
        "node_modules/a/node_modules/leaf": {"version": "1.0.0"},
        "node_modules/b/node_modules/leaf": {"version": "1.0.0"},
        "node_modules/leaf": {"version": "2.0.0"},
    })
    queries = []

    def search(purl, **kwargs):
        queries.append(purl)
        if purl.startswith("pkg:npm/leaf@"):
            return [{"cve_id": "CVE-TEST", "source_data": {}}]
        return []

    monkeypatch.setattr(composition_analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(composition_analysis, "search_by_any", search)
    output = tmp_path / "scan"
    assert main(["--input", str(tmp_path), "--output", str(output), "--scan"]) == 3
    assert queries.count("pkg:npm/leaf@1.0.0") == 1
    findings = json.loads((output / "vulnerabilities.json").read_text(encoding="utf-8"))
    assert len(findings) == 2
    by_version = {item["installed_version"]: item["installation_paths"] for item in findings}
    assert [row["steps"][0]["name"] for row in by_version["1.0.0"]] == ["a", "b"]
    assert [row["steps"][0]["name"] for row in by_version["2.0.0"]] == ["c"]
    for finding in findings:
        rows = finding["installation_paths"]
        assert [row["component_ref"] for row in rows] == finding["component_refs"]
        for row in rows:
            assert row["input_sha256"] == tree["input_sha256"]
            assert row["scope"] == "npm_lockfile"
            assert row["status"] == "resolved"
            assert row["steps"][0]["from"] == ""
            assert row["steps"][1]["from"] == row["steps"][0]["to"]
            assert instance_ref(row["steps"][-1]["to"]) == row["component_ref"]
            assert row["steps"][-1]["purl"] == finding["purl"]
        assert finding["reachability"]["status"] == "unsupported"
        assert finding["reachability"]["is_reachable"] is None
        assert finding["reachability"]["paths"] == []


def test_diamond_and_cycle_are_deterministic_without_unrooted_parents(tmp_path):
    tree = inventory(tmp_path, {"dependencies": {"b": "1", "a": "1"}}, {
        "node_modules/a": {"version": "1.0.0", "dependencies": {"leaf": "1"}},
        "node_modules/b": {"version": "1.0.0", "dependencies": {"leaf": "1"}},
        "node_modules/leaf": {"version": "1.0.0", "dependencies": {"a": "1"}},
        "node_modules/orphan": {"version": "1.0.0", "dependencies": {"leaf": "1"}},
    })
    path, = paths_for(tree, "node_modules/leaf")
    tree["edges"].reverse()
    tree["instances"].reverse()
    assert paths_for(tree, "node_modules/leaf") == [path]
    assert [step["name"] for step in path["steps"]] == ["a", "leaf"]
    assert path["alternate_parents"] == ["node_modules/b"]
    assert not path["truncated"]
    assert path["tree_complete"]


def test_bfs_prefers_direct_declaration_over_deeper_path(tmp_path):
    tree = inventory(tmp_path, {"dependencies": {"a": "1", "leaf": "1"}}, {
        "node_modules/a": {"version": "1.0.0", "dependencies": {"leaf": "1"}},
        "node_modules/leaf": {"version": "1.0.0"},
    })
    path, = paths_for(tree, "node_modules/leaf")
    assert [step["name"] for step in path["steps"]] == ["leaf"]
    assert path["alternate_parents"] == ["node_modules/a"]


def test_workspace_alias_peer_and_missing_optional_are_scoped_to_the_link(tmp_path):
    tree = inventory(tmp_path, {"dependencies": {"work": "file:packages/work"}}, {
        "node_modules/work": {"link": True, "resolved": "packages/work"},
        "packages/work": {"name": "work", "version": "1.0.0",
                          "peerDependencies": {"alias": "npm:leaf@1"},
                          "optionalDependencies": {"absent": "1"}},
        "packages/work/node_modules/alias": {"name": "leaf", "version": "1.0.0"},
    })
    path, = paths_for(tree, "packages/work/node_modules/alias")
    assert path["tree_complete"]
    assert path["steps"][0]["to"] == "node_modules/work"
    step = path["steps"][1]
    assert step["from"] == "node_modules/work"
    assert step["kind"] == "peerDependencies" and not step["optional"]
    assert step["declared_name"] == "alias" and step["name"] == "leaf"
    assert path["alternate_parents"] == []


def test_workspace_location_is_escaped_in_html_and_separate_from_sarif_flows(tmp_path, monkeypatch):
    workspace = "packages/<one>&two"
    location = f"{workspace}/node_modules/leaf"
    inventory(tmp_path, {"dependencies": {"work": f"file:{workspace}"}}, {
        "node_modules/work": {"link": True, "resolved": workspace},
        workspace: {"name": "work", "version": "1.0.0", "dependencies": {"leaf": "1"}},
        location: {"version": "1.0.0"},
    })
    finding = {"purl": "pkg:npm/leaf@1.0.0", "package": "leaf", "installed_version": "1.0.0",
               "cve": "CVE-TEST", "component_refs": [instance_ref(location)]}
    monkeypatch.setattr(composition_analysis, "check_vulnerabilities_from_sbom", lambda *_: [finding])
    output = tmp_path / "scan"
    assert main(["--input", str(tmp_path), "--output", str(output), "--scan"]) == 3
    report, = json.loads((output / "vulnerabilities.json").read_text(encoding="utf-8"))
    sarif = json.loads((output / "vulnerabilities.sarif").read_text(encoding="utf-8"))
    result, = sarif["runs"][0]["results"]
    assert "codeFlows" not in result
    assert result["properties"]["isReachable"] is None
    assert result["properties"]["installation_paths"] == report["installation_paths"]
    assert report["installation_paths"][0]["steps"][-1]["to"] == location
    html = (output / "report.html").read_text(encoding="utf-8")
    assert "packages/&lt;one&gt;&amp;two/node_modules/leaf" in html
    assert location not in html


def test_missing_required_instance_preserves_known_route_and_environment_scope(tmp_path):
    tree = inventory(tmp_path, {"dependencies": {"absent": "1"}, "devDependencies": {"tool": "1"},
                               "optionalDependencies": {"leaf": "https://private.example/download"}}, {
        "node_modules/tool": {"version": "1.0.0", "dev": True},
        "node_modules/leaf": {"version": "1.0.0", "optional": True},
    }, omit_dev=True)
    known, skipped = paths_for(tree, "node_modules/tool", "node_modules/leaf")
    assert known["status"] == "resolved" and not known["tree_complete"]
    assert known["reasons"] == ["incomplete_lock_tree"]
    assert known["steps"][0]["optional"]
    assert known["steps"][0]["kind"] == "optionalDependencies"
    assert "private.example" not in json.dumps(known)
    assert skipped["status"] == "unknown" and not skipped["steps"]
    assert skipped["reasons"] == ["instance_omitted"]


def test_no_root_or_mismatched_component_never_invents_a_path(tmp_path):
    tree = inventory(tmp_path, {}, {"node_modules/leaf": {"version": "1.0.0"}})
    orphan, missing = paths_for(tree, "node_modules/leaf", "node_modules/missing")
    stale, = paths_for(tree, "node_modules/leaf", purl="pkg:npm/leaf@2.0.0")
    assert orphan["reasons"] == ["no_locked_path_from_root"]
    assert missing["reasons"] == ["unknown_component_ref"]
    assert stale["reasons"] == ["component_purl_mismatch"]
    assert all(row["status"] == "unknown" and not row["steps"] for row in [orphan, missing, stale])
    assert paths_for(tree) == []


def test_unversioned_intermediate_does_not_create_an_exact_path(tmp_path):
    tree = inventory(tmp_path, {"dependencies": {"a": "1"}}, {
        "node_modules/a": {"dependencies": {"leaf": "1"}},
        "node_modules/leaf": {"version": "1.0.0"},
    })
    path, = paths_for(tree, "node_modules/leaf")
    assert path["status"] == "unknown" and not path["steps"]
    assert path["reasons"] == ["intermediate_package_identity_missing"]
    assert path["identity_gap"] == {"from": "", "to": "node_modules/a"}
    from scripts.html_report import _installation_paths_html
    other = dict(path, component_ref="another", reasons=["no_locked_path_from_root"])
    html = _installation_paths_html({"installation_paths": [path, other], "application": {"kind": "parent_call"}})
    assert html.count("project root -&gt; node_modules/a") == 1
    assert "Check root dependency declarations" in html and "Runtime calls are evaluated separately" in html


def test_workspace_named_root_is_distinct_from_the_application(tmp_path):
    tree = inventory(tmp_path, {}, {"root": {"name": "leaf", "version": "1.0.0"}})
    sbom = npm_sbom(tree)
    assert sbom["components"][0]["bom-ref"] != sbom["metadata"]["component"]["bom-ref"]
    assert paths_for(tree, "root")[0]["status"] == "unknown"


@pytest.mark.parametrize("limit,reason", [
    ("MAX_PATH_DEPTH", "path_depth_limit"), ("MAX_PATH_TEXT", "path_text_limit"),
])
def test_oversized_path_is_explicitly_unknown_without_a_partial_chain(tmp_path, monkeypatch, limit, reason):
    tree = inventory(tmp_path, {"dependencies": {"a": "1"}}, {
        "node_modules/a": {"version": "1.0.0", "dependencies": {"leaf": "1"}},
        "node_modules/leaf": {"version": "1.0.0"},
    })
    monkeypatch.setattr(npm_paths, limit, 1)
    path, = paths_for(tree, "node_modules/leaf")
    assert path["status"] == "unknown" and path["truncated"]
    assert not path["steps"] and path["reasons"] == [reason]


def test_alternate_parent_budget_is_visible_on_shared_intermediate_step(tmp_path, monkeypatch):
    tree = inventory(tmp_path, {"dependencies": {"a": "1", "b": "1", "c": "1"}}, {
        **{f"node_modules/{name}": {"version": "1.0.0", "dependencies": {"shared": "1"}}
           for name in "abc"},
        "node_modules/shared": {"version": "1.0.0", "dependencies": {"leaf": "1"}},
        "node_modules/leaf": {"version": "1.0.0"},
    })
    monkeypatch.setattr(npm_paths, "MAX_ALTERNATE_PARENTS", 1)
    path, = paths_for(tree, "node_modules/leaf")
    assert path["status"] == "resolved" and path["truncated"]
    assert path["reasons"] == ["alternate_parent_limit"]
    assert path["steps"][1]["alternate_parents"] == ["node_modules/b"]
    assert path["steps"][1]["omitted_parent_count"] == 1


@pytest.mark.parametrize("name, expected", [
    ("@up/lib", "@demo/alias \u2192 @up/lib@1"),
    ("@demo/alias", "@demo/alias@1"),
    (None, "@demo/alias \u2192 Unknown upstream@1"),
    (" ", "@demo/alias \u2192 Unknown upstream@1"),
])
def test_alias_label_preserves_location_and_identity(name, expected):
    from scripts.html_report import _installation_paths_html
    step = dict(declared_name="@demo/alias", version="1", kind="dependencies", to="node_modules/@demo/alias")
    if name is not None:
        step["name"] = name
    finding = {"purl": "pkg:npm/%40up/lib@1", "installation_paths": [
        {"component_ref": "copy-1", "steps": [step]}]}
    before = json.dumps(finding)
    page = _installation_paths_html(finding)
    assert f"<b>{expected}</b>" in page and "node_modules/@demo/alias" in page and "copy-1" in page
    assert json.dumps(finding) == before
