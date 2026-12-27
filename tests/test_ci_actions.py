"""GitHub Actions inventory uses declarations, never jobs or tags as release proof."""
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, discovery, polyglot, watch
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline
from tests.test_shadow_candidates import _rewrite
from tests.test_watch import rewrite_bom


pytestmark = pytest.mark.usefixtures("offline")
_SHA = "e" * 40
_PURL = "pkg:github/example/tool@1.2.3"
_MANIFEST = ".github/workflows/build.yml"
_RELEASE = {"repository": "example/tool", "commit": _SHA, "version": "1.2.3"}
_WORKFLOW = f"""on: push
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: Example/Tool/setup@{_SHA.upper()} # v9.9.9
        with:
          secret: privateMarker
      - run: echo privateMarker
      - uses: example/tool/publish@{_SHA}
      - uses: example/tool@release/privateMarker
      - uses: private/wrapper@{'a' * 40}
      - uses: ./privateMarker
      - uses: docker://privateMarker:latest
      - uses: example/tool@invalid privateMarker
"""
_COMPOSITE = f"""name: Helper
description: My helper
runs:
  using: composite
  steps:
    - uses: Example/Tool@{_SHA}
"""
_JOB = f"""on: workflow_dispatch
jobs:
  release:
    uses: Example/Tool/.github/workflows/publish.yaml@{_SHA}
    secrets: inherit
"""


def _file(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _prepare(root, *, workflow=_WORKFLOW, approved=True, name=_MANIFEST):
    source = root / "repo"
    _file(source / name, workflow)
    selection = write(root / "selection.json", {"schema": 1, "releases": [_RELEASE]})
    db = write(root / "osv.json", [
        dict(record("GitHub Actions", "Example/Tool", "v1.2.3"), id="TEST-Action"),
        dict(record("GitHub Actions", "example/other", "1.2.3"), id="TEST-Name"),
        dict(record("GitHub Actions", "other/tool", "1.2.3"), id="TEST-Owner"),
        dict(record("GitHub Actions", "example/tool", "9.9.9"), id="TEST-Comment"),
        dict(record("npm", "example/tool", "1.2.3"), id="TEST-Ecosystem")])
    return [str(source), "--github-actions", "--offline", "--advisories", str(db),
            *(["--actions-releases", str(selection)] if approved else []),
            "--fail-on", "any", "-o", str(root / "out")]


def _outputs(argv, exit_code=1):
    assert ci.main(argv) == exit_code
    out = Path(argv[-1])
    summary = read(out / "summary.json")
    assert summary["exit_code"] == exit_code and summary["coverage"] == "partial" and not summary["errors"]
    watch._load(out)
    return out, summary, read(out / "findings.json")


def test_approved_action_occurrences(tmp_path, monkeypatch):
    argv = _prepare(tmp_path)
    root = Path(argv[0])
    _file(root / "requirements.txt", "unrelated==1.0")
    assert discovery.discover(root) == ([root / "requirements.txt"], [])
    calls = []
    actual = ci.Advisories.lookup

    def lookup(self, purl):
        calls.append(purl)
        return actual(self, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", lookup)
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: pytest.fail("unexpected execution"))
    out, summary, rows = _outputs(argv)
    project, = summary["projects"]
    assert project["provider"] == "github-actions" and project["manifest"] == _MANIFEST
    assert project["packages"] == calls == [_PURL]
    assert project["instances"] == 2 and project["versions_checked"] == 1
    assert project["actions_inventory"]["counts"] == {
        "approved": 2, "unapproved": 1, "mutable": 1, "local": 1, "docker": 1, "unsupported": 1}
    row, = rows
    assert row["installed_version"] == "1.2.3" and row["purl"] == _PURL and row["cve"] == "TEST-Action"
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    paths = row["dependency_paths"]
    assert [p["component_ref"] for p in paths] == ["depreach:github-actions:1", "depreach:github-actions:2"]
    for path, number, name in zip(paths, [6, 10], ["setup", "publish"]):
        assert path["status"] == "resolved" and [s["purl"] for s in path["steps"]] == [_PURL]
        assert path["github_action"] == dict(line=number, commit=_SHA, kind="step", subpath=name)
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["dependency_paths"] == paths
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == _MANIFEST and location["region"]["startLine"] == 6
    assert [s["physicalLocation"]["region"]["startLine"] for s in result["locations"]] == [6, 10]
    assert dependency_explain.packets(out, 1)[1]
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "GitHub Actions" in page and "Line 6" in page and "Line 10" in page and _SHA in page
    assert "1 mutable" in (out / "summary.md").read_text(encoding="utf-8")
    assert all(b"privateMarker" not in p.read_bytes() for p in out.rglob("*") if p.is_file())


def test_tag_does_not_authorize_lookup(tmp_path, monkeypatch):
    argv = _prepare(tmp_path, workflow=_JOB.replace(_SHA, "v1.2.3"))
    monkeypatch.setattr(ci.Advisories, "lookup", lambda *a: pytest.fail("mutable ref reached OSV"))
    out, summary, rows = _outputs(argv, 3)
    project, = summary["projects"]
    assert not rows and not project["packages"] and project["versions_checked"] == 0
    assert not read(out / "project-0001/sbom.json")["components"]
    ref, = project["actions_inventory"]["references"]
    assert ref["state"] == "mutable" and ref["version"] is None and ref["commit"] is None


def test_reference_inventory_without_a_database_or_mapping(tmp_path, monkeypatch):
    argv = _prepare(tmp_path, approved=False)
    monkeypatch.setattr(ci, "Advisories", lambda *a, **k: pytest.fail("database loaded"))
    out, summary, rows = _outputs(argv[:3] + argv[5:], 3)
    assert not rows and summary["advisories"] == {"source": "osv", "mode": "disabled"}
    evidence = summary["projects"][0]["actions_inventory"]
    assert evidence["counts"]["unapproved"] == 3 and evidence["approval_sha256"] is None
    assert evidence["references"][0]["commit"] == _SHA
    assert "--actions-releases" in (out / "index.html").read_text(encoding="utf-8")
    assert dependency_explain.packets(out, 2) == (3, [], {})


def test_repository_budget_explains_why_to_use_a_clean_checkout(tmp_path, monkeypatch):
    argv = _prepare(tmp_path)
    monkeypatch.setattr(discovery, "MAX_FILES", 1)
    monkeypatch.setattr(ci, "MAX_FILES", 1)
    assert ci.main(argv) == 4
    out = Path(argv[-1])
    assert read(out / "summary.json")["errors"] == [
        {"stage": "github_actions", "kind": "RepositoryEntryLimit", "limit": 1}]
    for path in ("index.html", "summary.md"):
        assert "Scan a clean checkout" in (out / path).read_text(encoding="utf-8")


def test_separate_workflow_and_composite_files_survive_two_rechecks(tmp_path):
    argv = _prepare(tmp_path, workflow=_JOB, name=".github/workflows/action.yaml")
    root = Path(argv[0])
    for name in ("action.yml", "local/sub/action.yaml"):
        _file(root / name, _COMPOSITE)
    for name in ("outside.yml", ".github/workflows/sub/nested.yml", "node_modules/private/action.yml"):
        _file(root / name, "not a workflow")
    previous, base, rows = _outputs(argv)
    assert len(rows) == 3
    assert [r["dependency_paths"][0]["github_action"]["kind"] for r in rows] == ["workflow", "composite", "composite"]
    assert rows[0]["dependency_paths"][0]["github_action"]["subpath"] == ".github/workflows/publish.yaml"
    _file(root / "action.yml", "changed after the scan")
    for step in range(2):
        output = tmp_path / str(step)
        assert watch.main([str(previous), *argv[2:5], "-o", str(output)]) == 0
        assert read(output / "findings.json") == rows
        current = read(output / "summary.json")
        assert current["github_actions"] == base["github_actions"]
        for original, project in zip(base["projects"], current["projects"]):
            assert project["actions_inventory"] == original["actions_inventory"]
        watch._load(output)
        previous = output


@pytest.mark.parametrize("change", ["mixed", "exec", "duplicate", "mismatch", "inside", "unknown", "large"])
def test_invalid_input_never_reaches_a_provider(tmp_path, monkeypatch, change):
    argv = _prepare(tmp_path)
    src, mapping = Path(argv[0]), tmp_path / "selection.json"
    if change == "mixed":
        _file(src / "another/action.yml", _JOB)
    elif change == "exec":
        _file(src / _MANIFEST, "!!python/object/apply:privateMarker [0]")
    elif change == "duplicate":
        write(mapping, {"schema": 1, "releases": [_RELEASE, _RELEASE]})
    elif change == "mismatch":
        write(mapping, {"schema": 1, "releases": [_RELEASE, dict(_RELEASE, commit="9" * 40)]})
    elif change == "inside":
        argv[6] = str(write(src / "selection.json", read(mapping)))
    elif change == "unknown":
        _file(src / _MANIFEST, "jobs: []")
    else:
        _file(src / "action.yml", "#" * (1 + (1 << 20)))
    monkeypatch.setattr(ci, "Advisories", lambda *a, **k: pytest.fail("provider loaded"))
    assert ci.main(argv) == 4
    out = Path(argv[-1])
    assert not (out / "findings.json").exists()
    assert read(out / "summary.json")["errors"][0]["stage"] == "github_actions"


@pytest.mark.parametrize("options", [["--apply"], ["--omit-dev"], ["--actions-releases", "other"],
                                     ["--target-os", "linux"], ["--base-root", "other"], ["--allow-npm"]])
def test_review_does_not_enable_general_scan_or_updates(tmp_path, options):
    with pytest.raises(SystemExit) as exc:
        ci.main(_prepare(tmp_path) + options)
    assert exc.value.code == 2


@pytest.mark.parametrize("change", ["workflow", "new", "approval"])
def test_changed_selection_does_not_publish_findings(tmp_path, monkeypatch, change):
    argv = _prepare(tmp_path)
    lookup = ci.Advisories.lookup

    def mutate(self, purl):
        if change == "new":
            _file(Path(argv[0]) / "action.yml", _COMPOSITE)
        else:
            path = Path(argv[0]) / _MANIFEST if change == "workflow" else Path(argv[6])
            path.write_bytes(path.read_bytes() + b"\n")
        return lookup(self, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", mutate)
    assert ci.main(argv) == 4
    out = Path(argv[-1])
    assert not list(out.rglob("findings.json"))
    assert not read(out / "summary.json")["projects"]


@pytest.mark.parametrize("change", ["manifest", "provider", "sha", "kind", "line", "path", "version", "counts",
                                     "approval", "missing", "receipt", "bom", "edge", "evidence", "advisory"])
def test_recheck_refuses_impossible_action_evidence(tmp_path, monkeypatch, change):
    argv = _prepare(tmp_path)
    out, summary, rows = _outputs(argv)
    project, = summary["projects"]
    inventory = project["actions_inventory"]
    first = inventory["references"][0]
    if change in {"bom", "edge"}:
        def edit(bom):
            if change == "edge":
                bom["dependencies"][0]["dependsOn"].pop()
            else:
                bom["components"][0]["properties"][0]["value"] = "b" * 40

        rewrite_bom(out, edit)
    elif change in {"evidence", "advisory"}:
        if change == "advisory":
            rows[0]["source_records"][0]["versions"] = ["9.9.9"]
        else:
            rows[0]["dependency_paths"][0]["github_action"]["line"] = 42
        _rewrite(out, rows)
    else:
        if change == "manifest":
            project["manifest"] = ".github/workflows/other.yaml"
        elif change == "provider":
            project["provider"] = "cyclonedx"
        elif change == "sha":
            first["commit"] = "0" * 40
        elif change == "kind":
            first["kind"] = "workflow"
        elif change == "line":
            first["line"] = False
        elif change == "path":
            first["subpath"] = "other"
        elif change == "version":
            first["version"] = "9.9.9"
        elif change == "counts":
            inventory["counts"]["approved"] = 0
        elif change == "approval":
            inventory["approval_sha256"] = None
        elif change == "missing":
            inventory["references"].pop()
        else:
            summary.pop("github_actions")
        write(out / "summary.json", summary)
    monkeypatch.setattr(watch, "Advisories", lambda *a, **k: pytest.fail("provider loaded"))
    assert watch.main([str(out), *argv[2:5], "-o", str(tmp_path / "fresh")]) == 4


def test_other_inventory_cannot_assert_a_github_release():
    assert polyglot._cdx_package({"name": "tool", "version": "1.2.3", "purl": _PURL}) is None


@pytest.mark.parametrize("change", ["mode", "sha256", "withdrawn", "call", "tree", "version", "ranges", "julia"])
def test_scoped_report_cannot_hide_lookup_gaps_or_claim_calls(tmp_path, change):
    out, summary, rows = _outputs(_prepare(tmp_path))
    provider = summary["advisories"]
    if change in {"mode", "sha256", "withdrawn", "julia"}:
        if change == "withdrawn":
            provider["withdrawn"] = provider["records"]
        elif change == "julia":
            summary["projects"][0]["julia_calls"] = {}
        else:
            provider.pop(change)
        write(out / "summary.json", summary)
    else:
        row, = rows
        if change == "call":
            row["julia_call_evidence"] = {"status": "reachable"}
        elif change == "tree":
            row["installation_paths"] = row["dependency_paths"]
        elif change == "version":
            row["source_records"][0]["versions"].append("v1")
        else:
            row["source_records"][0]["ranges"].append({"type": "GIT", "events": [{"introduced": "0"}]})
        _rewrite(out, rows)
    with pytest.raises(ValueError):
        watch._load(out)


@pytest.mark.parametrize("version,reason", [("v1", "osv_invalid_version"), ("2.0.0", "osv_server_disagreement"),
                                            ("1.2.3", None)])
def test_mocked_network_sends_only_one_approved_coordinate(tmp_path, monkeypatch, version, reason):
    from scripts import ci_data
    from tests.test_actions_osv import QUERY, _advisory

    requests = []

    def fetch(url, payload):
        assert url == "https://api.osv.dev/v1/query"
        requests.append(payload)
        return {"vulns": [_advisory(versions=[version])]}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    argv = _prepare(tmp_path)
    argv[2:5] = ["--source", "osv"]
    out, summary, rows = _outputs(argv)
    assert requests == [QUERY] and len(rows) == 1
    assert summary["projects"][0]["lookup_issues"] == ([reason] if reason else [])
    assert dependency_explain.packets(out, 1)[1]
