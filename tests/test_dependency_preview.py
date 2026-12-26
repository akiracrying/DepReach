"""Review one finding across npm installations, without relying on stored path labels."""
import hashlib
import json

import pytest

from scripts import ci, ci_explain, ci_setup
from tests.test_ci_explain import read, write, snapshot
from tests.test_ci_profile import _file, _python
from tests.test_ci_risk import _project
from tests.test_ci_setup import ACTION, GH, IMAGE
from tests.test_component_setup import _preview, repo
from tests.test_mixed_setup import _MOD, _POM
from tests.test_watch_event_cli import _records, offline


def _scan(tmp_path, nested=True):
    app = tmp_path / "source"
    _project(app, nested=nested)
    db = write(tmp_path / "advisories.json", _records(fix=True))
    output = tmp_path / "scan"
    assert ci.main([str(app), "--advisories", str(db), "--offline", "--fail-on", "any", "-o", str(output)]) == 1
    return output


def _args(root):
    return [str(root), "--scope", "dependencies", "--provider", "openai", "--model", "offline-preview",
            "--output", str(root.parent / "review.json"), "--html", str(root.parent / "review.html")]


@pytest.mark.parametrize("nested", [False, True])
def test_distinguish_two_npm_locations_from_two_parents_of_one_instance(tmp_path, nested):
    root = _scan(tmp_path, nested)
    original = snapshot(root)
    assert ci_explain.main([*_args(root), "--dry-run"]) == 0
    assert snapshot(root) == original
    report = read(tmp_path / "review.json")
    assert report["scan_exit_code"] == 1 and report["status"] == "preview"
    entry, = report["entries"]
    assert entry["project_index"] == entry["finding_index"] == 1
    paths, signals, limits = entry["evidence"]
    assert paths["value"] == {"instances": 1 + nested, "direct": 1, "transitive": int(nested), "unknown": 0,
                              "max_depth": 1 + nested, "alternate_parents": not nested}
    assert signals["value"] == {"fix_hints": 1, "inventory_complete": True, "lookup_complete": True}
    assert limits["value"] == {"runtime_verified": False, "fix_verified": False}
    for secret in ("node_modules", "pkg:npm", "demo", "wrapper", "private-advisory", "1.0.0", "package-lock"):
        assert secret not in json.dumps(report)
        assert secret not in (tmp_path / "review.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("change", ["order", "omit", "invent", "location", "parent", "version", "unknown",
                                    "tree", "source", "alternate", "bool", "depth", "declaration", "kind", "sbom"])
def test_rehashed_path_inconsistent_with_cyclonedx_stops_before_the_model(tmp_path, monkeypatch, change):
    root = _scan(tmp_path)
    summary = read(root / "summary.json")
    rows = read(root / "findings.json")
    routes = rows[0]["installation_paths"]
    step = routes[1]["steps"][-1]
    if change == "order":
        routes.reverse()
    elif change == "omit":
        del routes[1]
    elif change == "invent":
        rows[0]["dependency_paths"] = []
    elif change == "location":
        step["to"] = routes[0]["steps"][0]["to"]
    elif change == "parent":
        step["from"] = ""
    elif change == "version":
        step["version"] = "1.2.3"
    elif change == "unknown":
        routes[1].update(status="unknown", steps=[], reasons=["no_locked_path_from_root"])
    elif change == "tree":
        routes[1]["tree_complete"] = False
    elif change == "source":
        routes[0]["input_sha256"] = "0" * 64
    elif change == "alternate":
        step["alternate_parents"] = [""]
    elif change == "bool":
        step["omitted_parent_count"] = False
    elif change == "depth":
        del routes[1]["steps"][0]
    elif change == "declaration":
        step["declared_name"] = "secret://example"
    elif change == "kind":
        step["kind"] = "arbitrary"
    else:
        file = root / "project-0001/sbom.json"
        bom = read(file)
        for edge in bom["dependencies"]:
            if edge["ref"] == "npm-instance:root":
                edge["dependsOn"].append(routes[1]["component_ref"])
                edge["dependsOn"].sort()
        write(file, bom)
        summary["projects"][0]["sbom_sha256"] = hashlib.sha256(file.read_bytes()).hexdigest()
    write(root / "project-0001/findings.json", rows)
    file = write(root / "findings.json", rows)
    summary["findings_sha256"] = hashlib.sha256(file.read_bytes()).hexdigest()
    write(root / "summary.json", summary)
    monkeypatch.setattr(ci_explain, "_ask", lambda *_: pytest.fail("unexpected provider request"))
    assert ci_explain.main(_args(root)) == 4
    assert not (tmp_path / "review.json").exists() and not (tmp_path / "review.html").exists()


@pytest.mark.parametrize("drafts", [True, False])
def test_init_dependency_preview_is_confined_to_read_only_actions(repo, capsys, drafts):
    _file(repo, "search/pom.xml", _POM)
    _file(repo, "export/go.mod", _MOD)
    if drafts:
        _python(repo / "api")
    options = [".", *GH, "--autopilot", "--ai-preview", "--fail-on-supply-chain"]
    original, _ = _preview(repo, capsys, options)
    workflow, _ = _preview(repo, capsys, [*options, "--ai-scope", "dependencies"])
    assert workflow[1] == original[1]
    seen = 0
    for first, second in zip(original, workflow):
        for key, job in second["jobs"].items():
            for initial, step in zip(first["jobs"][key]["steps"], job["steps"]):
                if step.get("uses") != ACTION or step.get("with", {}).get("ai-mode") != "preview":
                    continue
                params = step["with"]
                if "github-token" in params:
                    assert "ai-scope" not in params
                else:
                    assert "ai-key" not in params and params.pop("ai-scope") == "dependencies"
                    initial["with"].pop("ai-scope", None)
                    seen += 1
    assert seen == 4 and workflow == original


@pytest.mark.parametrize("extra", [[], ["--ai-preview", "--draft-image", IMAGE],
                                   ["--ai-preview", "--watch", "new_advisory"],
                                   ["--ai-preview", "--node-draft"]])
def test_dependency_review_requires_a_read_only_preview_job(repo, extra):
    before = snapshot(repo)
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([".", *GH, *extra, "--ai-scope", "dependencies", "--write"])
    assert exc.value.code == 2 and snapshot(repo) == before
