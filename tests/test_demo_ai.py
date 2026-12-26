"""The optional demo replays a read-only scan and never asks a model for an opinion."""
import json
from pathlib import Path
import re

import pytest

from scripts import ai_review, ci_explain, demo
from tests.test_ci import read
from tests.test_ci_explain import snapshot
from tests.test_demo_extended import _Links
from tests.test_fleet import offline


_JSON = "dependency-review.json"
_HTML = "dependency-review.html"
_TOKEN = "private-ambient-credential"


def _forbidden(*args, **kwargs):
    pytest.fail("The offline demo cannot request a review or run a target project")


@pytest.fixture(autouse=True)
def isolated(monkeypatch, offline):
    monkeypatch.setattr(ci_explain, "_ask", _forbidden)
    monkeypatch.setattr("scripts.isolated_tests.run_checks", _forbidden)
    monkeypatch.setattr("requests.Session.post", _forbidden)
    monkeypatch.setattr("os.system", _forbidden)
    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.setenv(variable, _TOKEN)


def _links(root):
    parser = _Links()
    parser.feed((root / "index.html").read_text(encoding="utf-8"))
    for link in parser.links:
        target = (root / link).resolve()
        assert target.is_relative_to(root.resolve()) and target.is_file()
    return set(parser.links)


def _ordinary(root):
    before, after = (read(root / stage / "summary.json") for stage in ("before", "after"))
    assert before["findings"] == 3 and before["applied"] == ["api/requirements.txt", "web/package-lock.json"]
    assert after["findings"] == 1 and not after["applied"]
    assert read(root / "after/findings.json")[0]["cve"] == "EXAMPLE-GO"
    event, = read(root / "watch/watch.json")["events"]
    assert event["kind"] == "new_advisory" and event["cve"] == "EXAMPLE-LATER"


def test_preview_needs_extended_before_creating_the_destination(tmp_path, capsys, monkeypatch):
    folder = tmp_path / "not-created"
    monkeypatch.setattr(demo.ci, "main", _forbidden)
    with pytest.raises(SystemExit) as exc:
        demo.main(["--ai-preview", "--output", str(folder)])
    assert exc.value.code == 2 and "--extended" in capsys.readouterr().err
    assert not folder.exists()


@pytest.mark.parametrize("extended", [False, True])
def test_existing_modes_do_not_request_or_link_a_review(tmp_path, monkeypatch, extended):
    monkeypatch.setattr(ci_explain, "main", _forbidden)
    folder = tmp_path / "ordinary"
    flags = ["--extended"] if extended else []
    assert demo.main([*flags, "--output", str(folder)]) == 0
    _ordinary(folder)
    assert not {_JSON, _HTML, "original"} & {path.name for path in folder.iterdir()}
    if extended:
        links = _links(folder)
        assert not {_JSON, _HTML, "original/index.html"} & links
        assert {"fleet/index.html", "before/index.html", "after/index.html"} <= links
    else:
        assert not (folder / "index.html").exists()


def _anonymous(root, text):
    for value in (root.name, _TOKEN, "demo-client", "demo-leaf", "demo-charts", "demo-export",
                  "example.org", "EXAMPLE-", "pkg:", "node_modules", "npm-instance:", "registry.npmjs.org",
                  "requirements.txt", "package-lock.json", "go.mod", "project-000", "Synthetic demonstration only",
                  "file://", "https://", "1.0.0", "1.0.1", "2.0.0", "2.1.0"):
        assert value not in text
    assert not re.search(r"[0-9a-f]{40,}", text, re.I)


def test_preview_explains_original_paths_without_identifiers_updates_or_model_calls(tmp_path, monkeypatch, capsys):
    root = tmp_path / "private-demo destination"
    original = root / "original"
    explain = ci_explain.main
    saved = []

    def record(args):
        assert Path(args[0]) == original and "--dry-run" in args
        assert args[args.index("--scope") + 1] == "dependencies"
        saved.append(snapshot(original))
        return explain(args)

    monkeypatch.setattr(ci_explain, "main", record)
    assert demo.main(["--extended", "--ai-preview", "--output", str(root)]) == 0
    stdout, stderr = capsys.readouterr()
    assert _TOKEN not in stdout + stderr
    _ordinary(root)
    assert {_JSON, _HTML, "original/index.html", "before/index.html", "fleet/index.html"} <= _links(root)
    assert saved == [snapshot(original)]
    summary = read(original / "summary.json")
    assert summary["status"] == "observed" and summary["exit_code"] == 0 and summary["coverage"] == "partial"
    assert not summary["applied"] and not summary["policy"]["triggered"] and "delivery" not in summary
    assert summary["findings"] == summary["projects_scanned"] == 3
    assert all(project["update"] == "not_requested" for project in summary["projects"])
    findings = read(original / "findings.json")
    assert findings == read(root / "before/findings.json")
    assert all(row["reachability"]["is_reachable"] is None for row in findings)
    report = read(root / _JSON)
    page = (root / _HTML).read_text(encoding="utf-8")
    _anonymous(root, json.dumps(report))
    _anonymous(root, page)
    assert "Dependency paths" in page and "No requests were sent." in page and "<script" not in page.lower()
    assert report["status"] == "preview" and report["dry_run"] is True and not report["omitted"]
    assert report["provider"] == "openai" and report["model"] == "offline-preview"
    assert report["scope"] == "dependencies" and report["scan_exit_code"] == 0
    assert report["scan_unchanged"] is True and report["includes_code"] is False and report["advisory_only"] is True
    assert len(report["entries"]) == 3
    counts = {}
    for number, (project, entry) in enumerate(zip(summary["projects"], report["entries"]), 1):
        assert entry["project_index"] == number and entry["finding_index"] == 1
        assert entry["status"] == "preview" and "opinion" not in entry
        assert f"Project {number} · Finding 1" in page
        risk, = read(original / project["artifacts"] / "open-risks.json")
        assert risk["status"] == "open" and risk["purl"] == findings[number - 1]["purl"]
        body = entry["body"]
        assert body["store"] is False
        assert json.loads(body["input"]) == {
            "scope": "dependency_paths_only", "includes_code": False, "evidence": entry["evidence"]}
        paths, signals, limits = entry["evidence"]
        assert [paths["kind"], signals["kind"], limits["kind"]] == [
            "dependency_paths", "remediation_signals", "dependency_limits"]
        assert limits["value"] == {"runtime_verified": False, "fix_verified": False}
        counts[project["provider"]] = paths["value"]
    assert counts["npm"] == {"instances": 2, "direct": 0, "transitive": 2, "unknown": 0,
                             "max_depth": 2, "alternate_parents": False}
    assert counts["pinned_requirements"]["unknown"] == 1 and counts["gomod"]["direct"] == 1


def test_preview_error_does_not_publish_a_successful_overview(tmp_path, monkeypatch):
    root = tmp_path / "incomplete"
    calls = []

    def failed(args):
        calls.append(Path(args[0]))
        return 4

    monkeypatch.setattr(ci_explain, "main", failed)
    assert demo.main(["--extended", "--ai-preview", "--output", str(root)]) == 4
    assert calls == [root / "original"] and not (root / "index.html").exists()
    assert not (root / _HTML).exists() and not (root / _JSON).exists()
    assert not (root / "before").exists()
    assert (root / "example/api/requirements.txt").read_bytes() == b"demo-client==1.0.0\n"


def test_overview_rejects_a_preview_that_lost_one_transitive_copy(tmp_path, monkeypatch):
    root = tmp_path / "inconsistent"
    explain = ci_explain.main

    def inconsistent(args):
        assert explain(args) == 0
        review = read(root / _JSON)
        paths = review["entries"][1]["evidence"][0]["value"]
        assert paths["transitive"] == paths["instances"] == 2
        paths.update(transitive=1, instances=1)
        (root / _JSON).write_text(json.dumps(review), encoding="utf-8")
        return 0

    monkeypatch.setattr(ci_explain, "main", inconsistent)
    assert demo.main(["--extended", "--ai-preview", "--output", str(root)]) == 4
    assert (root / _JSON).is_file() and not (root / "index.html").exists()
