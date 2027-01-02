"""Synthetic npm report controls with no package execution."""
import hashlib

import pytest

from scripts import ci, npm_finding_review as npm
from tests.test_ci import advisory, read, write
from tests.test_ci_risk import _installed, _project
from tests.test_fleet import offline
from tests.test_ci_node_evidence import project

pytestmark = pytest.mark.usefixtures("offline")


def _scan(root, *, version="1.1.0", floors=("1.2.0", "1.3.0"), edit=None, options=()):
    checkout = root / "checkout"
    _project(checkout, nested=True)
    path = checkout / "package-lock.json"
    lock = read(path)
    lock["packages"]["node_modules/wrapper/node_modules/demo"] = _installed("demo", version)
    if edit:
        edit(lock["packages"])
    write(path, lock)
    records = [dict(advisory("npm", fix=f), id=f"TEST-{i}", aliases=[f"CVE-2099-{1000+i}"])
               for i, f in enumerate(floors, 1)]
    db = write(root / "db.json", records)
    out = root / "report"
    assert ci.main([str(checkout), "--offline", "--advisories", str(db), "--fail-on", "never", "-o", str(out), *options]) == 0
    return out, hashlib.sha256((out / "summary.json").read_bytes()).hexdigest()


@pytest.mark.parametrize("version,floors,expected", [
    ("1.1.0", ("1.2.0", "1.3.0"), ["conflicting_versions"] * 2),
    ("1.1.0", ("1.3.0", "1.3.0"), ["review_candidate"] * 2),
    ("1.0.0", ("1.2.0", "1.3.0"), ["conflicting_versions"]),
    ("1.1.0", ("1.1.0", "1.3.0"), ["conflicting_versions", "review_candidate"]),
])
def test_planner(tmp_path, version, floors, expected):
    out, _ = _scan(tmp_path, version=version, floors=floors)
    plan = read(out / "project-0001/plan.json")
    assert [a["status"] for a in plan["actions"]] == expected


@pytest.mark.parametrize("file", [None, "pin", "summary.json", "findings.json", "project-0001/sbom.json",
                                  "project-0001/open-risks.json", "project-0001/findings.json", "project-0001/plan.json"])
def test_binding(tmp_path, file):
    out, pin = _scan(tmp_path)
    if file == "pin":
        pin = "f" * 64
    elif file:
        (out / file).write_bytes(b"[]")
    before = {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}
    result = npm.review(out, pin)
    assert result["status"] == ("unknown" if file else "verified")
    assert bool(result["gaps"]) == bool(file)
    assert before == {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}


@pytest.mark.parametrize("version", ["1.0.0", "1.1.0"])
def test_group_counts(tmp_path, version):
    result = npm.review(*_scan(tmp_path, version=version))
    assert result["affected_copies"] == result["published_ids"] == 2
    direct, nested = result["items"]
    assert direct["role"] == "direct" and nested["role"] == "transitive"
    assert nested["installation"] == "node_modules/wrapper/node_modules/demo" and nested["version"] == version
    assert direct["advisories"] == nested["advisories"] == ["TEST-1", "TEST-2"]


def test_shared_copy(tmp_path):
    result = npm.review(*_scan(tmp_path, edit=lambda p: p.pop("node_modules/wrapper/node_modules/demo")))
    item, = result["items"]
    assert item["role"] == "both"


@pytest.mark.parametrize("version,conflict", [("1.0.0", True), ("1.1.0", False)])
def test_separate_decisions(tmp_path, version, conflict):
    floors = ("1.2.0", "1.3.0") if conflict else ("1.3.0", "1.3.0")
    item = npm.review(*_scan(tmp_path, version=version, floors=floors))["items"][0]
    assert item["installed_version_count"] == (1 if conflict else 2)
    assert item["planner"] == ("conflicting_versions" if conflict else "review_candidate")
    assert [a["suggested"] for a in item["advice"]] == [[v] for v in floors]
    assert item["candidate"] == (None if conflict else "1.3.0")


def test_nearest_roots(tmp_path):
    result = npm.review(*_scan(tmp_path))
    direct, nested = result["items"]
    assert direct["parents"] == []
    assert nested["parents"] == [{"installation": "node_modules/wrapper", "hops": 1}]
    assert nested["paths_complete"]
    a, b = "npm-instance:node_modules/a", "npm-instance:node_modules/b"
    parents, complete = npm._parents({a, b}, {a: ["mid"], b: ["leaf"], "mid": ["leaf", a]}, {"leaf"})
    assert complete and len(parents["leaf"]) == 2
    assert {p["hops"] for p in parents["leaf"]} == {1, 2}


def test_nested_only(tmp_path):
    def edit(packages):
        packages["node_modules/demo"] = _installed("demo", "1.3.0")

    report = npm.review(*_scan(tmp_path, edit=edit))
    assert report["affected_copies"] == 1
    result = npm.parent_review(report, 1, "node_modules/wrapper")
    assert result["status"] == "review" and result["items"][0]["role"] == "transitive"
    assert not result["update_authorized"] and "candidate" not in result
    assert npm.parent_review(report, 1, "node_modules/demo")["status"] == "unknown"
    assert npm.parent_review(report, 2, "node_modules/wrapper")["status"] == "unknown"


def test_reviewed_call(project):
    from tests.test_ci_node_evidence import run

    for enabled in (False, True):
        _, out = run(project, name=str(enabled), evidence=enabled)
        report = npm.review(out, hashlib.sha256((out / "summary.json").read_bytes()).hexdigest())
        item, = report["items"]
        assert item["advice"][0]["call"] == ("reviewed_static_path" if enabled else "unsupported")
        assert report["call_review"].startswith("depreach ci app --offline")
        assert not report["runtime_proven"] and "privateSourceValue" not in str(report)


def test_cli(tmp_path, capsys):
    import json

    out, pin = _scan(tmp_path)
    capsys.readouterr()
    args = [str(out), "--summary-sha256", pin]
    assert npm.main(args + ["--json"]) == 0
    assert "items" not in json.loads(capsys.readouterr().out)
    assert npm.main(args + ["--installation", "secret"]) == 2
    assert "secret" not in capsys.readouterr().out
    assert npm.main(args + ["--project", "1", "--parent", "node_modules/wrapper"]) == 0
    text = capsys.readouterr().out
    assert "conflicting_versions" in text and "TEST-2" in text and "1.3.0" in text
    assert npm.main(args + ["--project", "1", "--installation", "node_modules/demo", "--json"]) == 0
    item, = json.loads(capsys.readouterr().out)["items"]
    assert item["role"] == "direct"
    assert npm.main(args[:-1] + ["0" * 64]) == 4


def test_uncertainty(tmp_path):
    def edit(packages):
        packages["node_modules/demo"].update(os=["linux"], engines={"npm": "^10"}, version="2.0.0")

    result = npm.review(*_scan(tmp_path, edit=edit))
    notes = " ".join(result["inventory_notes"])
    assert "OS" in notes and "engine" in notes and "range" in notes
    assert result["advisory_lookup_issues"] == 0 and not result["items"][0]["paths_complete"]
    project = dict(inventory_reasons=[], completeness="complete", lookup_issues=["sensitive-detail"])
    assert npm._uncertainty([(project,)]) == {"inventory_notes": [], "advisory_lookup_issues": 1}


_MATRIX_V1 = {
    "aliases": (2, 2, "transitive", True, "conflicting"),
    "repeat": (2, 2, "transitive", True, "conflicting"),
    "missing_edge": (2, 2, "transitive", False, "conflicting"),
    "disconnected": (2, 2, "unresolved", False, "conflicting"),
    "upstream": (2, 1, "transitive", True, "conflicting"),
}


def test_matrix_v1(tmp_path):
    from tests.test_mitigations import _entry, _policy

    wrong = []
    observed = {}
    for case, expected in _MATRIX_V1.items():
        root = tmp_path / case
        root.mkdir()
        opts = {}
        if case == "repeat":
            opts["version"] = "1.0.0"
        if case == "missing_edge":
            opts["edit"] = lambda p: p["node_modules/wrapper"]["dependencies"].update(missing="^2")
        if case == "disconnected":
            opts["edit"] = lambda p: p["node_modules/wrapper"].pop("dependencies")
        if case == "upstream":
            control = _entry(purl="pkg:npm/demo@1.1.0", advisory="TEST-1", review_by="2099-01-01")
            opts.update(floors=("1.3.0",), options=("--mitigations", str(write(root / "policy.json", _policy(control)))))
        report = npm.review(*_scan(root, **opts))
        assert "payments" not in str(report)
        nested = report["items"][1]
        observed[case] = (report["affected_copies"], report["published_ids"], nested["role"],
                          nested["paths_complete"], nested["advice"][0]["assessment"])
        assert nested["advice"][0]["conflict"] == (
            "upstream_assessment" if case == "upstream" else "different_fix_suggestions")
        if observed[case] != expected:
            wrong.append(case)
        if case == "upstream":
            assert nested["planner"] == "review_candidate"
    assert len(observed) == 5 and not wrong, (wrong, observed)


def test_documented_journey(tmp_path, capsys, monkeypatch):
    from pathlib import Path
    import json
    import shlex

    doc = (Path(__file__).resolve().parents[1] / "docs/NPM_FINDING_REVIEW.md").read_text(encoding="utf8")
    commands = [shlex.split(line) for line in doc.splitlines() if line.startswith(("depreach ci", "python -m"))]
    scan, counts, nested, parent = commands
    _scan(tmp_path)
    monkeypatch.chdir(tmp_path)
    scan[-1] = "second"
    assert ci.main(scan[2:]) == 0
    pin = hashlib.sha256(Path("second/summary.json").read_bytes()).hexdigest()
    capsys.readouterr()

    def replay(command):
        assert command[:4] == ["python", "-m", "scripts.npm_finding_review", "report"]
        assert npm.main(["second", *[pin if arg == "$SUMMARY_SHA" else arg for arg in command[4:]]]) == 0
        return capsys.readouterr().out

    assert "Affected copies 2 Published IDs 2" in replay(counts)
    item, = json.loads(replay(nested))["items"]
    assert item["planner"] == "conflicting_versions" and item["version"] == "1.1.0"
    assert "Parent node_modules/wrapper hops 1" in replay(parent)
