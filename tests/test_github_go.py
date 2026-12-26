"""Use the real Go CI path with authored bytes and simulated Docker and GitHub."""
import base64
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json

import pytest

from scripts import action_autofix, ci, github_pr, go_download, isolated_tests
from tests.test_ci import read
from tests.test_ci_explain import snapshot
from tests.test_ci_go_fix import _inputs, _lines, case, offline
from tests.test_github_pr import BASE, REPO, TOKEN, TREE, _oid, _response, forbid_network, job
from tests.test_go_downloads import _REQUESTS, response
from tests.test_go_profile import add_test
from tests.test_verify_go import runner


def _direct(case):
    module = b"module example.org/app\n\ngo 1.22.0\n\nrequire example.org/leaf v1.2.3\n"
    case.rows = case.rows[1:]
    case.downloads.write_bytes(b"".join(json.dumps(row).encode() + b"\n" for row in case.rows))
    (case.root / "app.go").write_bytes(b'package app\n\nimport _ "example.org/leaf/codec"\n')
    (case.root / "go.mod").write_bytes(module)
    (case.root / "go.sum").write_bytes(_lines(case.rows[0]))
    case.before = _inputs(case.root)
    case.after = module.replace(b"v1.2.3", b"v1.2.4"), case.before[1] + _lines(case.rows[1])


@pytest.fixture
def draft(case, job, runner, monkeypatch, tmp_path):
    fake = job[0]
    add_test(case.root)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(case.root))
    calls = []

    def fetch(root, requests, *, timeout):
        assert root == case.root and timeout == 41
        assert requests == _REQUESTS[-len(case.rows):] and TOKEN not in repr(requests)
        calls.append(requests)
        return response(case.proxy, case.downloads, requests)

    monkeypatch.setattr(go_download, "fetch", fetch)
    execute = isolated_tests.subprocess.run

    def sanitized(command, **kwargs):
        assert TOKEN not in repr((command, kwargs["env"]))
        return execute(command, **kwargs)

    monkeypatch.setattr(isolated_tests.subprocess, "run", sanitized)
    fake.hook = lambda method, path: _response(
        {"default_branch": "main", "full_name": REPO, "fork": False}) if not path else None

    def run(*, status=0, extras=()):
        saved = snapshot(case.root)
        fake.files = [{"path": path.name, "mode": "100644", "type": "blob", "sha": _oid(data)}
                      for path, data in saved.items() if not path.name.startswith(".")]
        out = tmp_path / "report"
        selected = action_autofix.select(case.root, go=True)
        assert selected["profile"] == "go"
        actual = ci.main([str(case.root), *selected["args"], "--advisories", str(case.db),
                          "--verify-timeout", "41", *extras, "-o", str(out)])
        summary = read(out / "summary.json")
        assert actual == summary["exit_code"] == status, summary.get("errors")
        assert not summary["applied"] and len(calls) == 1 and len(runner.copies) == 2
        assert summary["delivery"] == read(out / "delivery.json")
        return summary

    return fake, run


@pytest.mark.parametrize("direct", [True, False])
@pytest.mark.parametrize("sums_present", [True, False])
def test_real_ci_only_delivers_the_reverified_go_edits(case, draft, direct, sums_present):
    fake, run = draft
    if direct:
        _direct(case)
    if sums_present:
        (case.root / "go.sum").write_bytes(case.after[1])
        case.before = _inputs(case.root)
    original = snapshot(case.root)
    report = run()
    assert snapshot(case.root) == original
    assert report["autofix_profile"] == "go" and report["verification"] == "passed"
    assert report["delivery"] == {"status": "created", "pull_request": 7, "head_sha": fake.tip, "base_sha": BASE}
    uploads = [base64.b64decode(body["content"]) for _, path, body in fake.writes if path == "/git/blobs"]
    assert uploads == [case.after[0]] + ([] if sums_present else [case.after[1]])
    tree, = [body for _, path, body in fake.writes if path == "/git/trees"]
    assert tree == {"base_tree": TREE, "tree": [{"path": filename, "type": "blob", "mode": "100644",
                                                  "sha": _oid(data)}
                                                 for filename, data in zip(("go.mod", "go.sum"), uploads)]}
    assert fake.pr["draft"] is True and TOKEN not in repr(fake.calls)


def _during_submit(draft, monkeypatch, probe):
    """Keep the caller's private temporary proxy alive for independent mutations."""
    fake, run = draft
    deliver = github_pr.submit
    seen = []

    def inspect(root, proposals, report, *, go_proof):
        probe(fake, deliver, root, proposals, report, go_proof)
        seen.append(True)
        # A valid control must still work with the same original proof.
        return deliver(root, proposals, report, go_proof=go_proof)

    monkeypatch.setattr(github_pr, "submit", inspect)
    assert run()["delivery"]["status"] == "created"
    assert seen == [True]


def test_inconsistent_scope_source_checks_or_reporting_cannot_reach_the_api(draft, monkeypatch):
    def probe(fake, submit, root, proposals, report, proof):
        def blocked(label, *, state=report, updates=proposals, **kwargs):
            outcome = submit(root, updates, state, **kwargs)
            assert outcome["status"] == "blocked" and not fake.calls, label

        blocked("absent")
        blocked("mixed", go_proof=proof, pnpm_proof=proof)
        for key, value in {
            "autofix_profile": "npm", "project_directory": "service", "node_checks": {}, "python_checks": {},
            "applied": ["go.mod"], "include_dev": False, "projects_scanned": True, "verification": "failed",
            "verified_inputs": proof[0]["go_preparation"], "projects": report["projects"] * 2,
            "risk": {"triggered": False, "sources": {"kev": {"source": "kev", "transport": "local"}}},
            "migration": {}, "supply_chain": {}, "mitigations_sha256": "a" * 64, "policy": {"triggered": True},
        }.items():
            blocked(key, state={**report, key: value}, go_proof=proof)
        for key, value in {
            "manifest": "sub/go.mod", "provider": "go-list", "packages": [], "lookup_issues": ["lookup_failed"],
            "inventory_reasons": ["go_replacements_unresolved"], "completeness": "complete", "instances": True,
            "input_sha256": "0" * 64, "update": "blocked", "static_evidence": {},
        }.items():
            state = deepcopy(report)
            state["projects"][0][key] = value
            blocked(key, state=state, go_proof=proof)
        for key, value in [("mode", "snapshot"), ("source", "other"), ("modules", 2),
                           ("sha256", "a" * 64), ("path", "private")]:
            state = deepcopy(report)
            state["releases"]["golang"][key] = value
            blocked(key, state=state, go_proof=proof)
        state = deepcopy(report)
        state["releases"]["pypi"]["mode"] = "network"
        blocked("second_registry", state=state, go_proof=proof)
        for key in report["go_checks"]:
            state = deepcopy(report)
            state["go_checks"][key] = {"tests": 4, "input_sha256": {}}.get(key, "a" * 64)
            blocked(key, state=state, go_proof=proof)

    _during_submit(draft, monkeypatch, probe)


def test_graph_and_source_proof_are_recreated_before_github_access(draft, monkeypatch):
    def probe(fake, submit, root, proposals, report, proof):
        tests, checks = proof
        proxy, receipts, output = checks["go_inputs"]

        def blocked(label, *, updates=proposals, state=report, result=tests, options=checks):
            outcome = submit(root, updates, state, go_proof=(result, options))
            assert outcome["status"] == "blocked" and not fake.calls, label

        mod, sums = proposals
        for edited in ([sums], [mod], [sums, mod], [mod, sums, sums],
                       [(*mod[:2], mod[2] + b"// extra change\n"), sums],
                       [mod, (*sums[:2], sums[2].rstrip())],
                       [(root / "nested/go.mod", *mod[1:]), sums]):
            blocked("edits", updates=edited)
        for side in ("before", "after"):
            altered, state = deepcopy((tests, report))
            altered["go_preparation"][side]["manifest_sha256"] = "c" * 64
            state["go_checks"]["input_sha256"][side] = "c" * 64
            blocked("graph", state=state, result=altered)
            altered = deepcopy(tests)
            altered[side]["snapshot_sha256"] = "c" * 64
            blocked("snapshot", result=altered)
            altered = deepcopy(tests)
            altered[side]["tests"] += 1
            blocked("suite", result=altered)
        for key, value in [("python_profile", "pytest"), ("node_profile", False), ("module_preparation", {}),
                           ("go_profile", 1), ("checker_sha256", "b" * 64)]:
            blocked(key, result={**tests, key: value})
        for key, value in [("image", isolated_tests.NODE_IMAGE), ("go_inputs", (proxy, receipts)),
                           ("exclude", {output, root / "app.go"}), ("download", True)]:
            blocked(key, options={**checks, key: value})
        for path in (root / "app_test.go", root / "go.sum", root / "go.mod", receipts,
                     proxy / "example.org/leaf/@v/v1.2.4.zip", proxy / "example.org/bridge/@v/v1.0.0.mod"):
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            try:
                blocked(path.name)
                if path == receipts:
                    state = deepcopy(report)
                    state["releases"]["golang"]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                    blocked("noncanonical_receipts", state=state)
            finally:
                path.write_bytes(original)
        with monkeypatch.context() as checks_patch:
            checks_patch.setattr(isolated_tests, "confirm", lambda *a, **k: None)
            blocked("unconfirmed")

    _during_submit(draft, monkeypatch, probe)


def test_refuse_fork_mismatched_repository_hidden_config_and_remote_drift(draft, monkeypatch):
    def probe(fake, submit, root, proposals, report, proof):
        def blocked(label):
            outcome = submit(root, proposals, report, go_proof=proof)
            assert outcome["status"] == "blocked" and fake.calls and not fake.writes, label
            fake.calls.clear()

        original = fake.hook
        for metadata in ({"full_name": REPO, "fork": True}, {"full_name": REPO}, {"full_name": REPO, "fork": 0},
                         {"full_name": "other/repository", "fork": False}, {"fork": False}):
            fake.hook = lambda *args: _response({"default_branch": "main", **metadata})
            blocked("repository")
        fake.hook = original
        for path in ("vendor/module/app.go", ".goenv", ".gitmodules", "go.work", "hidden/go.mod", "GO.SUM",
                     "pkg/go.sum", "source.go"):
            fake.files.append({"path": path, "type": "blob", "mode": "100644", "sha": _oid(b"private")})
            blocked(path)
            fake.files.pop()
        # Alter a file while GitHub is responding to the tree request.
        app = root / "app.go"
        saved = app.read_bytes()

        def changed(method, path):
            if path == "/git/trees/" + TREE:
                app.write_bytes(saved + b"\n")
            return original(method, path)

        fake.hook = changed
        blocked("race")
        assert app.read_bytes() != saved
        app.write_bytes(saved)
        fake.hook = original

    _during_submit(draft, monkeypatch, probe)


def test_approved_daily_public_signals_can_accompany_a_draft(draft, monkeypatch):
    fake, run = draft

    def synthetic(key):
        today = datetime.now(timezone.utc).date().isoformat()
        return {}, {"source": key, "transport": "https", "records": 1, "date": today,
                    "version": "test", "sha256": "d" * 64}

    monkeypatch.setattr("scripts.risk_fetch.fetch_snapshot", synthetic)
    report = run(extras=["--fetch-kev", "--fetch-epss", "--risk-max-age-days", "3"])
    assert set(report["risk"]["sources"]) == {"kev", "epss"} and fake.pr["draft"]
