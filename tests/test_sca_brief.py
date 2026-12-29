"""Exercise the advisory-only queue on real, offline scanner outputs."""
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import io
import json
import shutil
import sys

import pytest

from scripts import ci, mitigations, sca_brief
from scripts.sca_brief import next_step
from tests.test_ci import advisory, docker, npm, read, repo, run, write
from tests.test_ci_evidence_bundle import _cli, bundle, offline, project
from tests.test_ci_explain import snapshot
from tests.test_ci_flag import checker
from tests.test_ci_setup import GL, preview
from tests.test_ci_jvm_calls import _class, _ORIGIN, project as jvm
from tests.test_ci_python_review import _args as python_review_args
from tests.test_gitlab_sca import _scan_args


pytestmark = pytest.mark.usefixtures("offline")


def test_explicit_calls_require_a_safe_checkout_and_full_revision(repo, monkeypatch, capsys):
    for key in ("DEPREACH_CALLS_ROOT", "DEPREACH_CALLS_REVISION"):
        monkeypatch.delenv(key, raising=False)
    (repo / "app.py").write_bytes(b"import demo\ndemo.send()\n")
    code, out, _ = run(repo, "--fail-on", "high")
    before = snapshot(out)
    checkout = ["--calls-root", str(repo)]
    revision = ["--calls-revision", "a" * 40]
    capsys.readouterr()
    for args in (checkout, revision, [*checkout, "--calls-revision", "0" * 40],
                 ["--calls-root", ".", *revision], [*checkout, "--calls-revision", "A" * 40],
                 ["--calls-root", str(repo / ".." / repo.name), *revision],
                 ["--calls-root", str(repo / "app.py"), *revision]):
        assert sca_brief.main([str(out), *args]) == 4
        assert snapshot(out) == before
    assert sca_brief.main([str(out), *checkout, *revision]) == 0
    assert capsys.readouterr() == ("", "")
    brief = read(out / "sca-brief.json")
    assert brief["scan_exit_code"] == code == 1
    assert brief["entries"][0]["application"]["kind"] == "package_call"
    assert (out / "sca-brief.html").is_file()
    assert all(path.read_bytes() == raw for path, raw in before.items())


@pytest.mark.parametrize("case", ["calls", "changed", "missing_source", "missing_sbom", "npm"])
def test_local_recovery_matches_ci_without_changing_the_gate(repo, monkeypatch, capsys, case):
    for name in ("DEPREACH_CALLS_ROOT", "DEPREACH_CALLS_REVISION"):
        monkeypatch.delenv(name, raising=False)
    root = shutil.copytree(repo, repo.parent / "exact checkout")
    (root / "app.py").write_bytes(b"import demo\ndemo.run('private')\n")
    (root / "go.mod").write_bytes(b"module example.org/service\nrequire example.org/lib v1.0.0\n")
    records = [advisory(), advisory("Go", "example.org/lib")]
    if case == "npm":
        pytest.importorskip("tree_sitter")
        pytest.importorskip("tree_sitter_typescript")
        pytest.importorskip("tree_sitter_javascript")
        npm(root / "web")
        (root / "web/entry.js").write_bytes(b"import {send} from 'parent'; send()")
        records.append(advisory("npm", "leaf"))
    for number, item in enumerate(records):
        item.update(id=f"TEST-{number}", aliases=[])
    write(repo.parent / "db.json", records)
    code, saved, _ = run(root, "--fail-on", "high")
    assert code == 1
    if case == "changed":
        (root / "requirements.txt").write_bytes(b"demo==2.0\n")
    if case == "missing_source":
        (root / "app.py").unlink()
    if case == "missing_sbom":
        (saved / "project-0001/sbom.json").unlink()

    local = shutil.copytree(saved, repo.parent / "local recovery")
    job = shutil.copytree(saved, repo.parent / "CI reports")
    original = snapshot(saved)
    revision = "d" * 40
    expected = 4 if case == "missing_sbom" else 0
    capsys.readouterr()
    with monkeypatch.context() as env:
        env.setenv("DEPREACH_CALLS_ROOT", str(root))
        env.setenv("DEPREACH_CALLS_REVISION", revision)
        assert sca_brief.main([str(job)]) == expected
    assert sca_brief.main(["--calls-revision", revision, "--calls-root", str(root), str(local)]) == expected
    assert capsys.readouterr() == ("", "")
    assert snapshot(saved) == original
    assert {local / p.relative_to(job): raw for p, raw in snapshot(job).items()} == snapshot(local)
    assert all((local / p.relative_to(saved)).read_bytes() == raw for p, raw in original.items())
    if expected == 4:
        assert not list(local.glob("sca-brief.*"))
        return

    data = read(local / "sca-brief.json")
    assert data["scan_exit_code"] == 1 and data["policy_triggered"]
    assert next_step(data) == next_step(read(job / "sca-brief.json")) != sca_brief._UNAVAILABLE
    assert (local / "sca-brief.html").is_file()
    projects = {p["project_index"]: p for p in data["application_calls"]["projects"]}
    apps = {projects[e["project_index"]]["manifest"]: e["application"] for e in data["entries"]}
    assert apps["go.mod"] == {"kind": "unsupported", "sites": []}
    py = apps["requirements.txt"]
    if case in ("changed", "missing_source"):
        expected_gap = "inputs_changed" if case == "changed" else "no_application_sources"
        assert any(p["gaps"] == [expected_gap] for p in projects.values())
        assert py == {"kind": "unknown", "sites": []}
    else:
        assert py["kind"] == "package_call" and py["sites"][0]["symbol"] == "demo.run"
    if case == "npm":
        assert apps["web/package-lock.json"]["kind"] == "parent_call"
    assert sca_brief.main([str(saved)]) == 0
    basic = read(saved / "sca-brief.json")
    assert "application_calls" not in basic and not (saved / "sca-brief.html").exists()
    assert basic["scan_exit_code"] == code


def test_invalid_recovery_is_silent_and_does_not_consume_advice_stdin(repo, monkeypatch, capsys):
    for name in ("DEPREACH_CALLS_ROOT", "DEPREACH_CALLS_REVISION"):
        monkeypatch.delenv(name, raising=False)
    _, out, _ = run(repo, name="private-report")
    original = snapshot(out)
    stream = io.TextIOWrapper(io.BytesIO(b"private-input"))
    monkeypatch.setattr(sys, "stdin", stream)
    capsys.readouterr()
    checkout = ["--calls-root", str(repo)]
    revision = ["--calls-revision", "c" * 40]
    valid = [str(out), *checkout, *revision]
    for args in (valid + checkout, valid + revision, valid + ["--help"], valid + ["--private" * 1000],
                 [str(out), *checkout, "--calls-rev", revision[1]],
                 [out.name, *checkout, *revision], [str(out), "--calls-root", str(out), *revision],
                 [str(out), "--calls-root", str(repo.parent / "missing"), *revision],
                 [str(out), *checkout, "--calls-revision", "a" * 40 + "\n"],
                 [str(out), *checkout, "--calls-revision", "private-revision"]):
        assert sca_brief.main(args) == 4
        assert capsys.readouterr() == ("", "")
    for name, value in (("DEPREACH_CALLS_ROOT", str(repo)), ("DEPREACH_CALLS_REVISION", "d" * 40)):
        with monkeypatch.context() as env:
            env.setenv(name, value)
            assert sca_brief.main(valid) == 4
            assert capsys.readouterr() == ("", "")
    for args in (["--next-step", *valid], [*valid, "--next-step"], ["--next-step", *checkout, *revision]):
        assert sca_brief.main(args) == 4
        assert capsys.readouterr() == (sca_brief._UNAVAILABLE + "\n", "")
    assert stream.buffer.tell() == 0 and snapshot(out) == original


@pytest.mark.parametrize("kind", ["file", "dangling", "late"])
def test_basic_brief_refuses_stale_html_without_leaving_a_pair(repo, monkeypatch, capsys, kind):
    for name in ("DEPREACH_CALLS_ROOT", "DEPREACH_CALLS_REVISION"):
        monkeypatch.delenv(name, raising=False)
    code, out, _ = run(repo, "--fail-on", "high")
    fresh = shutil.copytree(out, repo.parent / "retry")
    html = out / "sca-brief.html"
    original = snapshot(out)
    if kind == "dangling":
        try:
            html.symlink_to("missing-private-page")
        except OSError:
            pytest.skip("Creating symlinks requires platform support")
    elif kind == "late":
        render = sca_brief._markdown

        def concurrent_page(brief):
            html.write_bytes(b"private previous result")
            return render(brief)

        monkeypatch.setattr(sca_brief, "_markdown", concurrent_page)
    else:
        html.write_bytes(b"private previous result")
    capsys.readouterr()
    assert sca_brief.main([str(out)]) == 4
    assert not (out / "sca-brief.json").exists() and not (out / "sca-brief.md").exists()
    assert all(path.read_bytes() == raw for path, raw in original.items())
    if kind == "dangling":
        assert html.is_symlink() and html.readlink() == Path("missing-private-page")
    else:
        assert html.read_bytes() == b"private previous result"
    if kind == "late":
        monkeypatch.setattr(sca_brief, "_markdown", render)
    assert sca_brief.main([str(fresh)]) == 0
    assert read(fresh / "sca-brief.json")["scan_exit_code"] == code
    assert (fresh / "sca-brief.md").is_file() and not (fresh / "sca-brief.html").exists()
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("suffix", ["json", "md", "html"])
def test_recovery_collision_preserves_all_files_and_allows_clean_retry(repo, monkeypatch, capsys, suffix):
    for name in ("DEPREACH_CALLS_ROOT", "DEPREACH_CALLS_REVISION"):
        monkeypatch.delenv(name, raising=False)
    _, out, _ = run(repo, "--fail-on", "high")
    fresh = shutil.copytree(out, repo.parent / "clean retry")
    (out / f"sca-brief.{suffix}").write_bytes(b"private earlier evidence")
    previous = snapshot(out)
    stream = io.TextIOWrapper(io.BytesIO(b"private-input"))
    monkeypatch.setattr(sys, "stdin", stream)
    args = ["--calls-root", str(repo), "--calls-revision", "b" * 40]
    capsys.readouterr()
    assert sca_brief.main([str(out), *args]) == 4
    assert snapshot(out) == previous
    assert sca_brief.main([str(fresh), *args]) == 0
    complete = snapshot(fresh)
    assert read(fresh / "sca-brief.json")["scan_exit_code"] == 1
    assert sca_brief.main([str(fresh), *args]) == 4
    assert complete == snapshot(fresh) and previous == snapshot(out)
    assert capsys.readouterr() == ("", "") and stream.buffer.tell() == 0


def test_offline_decision_rejects_missing_or_inconsistent_brief(repo):
    _, out, _ = run(repo)
    data, _ = _brief(out)
    assert data["omitted"] == 0 and len(data["entries"]) == 1
    assert next_step(data) == "Resolve gaps in the scan"
    hostile = "private-service <script>"
    row, = data["entries"]
    for invalid in (None, {}, [], hostile, dict(data, summary_sha256=hostile),
                    dict(data, entries=[dict(row, action="contain")]),
                    dict(data, entries=[dict(row, status=hostile)]),
                    dict(data, entries=[dict(row, runtime_proven=True)]),
                    dict(data, entries=[dict(row, candidate_version=None)]),
                    dict(data, schema_version=True), dict(data, entries=[]),
                    dict(data, entries=[hostile]), dict(data, counts=None), dict(data, omitted=True),
                    dict(data, omitted=-1), dict(data, omitted=1), dict(data, verification=hostile),
                    dict(data, counts=dict(data["counts"], inconclusive=2))):
        assert next_step(invalid) == "Brief unavailable or invalid. Inspect the job evidence"


def _stdin(monkeypatch, capsys, raw, *args):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8"))
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", ["scripts.sca_brief", "--next-step", *args])
    code = sca_brief.main()
    output = capsys.readouterr()
    assert output.err == ""
    return code, output.out


def test_next_step_rejects_contradictory_gate_fields_and_preserves_kev(repo, capsys, monkeypatch):
    from tests.test_ci_risk import _kev

    db = repo.parent / "db.json"
    record = advisory()
    record["aliases"] = ["CVE-2025-999999"]
    write(db, [record])
    code, out, summary = run(repo, "--kev", str(_kev(repo.parent)), "--fail-on-kev", name="kev")
    assert code == 1 and summary["risk"]["triggered"] and not summary["policy"]["triggered"]
    kev, _ = _brief(out)
    code, partial, summary = run(repo, "--fail-on", "high", "--require-complete", name="partial")
    assert code == 3 and summary["policy"]["triggered"]
    triggered, _ = _brief(partial)
    write(db, [])
    code, clear, _ = run(repo, name="empty")
    assert code == 0
    empty, _ = _brief(clear)
    originals = {path: snapshot(path) for path in (out, partial, clear)}
    for path in originals:
        valid = read(path / "sca-brief.json")
        assert _stdin(monkeypatch, capsys, (path / "sca-brief.json").read_bytes()) == (0, next_step(valid) + "\n")
    for invalid in (dict(triggered, scan_exit_code=0), dict(empty, policy_triggered=True, scan_exit_code=3),
                    dict(empty, scan_exit_code=1), dict(kev, verification="failed"),
                    dict(kev, verification="blocked"), dict(kev, scan_exit_code=0, verification="failed"),
                    dict(kev, scan_exit_code=0, verification="blocked")):
        assert next_step(invalid) == sca_brief._UNAVAILABLE
        assert _stdin(monkeypatch, capsys, json.dumps(invalid).encode()) == (4, sca_brief._UNAVAILABLE + "\n")
    assert all(snapshot(path) == old for path, old in originals.items())


def test_next_step_reads_one_bounded_document_without_opening_a_report(repo, monkeypatch, capsys):
    _, out, _ = run(repo)
    data, _ = _brief(out)
    raw = json.dumps(data).encode()
    original = snapshot(out)
    monkeypatch.setenv("DEPREACH_CALLS_ROOT", str(repo))
    monkeypatch.setattr(sca_brief.fleet_sources, "_Reader", lambda *a: pytest.fail("Opened a directory"))
    limit = len(raw) + 32
    monkeypatch.setattr(sca_brief, "_MAX_BRIEF_BYTES", limit)
    assert _stdin(monkeypatch, capsys, raw.ljust(limit)) == (0, next_step(data) + "\n")
    refused = (4, "Brief unavailable or invalid. Inspect the job evidence\n")
    for invalid in (b"", b"\xff", raw[:-1], raw + b"{}", raw.ljust(limit + 1), b"[]", b"null",
                    b'{"schema_version":1,' + raw[1:], b'{"x":{"a":1,"a":2},' + raw[1:],
                    b'{"x":NaN,' + raw[1:], b'{"x":1e999,' + raw[1:],
                    json.dumps(dict(data, schema_version=2)).encode(), b"private-service"):
        assert _stdin(monkeypatch, capsys, invalid) == refused
    assert _stdin(monkeypatch, capsys, raw, str(out)) == refused
    assert _stdin(monkeypatch, capsys, raw, "--next-step") == refused
    assert snapshot(out) == original


def test_read_only_stdin_needs_no_checkout_or_provider(repo, monkeypatch, capsys):
    code, out, _ = run(repo, "--fail-on", "high")
    assert code == 1
    _brief(out)
    artifact = repo.parent / "review-\u00e9" / "sca-brief.json"
    artifact.parent.mkdir()
    shutil.copyfile(out / artifact.name, artifact)
    work = repo.parent / "agent-\u03c0"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv("DEPREACH_CALLS_ROOT", str(work / "missing-checkout"))
    for name in ("DEEPSEEK_API_KEY", "OPENAI_API_KEY", "HTTPS_PROXY"):
        monkeypatch.setenv(name, "private-synthetic-value")
    original = snapshot(repo.parent)

    def forbidden(*args, **kwargs):
        pytest.fail("The stdin reader must not open files")

    capsys.readouterr()
    with artifact.open("r", encoding="utf-8") as stream, monkeypatch.context() as isolated:
        isolated.setattr(sys, "stdin", stream)
        for target in ("builtins.open", "io.open", "os.open"):
            isolated.setattr(target, forbidden)
        assert sca_brief.main(["--next-step"]) == 0
        assert capsys.readouterr() == ("Resolve gaps in the scan\n", "")
        stream.close()
        assert sca_brief.main(["--next-step"]) == 4
        assert capsys.readouterr() == (sca_brief._UNAVAILABLE + "\n", "")
    assert not list(work.iterdir()) and snapshot(repo.parent) == original


def test_next_step_accepts_utf8_with_lf_or_crlf_and_only_json_whitespace(repo, monkeypatch, capsys):
    _, out, _ = run(repo)
    data, _ = _brief(out)
    data["entries"][0]["advisory"] = "private-\u00e9-\U0001f34e"
    raw = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
    for ending in (b"\n", b"\r\n"):
        stream = raw.replace(b"\n", ending) + ending
        assert _stdin(monkeypatch, capsys, stream + b" \t") == (0, "Resolve gaps in the scan\n")
    for invalid in (b"\xef\xbb\xbf" + raw, b" \r\n\t", raw + b"\nprivate", raw + b"\x00", raw + b"\xc2\xa0"):
        assert _stdin(monkeypatch, capsys, invalid) == (4, sca_brief._UNAVAILABLE + "\n")


@pytest.mark.parametrize("ecosystem,expected", [
    ("PyPI", "Resolve gaps in the scan"),
    ("npm", "Review the missing path evidence"),
])
def test_next_step_consumes_original_blocked_scan_bytes(repo, monkeypatch, capsys, ecosystem, expected):
    from tests.test_ci_risk import _project as npm_project

    root = repo
    if ecosystem == "npm":
        root = repo.parent / "private-service"
        npm_project(root, nested=True)
    record = advisory(ecosystem)
    record.update(id="PRIVATE-123", aliases=[], database_specific={"severity": "CRITICAL"})
    db = write(repo.parent / "db.json", [record])
    out = repo.parent / "report"
    assert _cli(monkeypatch, root, db, out, "--fail-on", "critical") == 1
    data, _ = _brief(out)
    assert data["policy_triggered"] and data["scan_exit_code"] == 1
    assert data["counts"]["inconclusive"] == (2 if ecosystem == "npm" else 1)
    original = snapshot(out)
    raw = original[out / "sca-brief.json"]
    assert b"PRIVATE-123" in raw and b"demo" in raw
    assert _stdin(monkeypatch, capsys, raw) == (0, expected + "\n")
    for unavailable in (b"", raw[:-1], original[out / "summary.json"]):
        assert _stdin(monkeypatch, capsys, unavailable) == (4, sca_brief._UNAVAILABLE + "\n")
    assert snapshot(out) == original


@pytest.mark.parametrize("provider,change", [
    ("uv", "control"), ("uv", "override"), ("uv", "constraints"), ("uv", "index"),
    ("uv", "late_index"), ("uv", "late_override"), ("uv", "poetry_settings"),
    ("poetry", "control"), ("poetry", "pipfile"), ("poetry", "late_pipfile"),
    ("pipenv", "control"), ("pipenv", "project"), ("pipenv", "late_project"),
])
def test_python_lock_brief_checks_the_lock_directory(tmp_path, monkeypatch, provider, change):
    from scripts import evaluate_ci
    from tests.test_auto_evidence import _bound_pipenv, _poetry_app, _uv_app

    monkeypatch.setitem(evaluate_ci._TARGET, "python-version", "3.11.0")
    services = tmp_path / "services"
    for folder in ("a", "b"):
        (services / folder).mkdir(parents=True)
    root, database = {"uv": _uv_app, "poetry": _poetry_app, "pipenv": _bound_pipenv}[provider](services / "a")
    _uv_app(services / "b")

    def add_config():
        name, raw = {
            "override": ("pyproject.toml", b'[tool.uv]\noverride-dependencies = ["demo==2.0.0"]\n'),
            "constraints": ("pyproject.toml", b'[tool.uv]\nconstraint-dependencies = ["demo>=2"]\n'),
            "poetry_settings": ("pyproject.toml", b'[tool.poetry.dependencies]\ndemo = "^2.0"\n'),
            "index": ("uv.toml", b'index-url = "https://example.invalid/simple"\n'),
            "pipfile": ("Pipfile", b'[packages]\ndemo = "==2.0.0"\n'),
            "project": ("pyproject.toml", b'[project]\nname = "app"\ndependencies = ["demo==2"]\n'),
        }[change.removeprefix("late_")]
        with (root / name).open("ab") as stream:
            stream.write(b"\n" + raw)

    late = change.startswith("late_")
    if change != "control" and not late:
        add_config()
    job = evaluate_ci._gitlab_job(services, database, before_brief=add_config if late else None)
    brief = read(job / "sca-brief.json")
    sca_brief._validate_decision(brief)
    summary = read(job / "summary.json")
    assert brief["scan_exit_code"] == summary["exit_code"] == 1 and brief["policy_triggered"]
    assert summary["findings"] == brief["counts"]["affected_instances"] == 2
    first, sibling = sorted(brief["entries"], key=lambda e: e["project_index"])
    assert first["purl"] == sibling["purl"] == "pkg:pypi/demo@1.0.0"
    assert first["status"] == sibling["status"] == "unsupported"
    local, independent = brief["application_calls"]["projects"]
    assert independent["gaps"] == [] and sibling["application"]["kind"] == "package_call"
    if change == "control":
        assert local["gaps"] == [] and first["application"]["kind"] == "package_call"
    else:
        gap = {"override": "selection_ambiguous", "constraints": "selection_ambiguous",
               "poetry_settings": "selection_ambiguous", "late_override": "inputs_changed"}
        assert local["gaps"] == [gap.get(change, "workspace_resolution")]
        assert first["application"] == {"kind": "unknown", "sites": []}
        assert brief["counts"]["package_call"] == 1


def _brief(out):
    original = {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}
    assert sca_brief.main([str(out)]) == 0
    assert all(p.read_bytes() == data for p, data in original.items())
    data = read(out / "sca-brief.json")
    assert data["summary_sha256"] == sha256(original[out / "summary.json"]).hexdigest()
    assert next_step(data) != sca_brief._UNAVAILABLE
    assert data == read(out / "sca-brief.json")
    assert data["scan_exit_code"] == read(out / "summary.json")["exit_code"]
    return data, (out / "sca-brief.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("threshold,code", [("never", 0), ("high", 1)])
def test_advisory_only_inventory(repo, threshold, code):
    npm(repo)
    status, out, _ = run(repo, "--fail-on", threshold)
    assert status == code
    data, page = _brief(out)
    assert data["policy_triggered"] is bool(code)
    assert data["counts"]["inconclusive"] == 2
    assert next_step(dict(data, coverage="unknown")) == "Resolve gaps in the scan"
    assert "A draft does not close the risk" not in page and "separate evidence" not in page
    assert data["counts"]["critical_with_path"] == 0
    assert {e["project_index"] for e in data["entries"]} == {1, 2}
    assert all(e["status"] == "unsupported" and e["is_reachable"] is None for e in data["entries"])
    assert "TEST-1" not in page and "CVE-" not in page and "leaf" not in page and "password" not in page


@pytest.mark.parametrize("status,action,candidate", [
    ("unknown", "check_upstream", None),
    ("no_fix_available", "contain", None),
    ("conflicting", "resolve_conflict", "1.3.0"),
    ("candidate", "verify_update", "1.3.0"),
])
def test_critical_reviewed_call_preserves_gate_and_distinguishes_evidence(
        bundle, monkeypatch, tmp_path, status, action, candidate):
    if bundle.ecosystem == "npm":
        pytest.importorskip("tree_sitter")
        pytest.importorskip("tree_sitter_typescript")
        pytest.importorskip("tree_sitter_javascript")
        # Only the direct copy is called. No other installation may borrow its witness.
        from tests.test_ci_node_coverage import _DIRECT
        (bundle.root / "main.cjs").write_text(_DIRECT, encoding="utf-8")
    record, = read(bundle.db)
    record["database_specific"] = {"severity": "CRITICAL"}
    if candidate is None:
        record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    write(bundle.db, [record])
    out = tmp_path / "out"
    args = ["--fail-on", "critical", *bundle.review]
    if status in {"no_fix_available", "conflicting"}:
        purl = read(bundle.config.parent / "reviewed.json")["targets"][0]["purl"]
        control = {"purl": purl, "advisory": record["id"], "upstream": "no_fix_available",
                   "owner": "private-team", "review_by": "2099-01-01",
                   "reference": "https://example.com/record", "measures": ["Private containment note."]}
        args.extend(["--mitigations", str(write(tmp_path / "policy.json",
                                              {"schema_version": 1, "mitigations": [control]}))])
    assert _cli(monkeypatch, bundle.root, bundle.db, out, *args) == 1
    data, page = _brief(out)
    assert data["counts"]["critical_with_path"] == 1
    first = data["entries"][0]
    assert first["status"] == "reviewed_static_path" and first["is_reachable"] is None
    assert data["policy_triggered"] is read(out / "summary.json")["policy"]["triggered"] is True
    assert data["scan_exit_code"] == 1 and data["advisory_only"] is True
    assert all(entry["runtime_proven"] is False for entry in data["entries"])
    assert all((entry["fix_status"], entry["action"], entry["candidate_version"]) ==
               (status, action, candidate) for entry in data["entries"])
    assert data["counts"][action] == len(data["entries"])
    # Hold inventory coverage constant to exercise each fix decision independently.
    complete = dict(data, coverage="complete_for_inputs", guidance={"contain": "private-team"})
    expected = {"contain": "Test a temporary restriction in isolation and set a review deadline",
                "resolve_conflict": "Reconcile conflicting fix evidence with the upstream advisory",
                "check_upstream": "Check upstream for a fixed version",
                "verify_update": "Verify the proposed update in isolation"}
    if bundle.ecosystem == "npm" and action in ("check_upstream", "verify_update"):
        assert next_step(complete) == "Review the missing path evidence"
    else:
        assert next_step(complete) == expected[action]
        if action == "verify_update":
            tested = dict(complete, verification="passed", policy_triggered=False, scan_exit_code=0)
            assert next_step(tested) == "Review the tested change and rescan all affected copies after merging"
    assert data["guidance"][action] in page
    assert all(text not in page for key, text in data["guidance"].items() if key != action)
    assert "Static paths do not establish exploitability" in page
    assert "private-team" not in page and "containment note" not in page
    assert "runtime conditions" in page
    if bundle.ecosystem == "npm":
        other = data["entries"][1]
        assert first["component_ref"] != other["component_ref"]
        assert other["status"] == "unknown" and other["is_reachable"] is None
        assert data["counts"]["inconclusive"] == 1
    assert ("temporary restriction" in page) is (action == "contain")
    assert ("review deadline" in page) is (action == "contain")


def test_only_nested_installation_has_a_path_regardless_of_policy(tmp_path, monkeypatch):
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_typescript")
    pytest.importorskip("tree_sitter_javascript")
    from scripts.npm_paths import instance_ref
    from tests.test_ci_node_coverage import _checkout, _NESTED
    from tests.test_node_reviewed import INNER, OTHER

    case = _checkout(tmp_path)
    (case.root / "main.cjs").write_text(_NESTED, encoding="utf-8")
    record, = read(case.db)
    record["database_specific"] = {"severity": "CRITICAL"}
    write(case.db, [record])
    results = []
    for threshold, code in (("never", 0), ("critical", 1)):
        out = tmp_path / threshold
        assert _cli(monkeypatch, case.root, case.db, out, "--fail-on", threshold,
                    "--npm-reviewed-targets", str(case.review), "--npm-archive-cache", str(case.cache),
                    "--npm-entry-file", "main.cjs") == code
        finding, = read(out / "findings.json")
        witness, = finding["reviewed_static_evidence"]["witnesses"]
        assert witness["component_ref"] == instance_ref(INNER)
        data, _ = _brief(out)
        assert data["policy_triggered"] is bool(code)
        assert data["scan_exit_code"] == code
        nested, direct = data["entries"]
        assert nested["component_ref"] == witness["component_ref"]
        assert nested["status"] == "reviewed_static_path"
        assert direct["component_ref"] == instance_ref(OTHER)
        assert direct["status"] == "unknown"
        assert all(e["is_reachable"] is None and e["runtime_proven"] is False for e in data["entries"])
        assert data["counts"]["critical"] == 2
        assert data["counts"]["critical_with_path"] == data["counts"]["inconclusive"] == 1
        results.append(data["entries"])
    assert results[0] == results[1]


def test_unsupported_containment_uses_only_fixed_markdown(repo):
    db = repo.parent / "db.json"
    record = read(db)[0]
    record["database_specific"]["severity"] = "CRITICAL"
    record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    record["summary"] = "## Publish now\n::notice::advisory-sentinel [link](https://example.invalid)"
    write(db, [record])
    control = {"purl": "pkg:pypi/demo@1.2.0", "advisory": record["id"], "upstream": "no_fix_available",
               "owner": "owner-sentinel", "review_by": "2099-01-01",
               "reference": "https://example.invalid/private", "measures": ["::warning::measure-sentinel"]}
    policy = write(repo.parent / "policy.json", {"schema_version": 1, "mitigations": [control]})
    status, out, summary = run(repo, "--fail-on", "critical", "--mitigations", str(policy))
    data, page = _brief(out)
    entry, = data["entries"]
    assert entry["status"] == "unsupported" and entry["is_reachable"] is None
    assert entry["action"] == "contain" and entry["candidate_version"] is None
    assert not entry["runtime_proven"] and data["counts"]["critical_with_path"] == 0
    assert status == data["scan_exit_code"] == 1 and data["policy_triggered"] is summary["policy"]["triggered"] is True
    assert "temporary restriction" in page and "Reproduce the affected behavior in isolation" in page
    assert "review deadline" in page and "keep the risk open" in page
    assert "Review these paths" not in page
    assert not any(token in page for token in ("sentinel", "Publish now", "example.invalid", "2099-01-01",
                                               "TEST-1", "CVE-", "1.2.0", "::notice::", "::warning::"))


@pytest.mark.parametrize("field", ["artifacts", "findings", "risk", "summary", "page", "queue"])
def test_silent_refusal_on_inconsistent_or_existing_data(repo, field, capsys):
    _, out, summary = run(repo)
    if field == "artifacts":
        summary["projects"][0]["artifacts"] = "../outside"
        write(out / "summary.json", summary)
    elif field == "summary":
        summary["policy"]["triggered"] = True
        write(out / "summary.json", summary)
    elif field in ("risk", "findings"):
        name = "open-risks.json" if field == "risk" else "findings.json"
        write(out / "project-0001" / name, [])
    else:
        write(out / ("sca-brief.md" if field == "page" else "sca-brief.json"), "keep")
    previous = {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}
    capsys.readouterr()
    assert sca_brief.main([str(out)]) == 4
    assert capsys.readouterr() == ("", "")
    assert previous == {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}


@pytest.mark.parametrize("layout,code", [("empty", 3), ("blocked", 1), ("partial", 0)])
def test_read_downloaded_gitlab_artifacts_without_optional_preview(tmp_path, capsys, layout, code):
    from tests.test_ci_risk import _project as npm_project

    root = tmp_path / "checkout"
    root.mkdir()
    records = []
    if layout == "blocked":
        npm_project(root, nested=True)
        records.append({"id": "TEST-42", "database_specific": {"severity": "CRITICAL"},
                        "affected": [{"package": {"ecosystem": "npm", "name": "demo"}, "versions": ["1.0.0"]}]})
    elif layout == "partial":
        npm_project(root)
        (root / "bun.lockb").write_bytes(b"synthetic")
    workflow, _ = preview(root, capsys, *GL, "--sca")
    job = workflow["depreach-sca"]
    args = _scan_args(job["script"][0], root)
    db = write(tmp_path / "db.json", records)
    assert ci.main([*args, "--offline", "--advisories", str(db)]) == code
    assert sca_brief.main([args[2]]) == 0

    # Only the advertised artifacts are available on the reviewer's machine.
    path, = job["artifacts"]["paths"]
    relative = Path(path.replace("$CI_JOB_ID", "42"))
    assert relative == Path(".depreach-ci/42")
    report = shutil.copytree(root / relative, tmp_path / "download" / relative)
    assert not list(report.glob("deepseek-preview.*"))
    for name in ("index.html", "summary.md", "results.sarif", "findings.json", "sca-brief.md"):
        assert (report / name).stat().st_size
    summary, brief = read(report / "summary.json"), read(report / "sca-brief.json")
    assert summary["exit_code"] == brief["scan_exit_code"] == code
    assert summary["policy"]["triggered"] is brief["policy_triggered"] is (code == 1)
    if layout != "blocked":
        assert not brief["entries"] and summary["coverage"] == "partial"
        assert summary["versions_checked"] == (0 if layout == "empty" else 2)
        assert bool(summary["projects"]) == (layout == "partial")
        assert (report / "project-0001/sbom.json").is_file() == (layout == "partial")
        assert next_step(brief) == "Resolve gaps in the scan"
        return

    assert next_step(brief) == "Review the missing path evidence"
    assert len(brief["entries"]) == 2
    project, = summary["projects"]
    assert project["artifacts"] == "project-0001"
    folder = report / "project-0001"
    finding, = read(folder / "findings.json")
    refs = {component["bom-ref"] for component in read(folder / "sbom.json")["components"]}
    assert {e["component_ref"] for e in brief["entries"]} == set(finding["component_refs"]) <= refs
    for entry in brief["entries"]:
        assert (entry["project_index"], entry["finding_index"]) == (1, 1)
        assert (entry["fix_status"], entry["action"]) == ("unknown", "check_upstream")


@pytest.mark.parametrize("retained", ["sca-brief.json", "sca-brief.md"])
def test_offline_retry_preserves_failed_and_partial_gitlab_runs(repo, capsys, retained):
    workflow, _ = preview(repo, capsys, *GL, "--sca")
    job = workflow["depreach-sca"]
    script, = job["script"]
    assert job["artifacts"]["when"] == "always"
    assert job["artifacts"]["paths"] == [".depreach-ci/$CI_JOB_ID/"]
    assert script.index("0|1|3)") < script.index('scripts.sca_brief "$report"')
    assert "require_reports sca-brief.json sca-brief.md" in script
    args = _scan_args(script, repo)
    failed = Path(args[2])
    invalid = write(repo.parent / "invalid.json", {"invalid": True})
    assert ci.main([*args, "--offline", "--advisories", str(invalid)]) == 4
    assert read(failed / "summary.json")["errors"]
    first = snapshot(failed)
    assert sca_brief.main([str(failed)]) == 4 and snapshot(failed) == first

    # A new job on the same revision uses a fresh ID. Substitute local data for VDB.
    record = advisory()
    record["database_specific"]["severity"] = "CRITICAL"
    db = write(repo.parent / "db.json", [record])
    report = failed.with_name("43")
    args[2] = str(report)
    assert ci.main([*args, "--offline", "--advisories", str(db)]) == 1
    (report / retained).write_bytes(b"partial")
    original = snapshot(report)
    assert sca_brief.main([str(report)]) == 4
    assert snapshot(report) == original

    # Regenerate only the brief in a private copy without previous brief outputs.
    retry = shutil.copytree(report, repo.parent / "retry", ignore=shutil.ignore_patterns("sca-brief.*"))
    data, _ = _brief(retry)
    assert data["scan_exit_code"] == 1 and data["policy_triggered"]
    assert data["summary_sha256"] == sha256(original[report / "summary.json"]).hexdigest()
    assert snapshot(report) == original and snapshot(failed) == first


def test_inventory_with_no_findings(repo):
    write(repo.parent / "db.json", [])
    _, out, _ = run(repo)
    data, _ = _brief(out)
    assert data["entries"] == [] and data["omitted"] == 0
    assert data["counts"]["critical_with_path"] == 0
    assert next_step(dict(data, coverage="complete_for_inputs")) == "Review the scan and policy evidence"


@pytest.mark.parametrize("severity,expected,code", [
    ("high", "HIGH", 0), ("CrITical", "CRITICAL", 1), ("NONE", "UNKNOWN", 0), (None, "UNKNOWN", 0),
])
def test_vdb_normalizes_only_the_queue_severity(repo, monkeypatch, severity, expected, code):
    from scripts import composition_analysis as vdb

    def lookup(purl, *, with_data):
        assert with_data and purl == "pkg:pypi/demo@1.2.0"
        cna = {"metrics": [{"cvssV3_1": {"baseSeverity": severity, "baseScore": "8.0"}}]}
        return [{"cve_id": "CVE-2000-0001", "source_data": {"containers": {"cna": cna}}}]

    monkeypatch.setattr(vdb, "search_by_any", lookup)
    monkeypatch.setattr(vdb, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr("scripts.update_db.snapshot_time", lambda: None)
    out = repo.parent / "vdb"
    assert ci.main([str(repo), "--offline", "--fail-on", "critical", "-o", str(out)]) == code
    data, _ = _brief(out)
    assert data["entries"][0]["severity"] == expected


@pytest.mark.parametrize("edit", ["false_absence", "wrong_version", "plan_only", "both", "expired", "unbound"])
def test_rehashed_risk_and_plan_still_require_independent_evidence(repo, edit):
    opts = []
    if edit in ("expired", "unbound"):
        control = {"purl": "pkg:pypi/demo@1.2.0", "advisory": "TEST-1", "upstream": "no_fix_available",
                   "owner": "example-team", "review_by": "2099-01-01",
                   "reference": "https://example.com/record", "measures": ["Verify the control."]}
        policy = write(repo.parent / "policy.json", {"schema_version": 1, "mitigations": [control]})
        opts = ["--mitigations", str(policy)]
    _, out, summary = run(repo, *opts)
    directory = out / "project-0001"
    risks_file = directory / "open-risks.json"
    plan_file = directory / "plan.json"
    risks, plan = read(risks_file), read(plan_file)
    risk, = risks
    assert risk["candidate_version"] == "1.3.0"
    if edit == "false_absence":
        risk.update(fix_status="no_fix_available", candidate_version=None)
    if edit in ("wrong_version", "both"):
        risk.update(candidate_version="2.2")
    if edit in ("plan_only", "both"):
        plan["actions"][0]["candidate_version"] = "2.2"
        write(plan_file, plan)
    if edit == "expired":
        for item in (risk["mitigation"], risk["next_action"]):
            item["review_by"] = "2001-01-01"
    if edit == "unbound":
        summary.pop("mitigations_sha256")
    raw = write(risks_file, risks).read_bytes()
    summary["projects"][0]["open_risks_sha256"] = sha256(raw).hexdigest()
    write(out / "summary.json", summary)
    assert sca_brief.main([str(out)]) == 4
    assert not list(out.glob("sca-brief.*"))


def _review_clock(monkeypatch):
    class Clock:
        instant = datetime(2030, 1, 31, 23, 59, 59, tzinfo=timezone.utc)

        @classmethod
        def now(cls, tz):
            assert tz == timezone.utc
            return cls.instant

    monkeypatch.setattr(mitigations, "datetime", Clock)
    monkeypatch.setattr(sca_brief, "datetime", Clock)
    return Clock


@pytest.mark.parametrize("candidate,current,expired", [
    (None, "contain", "check_upstream"),
    ("1.3.0", "resolve_conflict", "verify_update"),
])
def test_review_deadline_requires_fresh_evidence(repo, monkeypatch, capsys, candidate, current, expired):
    Clock = _review_clock(monkeypatch)
    record = advisory()
    record["database_specific"]["severity"] = "CRITICAL"
    if candidate is None:
        record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    write(repo.parent / "db.json", [record])
    control = {"purl": "pkg:pypi/demo@1.2.0", "advisory": record["id"], "upstream": "no_fix_available",
               "owner": "example-team", "review_by": "2030-01-31", "reference": "https://example.org/review",
               "measures": ["Private containment note."]}
    policy = write(repo.parent / "policy.json", {"schema_version": 1, "mitigations": [control]})
    options = ["--fail-on", "critical", "--mitigations", str(policy)]
    code, before, _ = run(repo, *options, name="current")
    data, _ = _brief(before)
    assert code == 1 and data["entries"][0]["action"] == current
    assert read(before / "project-0001/open-risks.json")[0]["mitigation_status"] == "active"

    # No brief files exist here, so a collision cannot mask acceptance of stale evidence.
    code, delayed, _ = run(repo, *options, name="delayed")
    assert code == 1
    original = {p: p.read_bytes() for p in delayed.rglob("*") if p.is_file()}
    Clock.instant = datetime(2030, 2, 1, tzinfo=timezone.utc)
    capsys.readouterr()
    assert sca_brief.main([str(delayed)]) == 4
    assert capsys.readouterr() == ("", "")
    assert original == {p: p.read_bytes() for p in delayed.rglob("*") if p.is_file()}

    code, after, _ = run(repo, *options, name="expired")
    data, page = _brief(after)
    assert code == data["scan_exit_code"] == 1 and data["policy_triggered"]
    assert read(before / "project-0001/plan.json") == read(after / "project-0001/plan.json")
    risk, = read(after / "project-0001/open-risks.json")
    assert risk["mitigation_status"] == "expired" and risk["next_action"]["kind"] == "review_expired_mitigation"
    assert "measures" not in risk["mitigation"] and "upstream" not in risk["mitigation"]
    entry, = data["entries"]
    assert entry["action"] == expired and entry["candidate_version"] == candidate
    assert entry["fix_status"] == ("candidate" if candidate else "unknown")
    assert data["guidance"][current] not in page and "Private containment note" not in page


def test_limit_applies_after_priority_and_counts_all_instances(repo, monkeypatch):
    npm(repo)
    monkeypatch.setattr(sca_brief, "_LIMIT", 1)
    db = repo.parent / "db.json"
    records = read(db)
    records[0]["database_specific"]["severity"] = "CRITICAL"
    write(db, records)
    _, out, _ = run(repo)
    data, page = _brief(out)
    assert data["entries"][0]["severity"] == "CRITICAL"
    assert data["entries"][0]["project_index"] == 2
    assert data["counts"]["affected_instances"] == 2
    assert data["omitted"] == 1 and "Omitted entries · 1" in page


def test_late_critical_path_survives_the_full_queue_limit(project, tmp_path):
    # Keep the reviewed wheel set complete in the second manifest (requirements.txt).
    db = tmp_path / "db.json"
    records = read(db)
    records[0]["database_specific"]["severity"] = "CRITICAL"
    controls = []
    with (project / "requirements-extra.txt").open("x", encoding="utf-8") as pins:
        for index in range(1, 105):
            name = f"dep{index:03d}"
            pins.write(f"{name}==1.0.0\n")
            record = dict(advisory(name=name), id=f"TEST-DEP-{index}", aliases=[])
            if index <= 102:
                record["database_specific"]["severity"] = "CRITICAL"
            if index in (1, 102, 103):
                record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
            if index in (1, 2, 102, 103):  # Only dep002 also has an upstream candidate.
                controls.append({"purl": f"pkg:pypi/{name}@1.0.0", "advisory": record["id"],
                                 "upstream": "no_fix_available", "owner": "example-team",
                                 "review_by": "2099-01-01", "reference": "https://example.org/review",
                                 "measures": ["Verify the control."]})
            records.append(record)
    write(db, records)
    policy = write(tmp_path / "policy.json", {"schema_version": 1, "mitigations": controls})
    out = tmp_path / "out"
    assert ci.main([*python_review_args(project, out, threshold="critical"), "--mitigations", str(policy)]) == 1
    data, page = _brief(out)
    entries = data["entries"]
    assert next_step(data) == "Review all findings in the full report"
    assert len(entries) == 100 and data["omitted"] == 5 and "Omitted entries · 5" in page
    assert data["counts"] == {"affected_instances": 105, "critical": 103, "critical_with_path": 1,
                              "inconclusive": 104, "contain": 3, "resolve_conflict": 1,
                              "verify_update": 101, "check_upstream": 0, "review_affected_target": 0}
    assert entries[0]["purl"] == "pkg:pypi/inner@1.0.0"
    assert entries[0]["status"] == "reviewed_static_path" and not entries[0]["runtime_proven"]
    assert [row["action"] for row in entries[:4]] == ["verify_update", "contain", "contain", "resolve_conflict"]
    # Preserve the input order for equal priorities, including across the cutoff.
    assert (entries[0]["project_index"], entries[0]["finding_index"]) == (2, 1)
    assert all(row["project_index"] == 1 for row in entries[1:])
    assert [row["finding_index"] for row in entries[1:]] == [1, 102, *range(2, 99)]
    assert data["policy_triggered"] and data["scan_exit_code"] == 1


def test_missing_inventory_still_has_actionable_gap(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    status, out, _ = run(root)
    assert status == 3
    data, page = _brief(out)
    assert data["coverage"] == "partial" and "inventory gaps" in page
    assert next_step(data) == "Resolve gaps in the scan"


@pytest.mark.parametrize("linked", [True, False])
@pytest.mark.parametrize("calls", [True, False])
def test_jvm_positive_and_negative_evidence(jvm, tmp_path, linked, calls, monkeypatch):
    _, classes, _, _, _, scan = jvm
    if not linked:
        classes["entry"] = _class(_ORIGIN)
    scan(0)
    if calls:
        monkeypatch.setenv("DEPREACH_CALLS_ROOT", str(tmp_path / "inventory"))
        monkeypatch.setenv("DEPREACH_CALLS_REVISION", "a" * 40)
    data, _ = _brief(tmp_path / "result")
    entry, = data["entries"]
    if calls:
        assert entry["application"] == {"kind": "unsupported", "sites": []}
        page = (tmp_path / "result/sca-brief.html").read_text(encoding="utf-8")
        assert "unsupported_manifest" in page and "Inspect the installation path" in page
        assert "Target review · " + entry["status"] in page
    assert entry["status"] == ("reachable" if linked else "no_path_found")
    assert entry["is_reachable"] is linked and entry["runtime_proven"] is False


@pytest.mark.parametrize("flags,expected", [([], 1), (["--require-complete"], 3)])
def test_partial_inventory_keeps_the_candidate_open(repo, flags, expected):
    db = repo.parent / "db.json"
    records = read(db)
    records[0]["database_specific"]["severity"] = "CRITICAL"
    write(db, records)
    code, out, summary = run(repo, "--fail-on", "critical", *flags)
    data, page = _brief(out)
    entry, = data["entries"]
    assert entry["action"] == "verify_update" and entry["candidate_version"] == "1.3.0"
    assert entry["fix_status"] == "candidate" and data["verification"] == "not_run"
    assert data["coverage"] == "partial" and data["delivery"] is None
    assert code == data["scan_exit_code"] == expected
    assert data["policy_triggered"] is summary["policy"]["triggered"] is True
    assert "inventory gaps" in page and "did not pass" not in page
    assert "A candidate version alone" in page and "rescan all affected copies" in page
    assert "temporary restriction" not in page and "Review the draft" not in page


def test_single_project_draft_does_not_close_another_service(repo, monkeypatch, docker):
    npm(repo / "web")
    original = snapshot(repo)
    db = repo.parent / "db.json"
    records = read(db)
    records[1]["database_specific"]["severity"] = "CRITICAL"
    records[1]["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    write(db, records)
    control = {"purl": "pkg:npm/leaf@1.2.0", "advisory": records[1]["id"], "upstream": "no_fix_available",
               "owner": "example-team", "review_by": "2099-01-01",
               "reference": "https://example.org/review", "measures": ["Private containment note."]}
    policy = write(repo.parent / "policy.json", {"schema_version": 1, "mitigations": [control]})

    def submit(root, proposals, report):
        (path, before, after), = proposals
        assert path == repo / "requirements.txt" and before == original[path] and b"1.3.0" in after
        return {"status": "created"}

    monkeypatch.setattr("scripts.github_pr.submit", submit)
    out = repo.parent / "mixed"
    assert ci.main([str(repo), "-o", str(out), "--advisories", str(db), "--mitigations", str(policy),
                    "--releases", str(repo.parent / "releases.json"), "--github-draft",
                    "--verify-image", "sha256:" + "a" * 64, "--fail-on", "never"]) == 0
    data, page = _brief(out)
    assert data["delivery"] == "created" and data["verification"] == "passed"
    assert data["scan_exit_code"] == 0 and not data["policy_triggered"]
    assert data["counts"]["affected_instances"] == 2 and data["counts"]["critical"] == 1
    other, proposed = data["entries"]
    assert (other["purl"], other["action"], other["candidate_version"]) == (control["purl"], "contain", None)
    assert proposed["project_index"] != other["project_index"] and proposed["action"] == "verify_update"
    assert proposed["candidate_version"] == "1.3.0"
    assert data["guidance"]["contain"] in page and data["guidance"]["verify_update"] in page
    assert "A draft does not close the risk" in page and "separate evidence" in page
    assert "Private containment note" not in page and "leaf" not in page and "1.3.0" not in page
    # Also model a reviewed path to the unpatched copy. The draft only tests the other service.
    reviewed = dict(other, status="reviewed_static_path", is_reachable=None, runtime_proven=False)
    counts = dict(data["counts"], critical_with_path=1, inconclusive=1)
    mixed = dict(data, entries=[reviewed, proposed], counts=counts)
    for brief in (data, mixed, dict(mixed, coverage="complete_for_inputs")):
        assert next_step(brief) == "Test a temporary restriction, check evidence gaps and rescan all affected copies"
    failed = dict(mixed, delivery=None, verification="failed", scan_exit_code=3)
    assert next_step(failed) == "Investigate the failed or blocked checks"
    assert next_step(dict(mixed, delivery=None, verification="not_run")) == "Resolve gaps in the scan"
    assert snapshot(repo) == original


def test_passing_draft_cannot_clear_a_failed_retry_or_a_remaining_copy(repo, monkeypatch, docker):
    pin = repo / "requirements.txt"
    sibling = repo / "worker" / pin.name
    sibling.parent.mkdir()
    sibling.write_bytes(pin.read_bytes())
    original = snapshot(repo)
    delivered = {}

    def submit(root, proposals, report):
        assert not delivered
        delivered.update({path: after for path, before, after in proposals})
        return {"status": "created"}

    monkeypatch.setattr("scripts.github_pr.submit", submit)
    args = [str(repo), "--advisories", str(repo.parent / "db.json"), "--github-draft",
            "--releases", str(repo.parent / "releases.json"), "--verify-image", "sha256:" + "a" * 64]
    draft = repo.parent / "draft"
    assert ci.main([*args, "-o", str(draft)]) == 0
    data, page = _brief(draft)
    assert data["counts"]["affected_instances"] == 2 and data["delivery"] == "created"
    assert set(delivered) == {pin, sibling}
    checks = read(draft / "verification.json")
    assert checks["before"]["status"] == checks["after"]["status"] == data["verification"] == "passed"
    assert "A draft does not close the risk" in page and "separate evidence" in page
    assert all(f"`{name}.json`" in page for name in ("verification", "summary", "findings"))
    prior = snapshot(draft)

    monkeypatch.setattr("scripts.isolated_tests.run_checks", lambda *a, **k: {"status": "failed"})
    retry = repo.parent / "retry"
    assert ci.main([*args, "-o", str(retry)]) == 3
    failed, message = _brief(retry)
    assert failed["delivery"] is None and failed["verification"] == "failed"
    assert failed["entries"] == data["entries"] and "did not pass" in message
    assert "Review the draft" not in message and snapshot(repo) == original

    # Simulate a partial merge in a separate checkout. Only the root pin changed.
    merged = shutil.copytree(repo, repo.parent / "merged")
    (merged / pin.name).write_bytes(delivered[pin])
    code, out, summary = run(merged, "--fail-on", "high", name="rescan")
    assert code == 1 and summary["policy"]["triggered"]
    remaining, _ = _brief(out)
    entry, = remaining["entries"]
    assert entry["purl"] == data["entries"][0]["purl"] == data["entries"][1]["purl"]
    assert summary["projects"][entry["project_index"] - 1]["manifest"] == "worker/requirements.txt"
    assert remaining["delivery"] is None and remaining["verification"] == "not_run"
    assert snapshot(draft) == prior and snapshot(repo) == original


@pytest.mark.parametrize("verification", ["passed", "failed", "blocked"])
def test_trusted_automatic_draft_status(repo, monkeypatch, docker, verification):
    ok = verification == "passed"

    def submit(*args):
        assert ok, "No draft may be submitted without successful checks"
        return {"status": "created"}

    monkeypatch.setattr("scripts.github_pr.submit", submit)
    if not ok:
        monkeypatch.setattr("scripts.isolated_tests.run_checks", lambda *a, **k: {"status": verification})
    original = (repo / "requirements.txt").read_bytes()
    out = repo.parent / "draft"
    code = ci.main([str(repo), "-o", str(out), "--advisories", str(repo.parent / "db.json"),
                    "--releases", str(repo.parent / "releases.json"), "--github-draft",
                    "--verify-image", "sha256:" + "a" * 64])
    assert code == (0 if ok else 3)
    data, page = _brief(out)
    entry, = data["entries"]
    assert entry["action"] == "verify_update" and entry["candidate_version"] == "1.3.0"
    assert data["delivery"] == ("created" if ok else None)
    assert data["verification"] == verification and data["policy_triggered"] is False
    if not ok:
        assert next_step(data) == "Investigate the failed or blocked checks"
    assert ("Review the draft" in page) is ok
    assert ("A draft does not close the risk" in page) is ok and "separate evidence" not in page
    assert ("did not pass" in page) is not ok
    assert "A candidate version alone" in page and "rescan all affected copies" in page
    assert ("Keep the original dependencies" in page) is not ok
    if not ok:
        assert "`verification.json`" in page and read(out / "verification.json")["status"] == verification
    assert (repo / "requirements.txt").read_bytes() == original


def _critical_copies(bundle, *, candidate=False, attested=True):
    from tests.test_ci_node_coverage import _DIRECT
    from tests.test_mitigations import _entry, _policy

    for grammar in ("tree_sitter", "tree_sitter_typescript", "tree_sitter_javascript"):
        pytest.importorskip(grammar)
    (bundle.root / "main.cjs").write_text(_DIRECT, encoding="utf-8")
    record, = read(bundle.db)
    record["database_specific"] = {"severity": "CRITICAL"}
    if not candidate:
        record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    write(bundle.db, [record])
    purl = read(bundle.config.parent / "reviewed.json")["targets"][0]["purl"]
    control = _entry(purl=purl, advisory=record["id"], review_by="2030-01-31")
    policy = write(bundle.config.parent / "control.json", _policy(control) if attested else _policy())
    return ["--fail-on", "critical", *bundle.review, "--mitigations", str(policy)]


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_two_copies_keep_one_open_risk_across_control_and_upstream_changes(bundle, monkeypatch, tmp_path):
    clock = _review_clock(monkeypatch)
    original = bundle.db.read_bytes()
    for name, instant, candidate, attested, state, fix, action in (
        ("current", (1, 30), False, True, "active", "no_fix_available", "contain"),
        ("due", (1, 31, 23, 59, 59), False, True, "active", "no_fix_available", "contain"),
        ("expired", (2, 1), False, True, "expired", "unknown", "check_upstream"),
        ("removed", (2, 1), False, False, "none", "unknown", "check_upstream"),
        ("candidate", (2, 2), True, False, "none", "candidate", "verify_update"),
        ("conflict", (1, 31), True, True, "active", "conflicting", "resolve_conflict"),
    ):
        clock.instant = datetime(2030, *instant, tzinfo=timezone.utc)
        bundle.db.write_bytes(original)
        options = _critical_copies(bundle, candidate=candidate, attested=attested)
        out = tmp_path / name
        assert _cli(monkeypatch, bundle.root, bundle.db, out, *options) == 1
        risk, = read(out / "project-0001/open-risks.json")
        assert (risk["status"], risk["mitigation_status"], risk["fix_status"]) == ("open", state, fix)
        brief, page = _brief(out)
        assert brief["scan_exit_code"] == 1 and brief["policy_triggered"] is True
        assert brief["counts"]["critical"] == brief["counts"][action] == 2
        direct, nested = brief["entries"]
        assert (direct["status"], nested["status"]) == ("reviewed_static_path", "unknown")
        assert {direct["component_ref"], nested["component_ref"]} == set(risk["component_refs"])
        assert all((e["fix_status"], e["action"], e["candidate_version"]) ==
                   (fix, action, "1.3.0" if candidate else None) for e in brief["entries"])
        assert ("temporary restriction" in page) == (fix == "no_fix_available")
        assert "payments" not in page and "vendor.invalid" not in page


def test_verified_control_does_not_close_later_partial_scans(repo, checker, monkeypatch):
    from tests import test_ci_flag as flag
    from tests.test_auto_evidence import _brief as application_brief

    clock = _review_clock(monkeypatch)
    (repo / "requirements.txt").write_bytes(flag._PINS)
    (repo / flag._FILE).write_bytes(flag._BEFORE)
    (repo / "app.py").write_bytes(b"import demo\ndemo.run()\n")
    record = flag._advisory()
    record["database_specific"]["severity"] = "CRITICAL"
    db = write(repo.parent / "osv.json", [record])
    policy = flag._policy(repo, flag._entry(review_by="2030-01-31"))
    flag._rule(repo)
    experiment, summary, control = flag._run(repo, "--verify-image", flag.IMAGE, "--apply")
    assert checker.copies == [flag._BEFORE, flag._AFTER] and control["status"] == "applied"
    assert summary["verification"] == "passed" and control["effect"] == "unverified"
    flag._assert_open(experiment)
    saved = snapshot(experiment)
    (repo / "requirements.txt").write_bytes(flag._PINS + b"sibling==1.0\n")
    sibling = dict(advisory(name="sibling"), id="TEST-2")
    sibling["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    for name, state, fix, action in (
        ("partial", "active", "no_fix_available", "contain"),
        ("expired", "expired", "unknown", "check_upstream"),
        ("updated", "expired", "candidate", "verify_update"),
    ):
        if name == "expired":
            clock.instant = datetime(2030, 2, 1, tzinfo=timezone.utc)
        if name == "updated":
            record["affected"] = advisory()["affected"]
        write(db, [record, sibling])
        out = repo.parent / name
        assert _cli(monkeypatch, repo, db, out, "--mitigations", str(policy),
                    "--require-complete", "--fail-on", "critical") == 3
        data = application_brief(monkeypatch, repo, out)
        assert data["coverage"] == "partial" and data["policy_triggered"] and data["scan_exit_code"] == 3
        assert data["verification"] == "not_run" and data["counts"]["inconclusive"] == 2
        main, other = data["entries"]
        assert (main["fix_status"], main["action"]) == (fix, action)
        assert other["fix_status"] == "unknown" and other["action"] == "check_upstream"
        risks = read(out / "project-0001/open-risks.json")
        assert len(risks) == 2 and all(r["status"] == "open" for r in risks)
        assert next(r for r in risks if r["purl"] == flag._PURL)["mitigation_status"] == state
        page = (out / "sca-brief.html").read_text(encoding="utf-8")
        assert page.count('href="#control-review"') == int(name == "partial")
        if name == "partial":
            _check_control_advice(out, monkeypatch)
    assert snapshot(experiment) == saved and (repo / flag._FILE).read_bytes() == flag._AFTER
    assert checker.copies == [flag._BEFORE, flag._AFTER]


def _check_control_advice(out, monkeypatch):
    import requests

    from scripts import ai_review, ci_explain, gitlab_sca
    from tests.test_ci_explain import KEY

    calls = []

    def post(session, url, **kwargs):
        assert kwargs["timeout"] == (10, 10)
        calls.append(url)
        raise requests.Timeout("private-timeout")

    def opinion(provider, body, packet, timeout):
        assert "control-review" not in json.dumps(body) and "example-team" not in json.dumps(body)
        calls.append(provider)
        return ci_explain._assessment({"focus": "monitor_fix_hints", "evidence_ids": ["e1", "e2", "e3"],
                                      "next_steps": []}, packet, KEY)

    for mode in ("missing", "timeout", "opinion"):
        report = shutil.copytree(out, out.parent / ("review-" + mode))
        before = snapshot(report)
        args = [str(report), "3", "openai", "offline-model"]
        calls.clear()
        with monkeypatch.context() as context:
            for _, variable in ai_review.PROVIDERS.values():
                context.delenv(variable, raising=False)
            context.setenv("DEPREACH_AI_TRUSTED_PUSH", "1")
            context.setattr(requests.Session, "post", post)
            if mode == "missing":
                with pytest.raises(ValueError):
                    gitlab_sca._review_dependencies(args, io.BytesIO(b"\n"))
                assert not calls and snapshot(report) == before
                continue
            if mode == "opinion":
                context.setattr(ci_explain, "_ask", opinion)
            status = gitlab_sca._review_dependencies(args, io.BytesIO((KEY + "\n").encode()))
        assert status == (3 if mode == "timeout" else 0) and len(calls) == 1
        advice = read(report / "ai-review.json")
        assert advice["scan_exit_code"] == 3 and advice["scan_unchanged"] is True
        assert advice["advisory_only"] and advice["omitted"] == {"limit": 1}
        entry, = advice["entries"]
        assert ("opinion" in entry) == (mode == "opinion")
        assert all(path.read_bytes() == raw for path, raw in before.items())


@pytest.mark.parametrize("mode,status", [
    ("transitive", "reachable"), ("unresolved", "unknown"), ("unused", "no_path_found"),
])
def test_gradle_brief_reviews_only_the_selected_runtime_copy(tmp_path, offline, mode, status):
    from tests.test_jvm_gradle import _prepare

    args = _prepare(tmp_path, mode=mode)
    assert ci.main(args) == 1
    out = Path(args[-1])
    row, = read(out / "findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    proof = row["jvm_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    instances = {item["status"]: item["component_ref"] for item in row["gradle_build_evidence"]["instances"]}
    assert instances == {"selected": "depreach:gradle:3", "other_configuration": "depreach:gradle:2"}
    before = snapshot(out)
    assert sca_brief.main([str(out)]) == 0
    brief = read(out / "sca-brief.json")
    sca_brief._validate_decision(brief)
    assert all(path.read_bytes() == raw for path, raw in before.items())
    assert brief["scan_exit_code"] == 1 and brief["policy_triggered"] is True
    assert len(brief["entries"]) == 2 and not brief["omitted"]
    by_ref = {entry["component_ref"]: entry for entry in brief["entries"]}
    selected, sibling = by_ref[instances["selected"]], by_ref[instances["other_configuration"]]
    assert selected["purl"] == sibling["purl"] == row["purl"]
    assert selected["runtime_proven"] is sibling["runtime_proven"] is False
    assert selected["status"] == status and selected["is_reachable"] is proof["is_reachable"]
    assert brief["counts"]["inconclusive"] == (2 if mode == "unresolved" else 1)
    assert sibling["status"] == "unknown" and sibling["is_reachable"] is None


@pytest.mark.parametrize("mode", ["peer", "peer_gap"])
def test_deno_brief_leaves_the_unreviewed_peer_unknown(tmp_path, offline, mode):
    from tests.test_ci_deno_calls import _scan, build

    out = tmp_path / "out"
    _scan(build(tmp_path, mode=mode), out)
    row, = read(out / "findings.json")
    proof = row["deno_call_evidence"]
    assert "unreviewed_instances" in proof["reasons"] and len(row["component_refs"]) == 2
    assert sca_brief.main([str(out)]) == 0
    brief = read(out / "sca-brief.json")
    sca_brief._validate_decision(brief)
    witnessed = {item["component_ref"] for item in proof["witnesses"]}
    assert len(witnessed) == int(mode == "peer")
    assert {item["component_ref"] for item in brief["entries"]} == set(row["component_refs"])
    for item in brief["entries"]:
        covered = item["component_ref"] in witnessed
        assert item["status"] == ("reachable" if covered else "unknown")
        assert item["is_reachable"] is (True if covered else None)
        assert item["runtime_proven"] is False


@pytest.mark.parametrize("damage", ["missing", "duplicate", "foreign"])
def test_negative_gradle_brief_requires_one_bound_runtime_copy(tmp_path, offline, damage):
    from tests.test_jvm_gradle import _prepare
    from tests.test_shadow_candidates import _rewrite

    args = _prepare(tmp_path, mode="unused")
    assert ci.main(args) == 1
    out = Path(args[-1])
    rows = read(out / "findings.json")
    row, = rows
    test, runtime = row["gradle_build_evidence"]["instances"]
    assert row["jvm_call_evidence"]["status"] == "no_path_found"
    if damage == "missing":
        runtime.update(status="other_configuration", steps=[])
        del runtime["jar_sha256"]
    elif damage == "duplicate":
        test.update(runtime, component_ref=test["component_ref"])
    else:
        runtime["component_ref"] = "depreach:gradle:1"
    _rewrite(out, rows)
    saved = snapshot(out)
    assert sca_brief.main([str(out)]) == 4
    assert snapshot(out) == saved and not list(out.glob("sca-brief.*"))
    assert read(out / "summary.json")["exit_code"] == 1


@pytest.mark.parametrize("mode,selected_status", [("unused", "no_path_found"), ("transitive", "reachable")])
def test_gradle_scope_stays_local_to_the_brief(tmp_path, monkeypatch, offline, mode, selected_status):
    from scripts import ci_explain
    from tests.test_ci_explain import mock_provider
    from tests.test_jvm_gradle import _prepare

    args = _prepare(tmp_path, mode=mode)
    assert ci.main(args) == 1
    out = Path(args[-1])
    assert sca_brief.main([str(out), "--calls-root", args[0], "--calls-revision", "a" * 40]) == 0
    before = snapshot(out)
    brief = read(out / "sca-brief.json")
    sca_brief._validate_decision(brief)
    assert brief["coverage"] == "partial" and brief["scan_exit_code"] == 1 and brief["policy_triggered"]
    assert "only the selected Gradle runtime" in (out / "sca-brief.md").read_text(encoding="utf-8")
    page = (out / "sca-brief.html").read_text(encoding="utf-8")
    cards = [part.split("</article>", 1)[0] for part in page.split("<article>")[1:]]
    for item in brief["entries"]:
        assert item["gradle_review_ref"] == "depreach:gradle:3"
        selected = item["component_ref"] == item["gradle_review_ref"]
        card, = [part for part in cards if item["component_ref"] in part]
        status = selected_status if selected else "unknown"
        assert item["status"] == status and f"Target review \u00b7 {status}</p>" in card
        assert ("Selected Gradle runtime installation." if selected else "Outside the reviewed classpath.") in card
    stale = read(out / "sca-brief.json")
    stale["entries"][0]["gradle_review_ref"] = "depreach:gradle:2"
    assert next_step(stale) == sca_brief._UNAVAILABLE
    answer = dict(focus="check_each_instance", evidence_ids=["e1", "e2", "e3"], next_steps=["monitor_fix_hints"])
    calls = mock_provider(monkeypatch, "openai", answer)
    for scope in ("reachability", "dependencies"):
        dest, html = tmp_path / (scope + ".json"), tmp_path / (scope + ".html")
        assert ci_explain.main([str(out), "--scope", scope, "--provider", "openai", "--model", "offline-model",
                                "--output", str(dest), "--html", str(html)]) == 0
        data = read(dest)
        assert data["scan_exit_code"] == 1 and data["scan_unchanged"] is True
        if scope == "reachability":
            assert not calls and not data["entries"] and data["omitted"] == {"unreviewed_finding": 1}
        else:
            body, = calls
            entry, = data["entries"]
            assert json.loads(body["input"]) == dict(scope="dependency_paths_only", includes_code=False, evidence=[
                dict(id="e1", kind="dependency_paths", value=dict(
                    instances=2, direct=0, transitive=0, unknown=2, max_depth=0, alternate_parents=False)),
                dict(id="e2", kind="remediation_signals", value=dict(
                    fix_hints=0, inventory_complete=False, lookup_complete=True)),
                dict(id="e3", kind="dependency_limits", value=dict(runtime_verified=False, fix_verified=False)),
            ])
            assert "Runtime exposure remains unverified" in entry["opinion"]["summary"]
        exposed = json.dumps(calls) + json.dumps(data) + html.read_text(encoding="utf-8")
        assert all(value not in exposed for value in (
            "runtimeClasspath", "testCompileClasspath", "depreach:gradle:", "org.example", "TEST-JAVA",
            "sample/Codec", "no_path_found", "never execute this build", "pkg:maven/",
        ))
    assert snapshot(out) == before


def _target_scan(tmp_path, case):
    root = tmp_path / "checkout"
    root.mkdir()
    package = {"name": "app", "dependencies": {"leaf": "^1.0.0", "parent": "2.0.0"}}
    write(root / "package.json", package)
    write(root / "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": package, "node_modules/leaf": {"version": "1.0.0"},
        "node_modules/parent": {"version": "2.0.0", "dependencies": {"leaf": "^1.1.0"}},
        "node_modules/parent/node_modules/leaf": {"version": "1.1.0"},
    }})
    (root / "app.js").write_bytes(b"require('leaf').run();\n")
    record = advisory("npm", "leaf", "1.1.0")
    records = [record]
    if case == "same":
        record["affected"][0]["versions"] = ["1.1.0"]
    elif case == "different":
        records.append(dict(id="TEST-2", affected=[
            dict(package={"ecosystem": "npm", "name": "leaf"}, versions=["1.1.0"]),
        ]))
    elif case == "missing":
        record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    else:
        assert case == "alternative"
        record["affected"][0]["ranges"][0]["events"][1]["fixed"] = "1.2.0"
    write(tmp_path / "db.json", records)
    code, out, summary = run(root, "--fail-on", "any")
    assert code == summary["exit_code"] == 1 and summary["policy"]["triggered"] is True
    return root, out


@pytest.mark.parametrize("case", ["same", "different", "missing"])
def test_target_finding_is_distinct_from_missing_version_evidence(tmp_path, case, monkeypatch, capsys):
    root, out = _target_scan(tmp_path, case)
    before = snapshot(out), snapshot(root)
    assert sca_brief.main([str(out), "--calls-root", str(root), "--calls-revision", "a" * 40]) == 0
    plan = read(out / "project-0001/plan.json")
    source, target = sorted(read(out / "project-0001/open-risks.json"), key=lambda r: r["purl"])
    assert source["purl"] == "pkg:npm/leaf@1.0.0" and target["purl"] == "pkg:npm/leaf@1.1.0"
    assert (source["advisory"] != target["advisory"]) is (case == "different")
    rejected = case != "missing"
    action, = [a for a in plan["actions"] if a["purl"] == source["purl"]]
    assert action["status"] == source["plan_status"] == (
        "candidate_has_findings" if rejected else "no_version_evidence")
    assert action["candidate_version"] is source["candidate_version"] is None
    assert source["next_action"]["kind"] == ("review_affected_target" if rejected else "check_upstream")
    assert target["next_action"]["kind"] == "check_upstream"
    brief = read(out / "sca-brief.json")
    assert brief["scan_exit_code"] == 1 and brief["policy_triggered"] is True
    assert brief["counts"]["verify_update"] == 0 and len(brief["entries"]) == 2
    assert all(r["candidate_version"] is None and r["fix_status"] == "unknown" for r in brief["entries"])
    first, second = sorted(brief["entries"], key=lambda r: r["purl"])
    assert first["action"] == source["next_action"]["kind"] and second["action"] == "check_upstream"
    assert first.get("plan_status") == ("candidate_has_findings" if rejected else None)
    assert "plan_status" not in second and brief["counts"]["review_affected_target"] == int(rejected)
    guidance = brief["guidance"]["review_affected_target"]
    for extension in ("md", "html"):
        page = (out / ("sca-brief." + extension)).read_text(encoding="utf-8")
        assert page.count(guidance) == int(rejected)
        assert brief["guidance"]["verify_update"] not in page
    step = sca_brief.NEXT_STEPS["review_affected_target" if rejected else "inconclusive"]
    assert next_step(brief) == step
    assert _stdin(monkeypatch, capsys, (out / "sca-brief.json").read_bytes()) == (0, step + "\n")
    assert snapshot(root) == before[1] and all(path.read_bytes() == raw for path, raw in before[0].items())


def test_affected_target_requires_consistent_v1_evidence(tmp_path):
    _, out = _target_scan(tmp_path, "same")
    brief, _ = _brief(out)
    first, second = sorted(brief["entries"], key=lambda r: r["purl"])
    unmarked = {k: v for k, v in first.items() if k != "plan_status"}
    counts = {k: v for k, v in brief["counts"].items() if k != "review_affected_target"}
    for broken in (dict(brief, entries=[first]), dict(brief, counts=counts),
                   dict(brief, entries=[unmarked, second]),
                   dict(brief, entries=[dict(first, plan_status="review_candidate"), second]),
                   dict(brief, entries=[dict(first, fix_status="candidate", candidate_version="1.1.0"), second]),
                   dict(brief, counts=dict(counts, review_affected_target=True))):
        assert next_step(broken) == sca_brief._UNAVAILABLE
    legacy = dict(brief, entries=[dict(unmarked, action="check_upstream"), second],
                  counts=dict(counts, check_upstream=2))
    assert next_step(legacy) == sca_brief.NEXT_STEPS["inconclusive"]
    assert "review_affected_target" not in legacy["counts"]


def test_alternative_target_requires_separate_verification(tmp_path):
    root, out = _target_scan(tmp_path, "alternative")
    assert sca_brief.main([str(out), "--calls-root", str(root), "--calls-revision", "a" * 40]) == 0
    brief = read(out / "sca-brief.json")
    assert brief["counts"]["review_affected_target"] == 0 and brief["counts"]["verify_update"] == 2
    assert all(r["candidate_version"] == "1.2.0" and r["action"] == "verify_update"
               and "plan_status" not in r for r in brief["entries"])
    assert next_step(brief) == sca_brief.NEXT_STEPS["inconclusive"]
    assert brief["scan_exit_code"] == 1 and brief["verification"] == "not_run"


def _go_direct_capture(tmp_path, version="v1.2.3"):
    from tests.test_ci_go_calls import _APP, _CODEC, _advisory, _fixture, _save
    from tests.test_ci_go_list import _package

    source = b'package main\nimport "example.org/leaf/codec"\nfunc main() {\n    codec.Writer{}.Encode()\n}\n'
    library = b"package codec\ntype Writer struct{}\nfunc (Writer) Encode() {}\n"
    records = [_package(_CODEC, version=version), _package(_APP, [_CODEC], root=True)]
    _, calls, review = _fixture()
    calls["files"] = [calls["files"][0], calls["files"][-1]]
    calls["functions"] = [calls["functions"][0], calls["functions"][-1]]
    calls["functions"][0]["calls"] = [{"package": _CODEC, "symbol": "Writer.Encode", "line": 4}]
    for record, capture, name, data in zip(records, calls["files"], ("codec.go", "main.go"), (library, source)):
        record["GoFiles"] = [name]
        capture.update(file=name, sha256=sha256(data).hexdigest())
    calls["functions"][0]["file"] = "main.go"
    calls["functions"][1]["file"] = "codec.go"
    review["targets"][0].update(calls["files"][0], purl="pkg:golang/example.org/leaf@" + version)
    advisory = _advisory()
    advisory["affected"][0].update(versions=["1.2.3", "1.2.4"], ecosystem_specific={"imports": [{"path": _CODEC}]})
    args = _save(tmp_path, records, calls, review, advisory=advisory)
    (Path(args[0]) / "main.go").write_bytes(source)
    return args


@pytest.mark.parametrize("version", ["v1.2.3", "v1.2.4"])
def test_go_minimum_import_and_typed_call_are_distinct(tmp_path, version):
    from scripts import evaluate_ci
    from tests.test_ci_go_calls import _APP, _CODEC

    args = _go_direct_capture(tmp_path, version)
    database = Path(args[3])
    selected = Path(args[0])
    source = (selected / "main.go").read_bytes()
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "main.go").write_bytes(source)
    (plain / "go.mod").write_bytes(b"module example.org/application\n\ngo 1.22\n\nrequire example.org/leaf v1.2.3\n")
    listing = shutil.copytree(selected, tmp_path / "listing")
    for root in (plain, listing, selected):
        job = evaluate_ci._gitlab_job(root, database, review=args[4:8] if root == selected else ())
        brief = evaluate_ci._gitlab_report(job)
        project, = read(job / "summary.json")["projects"]
        row, = read(job / "findings.json")
        item, = brief["entries"]
        assert brief["scan_exit_code"] == 1 and brief["policy_triggered"] and item["runtime_proven"] is False
        if root == selected:
            assert item["application"] == {"kind": "package_call", "sites": [
                dict(package=_CODEC, symbol=_CODEC + ".Writer.Encode", file="main.go", line=4,
                     source_sha256=sha256(source).hexdigest())]}
            assert "main.go:4" in (job / "sca-brief.html").read_text(encoding="utf-8")
        else:
            assert item["application"] == {"kind": "unsupported", "sites": []}
        if root == plain:
            assert project["inventory_reasons"] == ["go_requirements_are_minimum_versions"]
            assert item["purl"] == "pkg:golang/example.org/leaf@v1.2.3"
            assert "go_package_evidence" not in row and "go_call_evidence" not in row
            assert item["status"] == "unsupported" and item["is_reachable"] is None
            continue
        assert project["provider"] == "go-list" and project["completeness"] == "complete"
        assert item["purl"] == "pkg:golang/example.org/leaf@" + version
        assert item["component_ref"] == "go-import:" + _CODEC
        assert row["go_package_evidence"]["imported_refs"] == [item["component_ref"]]
        if root == listing:
            assert "go_call_evidence" not in row and item["status"] == "unsupported"
            continue
        witness, = row["go_call_evidence"]["witnesses"]
        caller, target = witness["steps"]
        assert caller == dict(package=_APP, symbol="main", line=3, call_line=4, sha256=sha256(source).hexdigest())
        assert target["package"] == _CODEC and target["symbol"] == "Writer.Encode"
        assert item["status"] == "reachable" and item["is_reachable"] is True


@pytest.mark.parametrize("case", ["changed", "different_version", "replace", "competing", "extra_source",
                                  "workspace", "dispatch", "mixed", "past_end"])
def test_go_entry_site_requires_an_unchanged_unambiguous_capture(tmp_path, case):
    from scripts import evaluate_ci
    from tests.test_go_capture import _seal

    args = _go_direct_capture(tmp_path)
    root = Path(args[0])
    listing = root / "go-deps.json"
    records = read(listing)
    if case in ("dispatch", "mixed", "past_end"):
        calls, review = read(Path(args[5])), read(Path(args[7]))
        main = calls["functions"][0]
        if case == "past_end":
            main["calls"][0]["line"] = 900
        else:
            main["gaps"] = ["interface_dispatch"]
            if case == "dispatch":
                main["calls"] = []
        _seal(records, calls, review)
        write(Path(args[5]), calls)
        write(Path(args[7]), review)

    def change():
        if case == "changed":
            path = root / "main.go"
            path.write_bytes(path.read_bytes().replace(b"Encode", b"Decode"))
        elif case == "different_version":
            records[0]["Module"]["Version"] = "v1.2.4"
            write(listing, records)
        elif case == "replace":
            records[0]["Module"]["Replace"] = {"Path": "../other"}
            write(listing, records)
        elif case == "competing":
            records.append(dict(records[0], Module={"Path": "example.org/leaf/codec", "Version": "v1.0.0"}))
            write(listing, records)
        elif case == "extra_source":
            (root / "second.go").write_bytes(b"package main\n")
        elif case == "workspace":
            (root / "go.work").write_bytes(b"use .\n")

    job = evaluate_ci._gitlab_job(root, Path(args[3]), review=args[4:8], before_brief=change)
    brief = evaluate_ci._gitlab_report(job)
    item, = brief["entries"]
    assert item["status"] == ("unknown" if case == "dispatch" else "reachable")
    assert item["application"]["kind"] in ("unknown", "unsupported") and not item["application"]["sites"]
    assert item["runtime_proven"] is False and brief["scan_exit_code"] == 1
    assert brief["counts"]["package_call"] == 0
    assert brief["application_calls"]["projects"][0]["gaps"]


def _go_pair(tmp_path, *, reverse=False, both=False):
    """Two similar module paths and the same API. Only the named import is called."""
    from tests.test_ci_go_list import _CODEC, _advisory, _package
    from tests.test_go_capture import _seal

    args = _go_direct_capture(tmp_path)
    root = Path(args[0])
    listing, database = root / "go-deps.json", Path(args[3])
    records, calls, review = read(listing), read(Path(args[5])), read(Path(args[7]))
    peer = "example.org/leaf-extra/codec"
    records.insert(1, dict(_package(peer, version="v1.0.7"), GoFiles=["codec.go"]))
    records[-1]["Imports"].append(peer)
    called, other = (peer, _CODEC) if reverse else (_CODEC, peer)
    source = (f'package main\nimport api "{called}"\nimport _ "{other}"\n'
              'func main() {\n    api.Writer{}.Encode()\n}\n').encode()
    (root / "main.go").write_bytes(source)
    calls["files"][-1]["sha256"] = sha256(source).hexdigest()
    calls["files"].append(dict(calls["files"][0], package=peer))
    calls["functions"].append(dict(calls["functions"][1], package=peer))
    calls["functions"][0].update(line=4, calls=[dict(package=called, symbol="Writer.Encode", line=5)])
    second = _advisory()
    second["id"] = "TEST-GO-2"
    second["affected"][0]["package"]["name"] = "example.org/leaf-extra"
    second["affected"][0].update(versions=["1.0.7"], ecosystem_specific={"imports": [{"path": peer}]})
    if reverse:
        review["targets"][0].update(package=peer, advisory=second["id"], purl="pkg:golang/example.org/leaf-extra@v1.0.7")
    first, = read(database)
    write(database, [first, second] if both else [second if reverse else first])
    _seal(records, calls, review)
    for path, data in ((listing, records), (Path(args[5]), calls), (Path(args[7]), review)):
        write(path, data)
    return args


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("both", [False, True])
def test_go_entry_and_peer_are_independently_attributable(tmp_path, reverse, both):
    from scripts import evaluate_ci

    args = _go_pair(tmp_path, reverse=reverse, both=both)
    root = Path(args[0])
    job = evaluate_ci._gitlab_job(root, Path(args[3]), review=args[4:8])
    project, = read(job / "summary.json")["projects"]
    assert project["go_imports"]["external_packages"] == 2 and not project["go_calls"]["reasons"]
    assert project["go_calls"]["status"] == ("incomplete" if both else "analyzed")
    rows = read(job / "findings.json")
    selected, = [r for r in rows if r["go_call_evidence"]["witnesses"]]
    witness, = selected["go_call_evidence"]["witnesses"]
    entry, target = witness["steps"]
    called = "example.org/leaf-extra/codec" if reverse else "example.org/leaf/codec"
    assert entry["sha256"] == sha256((root / "main.go").read_bytes()).hexdigest() and entry["call_line"] == 5
    assert target["package"] == called and target["symbol"] == "Writer.Encode"
    assert selected["purl"] == ("pkg:golang/example.org/leaf-extra@v1.0.7" if reverse
                                else "pkg:golang/example.org/leaf@v1.2.3")
    assert witness["component_ref"] == "go-import:" + called
    brief = evaluate_ci._gitlab_report(job)
    assert len(brief["entries"]) == len(rows) == 1 + both
    for item in brief["entries"]:
        matched = item["component_ref"] == witness["component_ref"]
        assert item["status"] == ("reachable" if matched else "unsupported")
        assert item["runtime_proven"] is False
        if matched:
            assert item["application"] == {"kind": "package_call", "sites": [
                dict(package=called, symbol=called + ".Writer.Encode", file="main.go", line=5,
                     source_sha256=entry["sha256"])]}
        else:
            assert item["application"] == {"kind": "unknown", "sites": []}
    assert brief["counts"]["package_call"] == 1 and brief["scan_exit_code"] == 1
    assert brief["application_calls"]["projects"][0]["gaps"] == []


@pytest.mark.parametrize("case", ["changed_source", "dispatch", "listing", "replaced", "indirect"])
def test_go_peer_never_receives_an_unbound_witness(tmp_path, case):
    from scripts import evaluate_ci
    from tests.test_go_capture import _seal

    args = _go_pair(tmp_path, both=True)
    root = Path(args[0])
    listing = root / "go-deps.json"
    records, calls, review = read(listing), read(Path(args[5])), read(Path(args[7]))
    if case == "dispatch":
        calls["functions"][0]["gaps"] = ["interface_dispatch"]
    elif case == "replaced":
        records[1]["Module"]["Replace"] = {"Path": "example.org/other", "Version": "v1.0.0"}
    elif case == "indirect":
        records[-1]["Imports"].remove(records[0]["ImportPath"])
        records[1]["Imports"].append(records[0]["ImportPath"])
    _seal(records, calls, review)
    for path, data in ((listing, records), (Path(args[5]), calls), (Path(args[7]), review)):
        write(path, data)
    if case in ("replaced", "indirect"):
        assert ci.main(args) == 4
        assert not (tmp_path / "report" / "findings.json").exists()
        return

    def change():
        if case == "changed_source":
            (root / "main.go").write_bytes(b"package main\nfunc main() {}\n")
        if case == "listing":
            records[1]["Module"]["Version"] = "v1.0.8"
            write(listing, records)

    job = evaluate_ci._gitlab_job(root, Path(args[3]), review=args[4:8], before_brief=change)
    brief = evaluate_ci._gitlab_report(job)
    assert brief["scan_exit_code"] == 1 and brief["counts"]["package_call"] == 0
    assert sorted(e["status"] for e in brief["entries"]) == ["reachable", "unsupported"]
    assert all(not e["application"]["sites"] for e in brief["entries"])
