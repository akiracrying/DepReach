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
from tests.test_gitlab_sca import _scan_args, prepared_npm_example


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


def test_sibling_mitigation_refresh_at_utc_midnight(tmp_path, monkeypatch, capsys):
    from tests.test_auto_evidence import _brief as application_brief
    from tests.test_mitigations import _entry, _policy

    clock = _review_clock(monkeypatch)
    root = tmp_path / "checkout"
    root.mkdir()
    package = {"name": "app", "dependencies": {"left": "1.0.0", "right": "1.0.0"}}
    packages = {"": package}
    for parent, version in (("left", "1.2.0"), ("right", "2.0.0")):
        path = f"node_modules/{parent}"
        packages[path] = {"version": "1.0.0", "dependencies": {"leaf": "^" + version}}
        packages[path + "/node_modules/leaf"] = {"version": version}
    write(root / "package.json", package)
    write(root / "package-lock.json", {"lockfileVersion": 3, "packages": packages})
    record = advisory("npm", "leaf", "1.3.0")
    record["affected"][0]["ranges"][0]["events"].append({"introduced": "2.0.0"})
    write(tmp_path / "db.json", [record])
    control = _entry(purl="pkg:npm/leaf@2.0.0", advisory=record["id"], review_by="2030-01-31")
    policy = write(tmp_path / "private-policy.json", _policy(control))

    def scan(name):
        code, out, summary = run(root, "--fail-on", "high", "--mitigations", str(policy), name=name)
        assert code == 1 and summary["policy"]["triggered"]
        return out

    def check(out, state, fix, action):
        risks = read(out / "project-0001/open-risks.json")
        assert {r["mitigation_status"] for r in risks} == {"none", state}
        data = application_brief(monkeypatch, root, out)
        assert data["schema_version"] == 1 and data["scan_exit_code"] == 1 and data["policy_triggered"]
        assert data["counts"]["affected_instances"] == 2 and data["counts"]["verify_update"] == 1
        left, right = sorted(data["entries"], key=lambda e: e["component_ref"])
        assert left["advisory"] == right["advisory"]
        assert left["component_ref"] == "npm-instance:node_modules/left/node_modules/leaf"
        assert right["component_ref"] == "npm-instance:node_modules/right/node_modules/leaf"
        assert (left["purl"], left["fix_status"], left["action"], left["candidate_version"]) == (
            "pkg:npm/leaf@1.2.0", "candidate", "verify_update", "1.3.0")
        assert (right["purl"], right["fix_status"], right["action"], right["candidate_version"]) == (
            control["purl"], fix, action, None)
        exports = "".join((out / f"sca-brief.{suffix}").read_text(encoding="utf-8")
                          for suffix in ("json", "md", "html"))
        for private in (control["owner"], control["reference"], control["measures"][0], control["review_by"],
                        policy.name, "mitigations_sha256", sha256(policy.read_bytes()).hexdigest()):
            assert private not in exports

    check(scan("due"), "active", "no_fix_available", "contain")
    delayed = scan("delayed")
    saved = snapshot(delayed)
    clock.instant = datetime(2030, 2, 1, tzinfo=timezone.utc)
    capsys.readouterr()
    assert sca_brief.main([str(delayed)]) == 4 and snapshot(delayed) == saved
    assert capsys.readouterr() == ("", "")
    check(scan("refreshed"), "expired", "unknown", "check_upstream")


@pytest.mark.parametrize("due", [True, False])
def test_review_deadline_during_brief_render(repo, monkeypatch, capsys, due):
    from tests.test_mitigations import _entry, _policy

    clock = _review_clock(monkeypatch)
    control = _entry(purl="pkg:pypi/demo@1.2.0", advisory="TEST-1",
                     review_by="2030-01-31" if due else "2030-02-01")
    policy = write(repo.parent / "private.json", _policy(control))
    code, out, _ = run(repo, "--fail-on", "high", "--mitigations", str(policy))
    assert code == 1
    original = snapshot(out)
    render = sca_brief._markdown

    def midnight(brief):
        assert brief["entries"][0]["action"] == "resolve_conflict"
        clock.instant = datetime(2030, 2, 1, tzinfo=timezone.utc)
        return render(brief)

    monkeypatch.setattr(sca_brief, "_markdown", midnight)
    capsys.readouterr()
    assert sca_brief.main([str(out)]) == (4 if due else 0)
    assert capsys.readouterr() == ("", "")
    assert clock.instant.month == 2
    if due:
        assert snapshot(out) == original
    else:
        assert read(out / "sca-brief.json")["entries"][0]["action"] == "resolve_conflict"


def test_comparison_rechecks_active_assessment_after_utc_rollover(repo, monkeypatch, capsys):
    from scripts import ci_diff
    from tests.test_mitigations import _entry, _policy

    clock = _review_clock(monkeypatch)
    control = _entry(purl="pkg:pypi/demo@1.2.0", advisory="TEST-1", review_by="2030-01-31")
    policy = write(repo.parent / "private.json", _policy(control))

    def job(name, revision, *options):
        code, out, _ = run(repo, "--fail-on", "high", *options, name=name)
        assert code == 1
        assert sca_brief.main([str(out), "--calls-root", str(repo), "--calls-revision", revision]) == 0
        return _job_pins(out, revision)

    previous = job("before", "a" * 40, "--mitigations", str(policy))
    current = job("after", "b" * 40)
    capsys.readouterr()
    assert _root_check(capsys, previous, current, 0)["remaining_findings"] == 1
    compare = ci_diff.compare_runs

    def midnight(*args):
        diff = compare(*args)
        clock.instant = datetime(2030, 2, 1, tzinfo=timezone.utc)
        return diff

    monkeypatch.setattr(ci_diff, "compare_runs", midnight)
    assert _root_check(capsys, previous, current, 3)["reasons"] == ["observation_unverified"]
    assert clock.instant.month == 2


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


def _mixed_observation(directory, variant, revision):
    from scripts import evaluate_ci
    from tests.test_gitlab_sca import _mixed_job_variant, _mixed_service_checkout, npm_project

    if variant in ("original", "updated", "updated-missing"):
        return _mixed_job_variant(directory, variant, revision=revision)
    root, database = _mixed_service_checkout(directory)
    npm_project(root / "web", version="1.3.0")
    manifest = root / "api/requirements.txt"
    if variant == "clean":
        manifest.write_bytes(b"demo==1.2.0\n")
    elif variant == "unresolved":
        manifest.write_bytes(b"-r missing.txt\n")
    elif variant == "moved":
        manifest.rename(root / "api/requirements-prod.txt")
    elif variant == "retired":
        manifest.unlink()
        (root / "api/app.py").unlink()
    else:
        raise AssertionError(variant)
    return evaluate_ci._gitlab_job(root, database, revision=revision)


def test_mixed_brief_zero_findings_cannot_replace_the_previous_scan_roots(tmp_path):
    from scripts import ci_diff, evaluate_ci

    def observation(variant, revision):
        job = _mixed_observation(tmp_path / variant, variant, revision)
        brief = evaluate_ci._gitlab_report(job)
        assert brief["application_calls"]["workflow_revision"] == revision
        return {"summary": read(job / "summary.json"), "findings": read(job / "findings.json")}

    api, web = "api/requirements.txt", "web/package-lock.json"
    old = observation("original", "a" * 40)
    assert [r["manifest"] for r in old["findings"]] == [api, web]
    for variant in ("updated", "clean", "updated-missing", "moved", "retired"):
        current = observation(variant, "b" * 40)
        summary = current["summary"]
        assert summary["exit_code"] == int(variant in ("updated", "moved"))
        assert not summary["skipped"] and summary["findings"] == summary["exit_code"]
        diff = ci_diff.compare_runs(old, current)
        assert diff["same_source"] and not diff["new"]
        if variant in ("updated", "clean"):
            assert summary["projects_scanned"] == 2 and summary["coverage"] == "partial"
            assert diff["comparable"] and not diff["coverage_regressions"] and not diff["uncertain"]
            assert [r["manifest"] for r in diff["resolved"]] == ([web] if variant == "updated" else [api, web])
            assert [r["manifest"] for r in diff["unchanged"]] == ([api] if variant == "updated" else [])
            continue

        assert not diff["comparable"] and not diff["resolved"] and not diff["removed_instances"]
        assert diff["coverage_regressions"] == [{"manifest": api, "reason": "project_missing"}]
        uncertain = {(r["diff_side"], r["manifest"]) for r in diff["uncertain"]}
        assert all(r["diff_reason"] == "coverage_incomplete" for r in diff["uncertain"])
        if variant == "moved":
            assert uncertain == {("base", api), ("base", web), ("head", "api/requirements-prod.txt")}
        else:
            assert uncertain == {("base", api), ("base", web)}
            assert summary["projects_scanned"] == 1 and summary["coverage"] == "complete_for_inputs"
            # Retirement intent is external to discovery and cannot be inferred from an absent path.
            assert (tmp_path / variant / "checkout/api/app.py").exists() is (variant == "updated-missing")


def _job_pins(job, revision, project="42"):
    return [str(job), project, revision, sha256((job / "sca-brief.json").read_bytes()).hexdigest()]


def _root_check(capsys, previous, current, code, *extra):
    args = ["--compare-roots", "--previous", *previous, "--current", *current, *extra]
    assert sca_brief.main(args) == code
    output = capsys.readouterr()
    assert not output.err and "requirements" not in output.out and "demo" not in output.out
    result = json.loads(output.out)
    assert result["status"] == ("comparable" if code == 0 else "coverage_gap")
    if code:
        assert "resolved_findings" not in result
    return result


@pytest.mark.parametrize("old,new,web_update,gap", [
    ("demo==1.0.0\nstable==1.0.0\nmisc>=1", "demo>=1.0.0\nstable==1.0.0\nmisc>=1", False, True),
    ("demo==1.0.0\nstable==1.0.0\n-r other.txt", "-r hidden.txt\nstable==1.0.0", False, True),
    ("demo==1.0.0\nstable==1.0.0\nmisc>=1\n-r other.txt",
     "stable==1.0.0\ndemo>=1.0.0\n-r hidden.txt", False, True),
    ("demo==1.0.0\nstable==1.0.0", "demo==1.3.0\nstable==1.0.0", False, False),
    ("demo==1.0.0\nmisc>=1", "demo==1.0.0\nmisc>=1", True, False),
])
def test_compare_roots_checks_losses_hidden_by_unchanged_requirement_reasons(
        tmp_path, capsys, old, new, web_update, gap):
    from scripts import evaluate_ci
    from tests.test_gitlab_sca import _mixed_service_checkout, npm_project

    def observe(text, revision, update=False):
        root, db = _mixed_service_checkout(tmp_path / revision)
        (root / "api/requirements.txt").write_bytes((text + "\n").encode())
        if update:
            npm_project(root / "web", version="1.3.0")
        job = evaluate_ci._gitlab_job(root, db, revision=revision * 40)
        return _job_pins(job, revision * 40), read(job / "summary.json")

    previous, base = observe(old, "a")
    current, head = observe(new, "b", web_update)
    assert base["projects"][0]["inventory_reasons"] == head["projects"][0]["inventory_reasons"]
    assert base["exit_code"] == head["exit_code"] == 1
    assert (base["findings"], head["findings"]) == (2, 1)
    result = _root_check(capsys, previous, current, 3 if gap else 0)
    if gap:
        assert result["reasons"] == ["uncertain_findings"]
        assert "remaining_findings" not in result
    else:
        assert result["resolved_findings"] == result["remaining_findings"] == 1


@pytest.mark.parametrize("declaration,replacement", [
    (True, ""), (False, ""), (True, "demo-extra==1.3.0\n"), (True, "demo==1.3.0\n"),
])
def test_compare_roots_partial_python_needs_a_replacement_in_the_same_inventory(
        tmp_path, capsys, declaration, replacement):
    from scripts import evaluate_ci
    from tests.test_gitlab_sca import _mixed_service_checkout

    def scan(revision, pin):
        root, db = _mixed_service_checkout(tmp_path / revision)
        (root / "api/requirements.txt").write_bytes((pin + "stable==1.0.0\n").encode())
        if declaration:
            (root / "api/requirements.in").write_bytes(b"demo>=1\n")
        report = evaluate_ci._gitlab_job(root, db, revision=revision * 40)
        summary = read(report / "summary.json")
        api, web = summary["projects"]
        assert api["manifest"] == "api/requirements.txt" and web["manifest"] == "web/package-lock.json"
        assert api["completeness"] == "partial" and api["inventory_reasons"] == ["transitive_closure_not_established"]
        assert summary["exit_code"] == 1
        return _job_pins(report, revision * 40), api

    previous, base = scan("a", "demo==1.0.0\n")
    current, head = scan("b", replacement)
    assert "pkg:pypi/demo@1.0.0" in base["packages"] and "pkg:pypi/demo@1.0.0" not in head["packages"]
    updated = replacement == "demo==1.3.0\n"
    assert ("pkg:pypi/demo@1.3.0" in head["packages"]) == updated
    result = _root_check(capsys, previous, current, 0 if updated else 3)
    if updated:
        assert result["resolved_findings"] == result["remaining_findings"] == 1
    else:
        assert result["reasons"] == ["uncertain_findings"] and "remaining_findings" not in result


def test_compare_roots_checks_full_jobs_without_changing_their_original_gate(tmp_path, capsys):
    old = _mixed_observation(tmp_path / "old", "original", "a" * 40)
    previous = _job_pins(old, "a" * 40)
    original = snapshot(old)
    for variant in ("updated", "clean", "updated-missing", "moved", "retired", "unresolved"):
        job = _mixed_observation(tmp_path / variant, variant, "b" * 40)
        current = _job_pins(job, "b" * 40)
        before = snapshot(job)
        comparable = variant in ("updated", "clean")
        result = _root_check(capsys, previous, current, 0 if comparable else 3)
        assert result["previous_projects"] == 2
        assert result["current_projects"] == (1 if variant in ("updated-missing", "retired") else 2)
        if comparable:
            assert not result["missing_previous_projects"]
            assert result["resolved_findings"] == (1 if variant == "updated" else 2)
            assert result["remaining_findings"] == int(variant == "updated")
        elif variant == "unresolved":
            assert not result["missing_previous_projects"] and "head_package_inventory_missing" in result["reasons"]
        else:
            assert result["missing_previous_projects"] == [1]
            assert result["reasons"] == ["project_missing", "uncertain_findings"]
        assert snapshot(job) == before and snapshot(old) == original


def test_compare_roots_refuses_stale_or_unverified_jobs(tmp_path, capsys, monkeypatch):
    from scripts import ci_diff

    old = _mixed_observation(tmp_path / "old", "original", "a" * 40)
    new = _mixed_observation(tmp_path / "new", "clean", "b" * 40)
    previous, current = _job_pins(old, "a" * 40), _job_pins(new, "b" * 40)
    gap = {"status": "coverage_gap", "reasons": ["observation_unverified"]}
    for index, value in ((0, str(old)), (0, "relative"), (1, "43"), (2, "c" * 40), (2, "a" * 40),
                         (2, "0" * 40), (3, "0" * 64), (3, previous[-1])):
        damaged = current.copy()
        damaged[index] = value
        assert _root_check(capsys, previous, damaged, 3) == gap
    assert _root_check(capsys, previous, current, 3, "--current", *current) == gap
    assert _root_check(capsys, [*previous[:2], "c" * 40, previous[-1]], current, 3) == gap
    for path in (old / "sca-brief.json", old / "summary.json", new / "findings.json",
                 new / "project-0001/sbom.json"):
        raw = path.read_bytes()
        path.write_bytes(raw + b" ")
        assert _root_check(capsys, previous, current, 3) == gap
        path.write_bytes(raw)
    assert _root_check(capsys, previous, current, 0)["resolved_findings"] == 2

    compare = ci_diff.compare_runs

    def change(*args):
        diff = compare(*args)
        (old / "findings.json").write_bytes(b"[]")
        return diff

    monkeypatch.setattr(ci_diff, "compare_runs", change)
    assert _root_check(capsys, previous, current, 3) == gap


def test_compare_roots_cannot_replace_an_observation_with_ai_advice(tmp_path, capsys):
    from scripts import evaluate_ci

    old = _mixed_observation(tmp_path / "old", "original", "a" * 40)
    new = _mixed_observation(tmp_path / "new", "updated-missing", "b" * 40)
    previous, current = _job_pins(old, "a" * 40), _job_pins(new, "b" * 40)
    brief = evaluate_ci._gitlab_report(new)
    assert brief["scan_exit_code"] == 0 and not brief["entries"] and brief["coverage"] == "complete_for_inputs"
    gap = _root_check(capsys, previous, current, 3)
    assert gap["missing_previous_projects"] == [1]
    # Even an untrusted sidecar claiming complete coverage has no role in the comparison.
    write(new / "ai-review.json", {"status": "comparable", "remaining_findings": 0, "resolved_findings": 2})
    assert _root_check(capsys, previous, current, 3) == gap
    assert evaluate_ci._gitlab_report(new) == brief
    (old / "sca-brief.json").rename(old / "ai-review.json")
    assert _root_check(capsys, previous, current, 3) == {
        "status": "coverage_gap", "reasons": ["observation_unverified"]}


def _targeted_observation(directory, variant, revision):
    from scripts import evaluate_ci
    from tests.test_gitlab_sca import _mixed_service_checkout, npm_project

    root, database = _mixed_service_checkout(directory)
    web = root / "web"
    if variant == "update":
        npm_project(web, version="1.3.0")
    lock = read(web / "package-lock.json")
    packages = lock["packages"]
    package = packages[""]
    package["devDependencies"] = {"demo": package["dependencies"].pop("demo")}
    packages["node_modules/wrapper"].pop("dependencies")
    packages["node_modules/demo"].update(dev=True, cpu=["x64"])
    write(web / "package.json", package)
    write(web / "package-lock.json", lock)
    if variant == "snapshot":
        write(database, read(database)[:1])
    target = dict(evaluate_ci._TARGET)
    if variant == "cpu":
        target["target-cpu"] = "arm64"
    options = [arg for key, value in target.items() for arg in ("--" + key, value)]
    if variant == "scope":
        options.append("--omit-dev")
    return evaluate_ci._gitlab_job(root, database, revision=revision, review=options)


def test_compare_roots_distinguishes_an_update_from_a_changed_observation(tmp_path, capsys):
    from scripts import ci_diff, evaluate_ci

    old = _targeted_observation(tmp_path / "old", "original", "a" * 40)
    previous = _job_pins(old, "a" * 40)
    old_summary = read(old / "summary.json")
    rows = read(old / "findings.json")
    python, node = rows
    assert (python["manifest"], node["manifest"]) == ("api/requirements.txt", "web/package-lock.json")
    assert old_summary["exit_code"] == 1
    for variant in ("update", "cpu", "scope", "snapshot"):
        new = _targeted_observation(tmp_path / variant, variant, "b" * 40)
        current = _job_pins(new, "b" * 40)
        summary = read(new / "summary.json")
        brief = evaluate_ci._gitlab_report(new)
        assert brief["scan_exit_code"] == 1 and brief["policy_triggered"]
        assert read(new / "findings.json") == [python]
        assert (summary["advisories"] == old_summary["advisories"]) is (variant != "snapshot")
        assert (summary["target_cpu"] != old_summary["target_cpu"]) is (variant == "cpu")
        assert summary["include_dev"] is (variant != "scope")
        lock = "web/package-lock.json"
        assert ((new.parents[1] / lock).read_bytes() == (old.parents[1] / lock).read_bytes()) is (variant != "update")
        diff = ci_diff.compare_runs({"summary": old_summary, "findings": rows},
                                    {"summary": summary, "findings": [python]})
        assert [row["manifest"] for row in diff["unchanged"]] == [python["manifest"]]
        result = _root_check(capsys, previous, current, 0 if variant == "update" else 3)
        if variant == "update":
            assert [row["manifest"] for row in diff["resolved"]] == [node["manifest"]]
            assert result["resolved_findings"] == result["remaining_findings"] == 1
        else:
            assert not diff["resolved"]
            reason = "advisory_snapshot_changed_or_unknown" if variant == "snapshot" else "scan_scope_changed"
            assert reason in result["reasons"] and "uncertain_findings" in result["reasons"]


def test_compare_roots_keeps_a_matched_service_draft_scoped_to_that_service(prepared_npm_example, capsys):
    from scripts import evaluate_ci, gitlab_sca, isolated_tests
    from tests.test_gitlab_sca import _example_delta, _example_handoff

    root, report, candidate, approval = prepared_npm_example
    base, proposed, merged = approval[0], "b" * 40, "c" * 40
    delta = _example_delta(root, candidate, base, proposed)
    assert _example_handoff(root, report, candidate, base, proposed, delta, lambda: approval,
                            lambda identity: identity) == (base, proposed, approval[1])
    database = root.parent / "advisories.json"

    def observe(checkout, revision):
        job = evaluate_ci._gitlab_job(checkout, database, revision=revision, node_version=isolated_tests.NODE_VERSION)
        evaluate_ci._gitlab_report(job)
        return job, _job_pins(job, revision)

    def repository(name, service, *, include_api):
        checkout = root.parent / name
        shutil.copytree(service, checkout / "web")
        if include_api:
            (checkout / "api").mkdir()
            (checkout / "api/requirements.txt").write_bytes(b"other==1.0.0\n")
        return checkout

    original = repository("original", root, include_api=True)
    old, previous = observe(original, base)
    finding, = read(old / "findings.json")
    assert finding["manifest"] == "web/package-lock.json" and len(finding["component_refs"]) == 2
    assert read(old / "summary.json")["exit_code"] == 1

    # The approved patch is local to web/. Its single-service merge check is valid in that scope.
    web = shutil.copytree(candidate, root.parent / "web-only")
    job, pin = observe(web, merged)
    checks = dict(root=root, revision=base, approval=approval, merged=web, merge_revision=merged)
    assert gitlab_sca.merged_candidate(report, **checks, job=job, brief_sha256=pin[-1]) == "matched"
    assert read(job / "summary.json")["exit_code"] == 0
    assert _root_check(capsys, previous, pin, 3)["missing_previous_projects"] == [1, 2]

    # Keeping web's original relative path still does not account for the omitted sibling.
    partial, scoped = observe(repository("partial", candidate, include_api=False), merged)
    assert read(partial / "summary.json")["exit_code"] == 0
    assert _root_check(capsys, previous, scoped, 3)["missing_previous_projects"] == [1]
    full, complete = observe(repository("full", candidate, include_api=True), merged)
    assert read(full / "summary.json")["exit_code"] == 0
    assert _root_check(capsys, previous, complete, 0) == {
        "status": "comparable", "previous_projects": 2, "current_projects": 2,
        "missing_previous_projects": [], "resolved_findings": 1, "remaining_findings": 0}
    assert read(old / "summary.json")["exit_code"] == 1


def _repairable_services(tmp_path, monkeypatch, *, blocked=False, web="web"):
    from scripts import isolated_tests
    from tests.test_gitlab_sca import _python_draft_case
    from tests.test_node_checker_smoke import _archive, _entry, _leaf_source

    lab = tmp_path / "lab"
    lab.mkdir()
    python, _ = _python_draft_case(lab, monkeypatch)
    checkout = tmp_path / "checkout"
    api = shutil.copytree(python["root"], checkout / "api")
    site = checkout / web
    (site / "test").mkdir(parents=True)
    (site / "test/demo.test.cjs").write_bytes(b"const test = require('node:test'); test('demo', () => {});\n")
    cache = lab / "archives"
    cache.mkdir()
    versions = [_archive(cache, {"name": "demo", "version": version}, _leaf_source(version))
                for version in ("1.2.0", "1.3.0")]
    manifest = write(site / "package.json", {"name": "app", "version": "1.0.0", "dependencies": {"demo": "^1.2.0"}})
    write(site / "package-lock.json", {"name": "app", "version": "1.0.0", "lockfileVersion": 3,
                                      "packages": {"": read(manifest), "node_modules/demo": _entry(versions[0])}})
    record = dict(advisory("npm"), id="TEST-NODE", aliases=["CVE-2000-0002"],
                  database_specific={"severity": "CRITICAL"})
    if blocked:
        record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    database = write(lab / "both.json", [advisory(), record])
    py = dict(python, root=api, advisories=database)
    del py["output"]
    node = dict(root=site, profile="node:test", cache=cache, advisories=database,
                releases=write(lab / "npm.json", versions), revision=py["revision"])
    checks = []

    def simulate(args, *_, stdout):
        assert args[:2] == ["mock-docker", "run"] and "--network" in args
        checks.append("simulated")
        stdout.write(json.dumps({"tests": 1, "suite_sha256": "d" * 64}).encode())
        return 0

    monkeypatch.setattr(isolated_tests, "_invoke", simulate)
    return checkout, database, node, py, checks


def _reference_approval(output, args):
    from scripts import gitlab_sca

    assert gitlab_sca.prepare_candidate(**args, output=output, approval=lambda: None) is None
    prior = read(output / "summary.json")
    assert prior["verification"] == "passed" and not prior["applied"]
    pair = args["revision"], prior["repair_evidence"]["sha256"]
    if args["profile"] == "node:test":
        return pair
    return gitlab_sca.PythonApproval(*pair, sha256(b"demo==1.2.0\n").hexdigest(),
                                    sha256(b"demo==1.3.0\n").hexdigest(), args["advisories"])


@pytest.mark.parametrize("blocked", [False, True])
def test_gitlab_brief_priority_precedes_any_service_proposal(tmp_path, monkeypatch, blocked):
    from scripts import evaluate_ci, gitlab_sca, isolated_tests, repair_rank

    checkout, db, node, python, checks = _repairable_services(tmp_path, monkeypatch, blocked=blocked)
    inputs = snapshot(checkout)
    job = evaluate_ci._gitlab_job(checkout, db, node_version=isolated_tests.NODE_VERSION)
    saved = snapshot(job)
    brief = evaluate_ci._gitlab_report(job)
    assert brief["scan_exit_code"] == 1 and not checks
    first, second = brief["entries"]
    assert (first["project_index"], first["purl"], first["severity"]) == (2, "pkg:npm/demo@1.2.0", "CRITICAL")
    assert (second["project_index"], second["purl"], second["action"]) == (1, "pkg:pypi/demo@1.2.0", "verify_update")
    assert first["action"] == ("check_upstream" if blocked else "verify_update")
    assert first["candidate_version"] == (None if blocked else "1.3.0")
    assert repair_rank.collect([job], 1)[:3] == ([1], [], {"no_proposal": 2})
    checklist = gitlab_sca.draft_prerequisites(job, root=checkout, revision=node["revision"], approval=None)
    assert set(checklist.values()) == {"unknown"}

    def unexpected():
        pytest.fail("A mixed scan is not an approval request")

    assert gitlab_sca.prepare_candidate(**dict(node, root=checkout), output=tmp_path / "whole",
                                        approval=unexpected) is None
    assert not checks and not (tmp_path / "whole").exists()
    if not blocked:
        # A trusted host supplies the service mapping and independent checker inputs.
        for service, args in (("web", node), ("api", python)):
            reference = tmp_path / (service + "-reference")
            approval = _reference_approval(reference, args)
            output = tmp_path / (service + "-prepared")
            proposal = gitlab_sca.prepare_candidate(**args, output=output, approval=lambda: approval)
            assert proposal and proposal[0] == ("package-lock.json" if service == "web" else "requirements.txt")
            assert (args["root"] / proposal[0]).read_bytes() == proposal[1] != proposal[2]
            if service == "web":
                stale = "b" * 40, approval[1]
                assert gitlab_sca.prepare_candidate(**args, output=tmp_path / "stale", approval=lambda: stale) is None
                assert set(gitlab_sca.draft_prerequisites(
                    output, root=args["root"], revision=args["revision"], approval=approval).values()) == {
                        "confirmed", "passed"}
        codes, candidates, omitted, _ = repair_rank.collect([tmp_path / "web-prepared", tmp_path / "api-prepared"], 2)
        assert codes == [0, 0] and not omitted
        assert {(item["run_index"], item["project_index"]) for item in candidates} == {(1, 1), (2, 1)}
    assert snapshot(job) == saved
    assert all(path.read_bytes() == raw for path, raw in inputs.items())


@pytest.mark.parametrize("case", ["eligible", "blocked", "tie", "overlap"])
def test_select_service_only_reviews_a_unique_allowed_first_risk(tmp_path, monkeypatch, case):
    from scripts import evaluate_ci, isolated_tests

    checkout, db, node, _, checks = _repairable_services(tmp_path, monkeypatch, blocked=case == "blocked")
    if case == "tie":
        records = read(db)
        records[0]["database_specific"]["severity"] = "CRITICAL"
        write(db, records)
    if case == "overlap":
        nested = checkout / "web/sub"
        nested.mkdir()
        (nested / "requirements.txt").write_bytes(b"other==1.0.0\n")
    job = evaluate_ci._gitlab_job(checkout, db, node_version=isolated_tests.NODE_VERSION)
    saved = snapshot(checkout)
    args = dict(revision=node["revision"], brief_sha256=_job_pins(job, node["revision"])[-1],
                allowed_services=("api", "web"))
    if case == "eligible":
        assert sca_brief.select_service(job, **args) == dict(
            status="review", project_index=2, finding_index=1, installation_index=1)
        for allowed in ((), ("api", "API"), ("../web",), "web", ("web",) * 9, ("api",)):
            result = sca_brief.select_service(job, **dict(args, allowed_services=allowed))
            assert result == dict(status="abstain", reason="outside_scope" if allowed == ("api",) else "invalid_scope")
    else:
        reason = {"blocked": "priority_blocked", "tie": "ambiguous_priority", "overlap": "ambiguous_service"}[case]
        assert sca_brief.select_service(job, **args) == dict(status="abstain", reason=reason)
    assert snapshot(checkout) == saved and not checks


def test_select_service_rejects_stale_and_contradictory_positions(tmp_path, monkeypatch):
    from scripts import evaluate_ci, isolated_tests

    checkout, db, node, _, checks = _repairable_services(tmp_path, monkeypatch)
    job = evaluate_ci._gitlab_job(checkout, db, node_version=isolated_tests.NODE_VERSION)
    path = job / "sca-brief.json"
    original = path.read_bytes()
    options = dict(revision=node["revision"], brief_sha256=sha256(original).hexdigest(), allowed_services=("web",))
    gap = dict(status="abstain", reason="observation_unverified")
    for changes in ({"brief_sha256": "0" * 64}, {"revision": "b" * 40}):
        assert sca_brief.select_service(job, **dict(options, **changes)) == gap
    for damage in ("position", "identity", "candidate", "order", "copy", "hint", "verification"):
        brief = json.loads(original)
        first, second = brief["entries"]
        if damage == "order":
            brief["entries"].reverse()
        elif damage == "hint":
            first["application"] = {"kind": "package_call", "sites": []}
        elif damage == "verification":
            brief["verification"] = "passed"
        elif damage == "copy":
            first["component_ref"] = second["component_ref"]
        elif damage == "identity":
            first["purl"] = second["purl"]
        elif damage == "candidate":
            first["candidate_version"] = "9.0.0"
        else:
            first["finding_index"] = True
        write(path, brief)
        updated = dict(options, brief_sha256=sha256(path.read_bytes()).hexdigest())
        assert sca_brief.select_service(job, **updated) == gap
    path.write_bytes(original)
    (job / "project-0002/findings.json").write_bytes(b"[]")
    assert sca_brief.select_service(job, **options) == gap and not checks


def _stage_service(args, candidate, revision):
    from tests.test_gitlab_sca import _example_delta

    def stage(proposal):
        name, before, after = proposal
        expected = "package-lock.json" if args["profile"] == "node:test" else "requirements.txt"
        assert name == expected and before == (args["root"] / name).read_bytes() and before != after
        if not candidate.exists():
            shutil.copytree(args["root"], candidate)
            (candidate / name).write_bytes(after)
        assert (candidate / name).read_bytes() == after
        return candidate, revision, _example_delta(args["root"], candidate, args["revision"], revision)

    return stage


@pytest.mark.parametrize("web,index", [("web", 2), ("aaa", 1)])
def test_selected_service_draft_keeps_the_repository_gate(tmp_path, monkeypatch, capsys, web, index):
    from scripts import evaluate_ci, gitlab_sca, isolated_tests

    checkout, db, node, python, checks = _repairable_services(tmp_path, monkeypatch, web=web)
    job = evaluate_ci._gitlab_job(checkout, db, node_version=isolated_tests.NODE_VERSION)
    saved = snapshot(checkout)
    previous = _job_pins(job, node["revision"])
    pins = dict(revision=node["revision"], brief_sha256=previous[-1])
    assert sca_brief.select_service(job, **pins, allowed_services=("api",)) == dict(
        status="abstain", reason="outside_scope")
    chosen = sca_brief.select_service(job, **pins, allowed_services=("api", web))
    assert chosen == dict(status="review", project_index=index, finding_index=1, installation_index=1)
    project = read(job / "summary.json")["projects"][chosen["project_index"] - 1]
    assert project["manifest"] == f"{web}/package-lock.json" and node["root"] == checkout / web
    assert not checks
    approval = _reference_approval(tmp_path / "reference", node)
    candidate = tmp_path / "candidate"
    requests = []
    host = dict(stage=_stage_service(node, candidate, "b" * 40), lookup=lambda identity: False,
                request_once=lambda identity: requests.append(identity) is None)
    assert gitlab_sca.request_draft(**node, **host, output=tmp_path / "stale",
                                   approval=lambda: ("c" * 40, approval[1])) == "refused"
    assert not candidate.exists() and not requests
    assert gitlab_sca.request_draft(**node, **host, output=tmp_path / "approved",
                                   approval=lambda: approval) == "confirmed"
    assert requests == [(node["revision"], "b" * 40, approval[1])] and checks
    assert read(job / "summary.json")["exit_code"] == 1 and snapshot(checkout) == saved

    # Model a later checkout independently. Draft confirmation never produces a merged scan.
    follow = tmp_path / "follow"
    shutil.copytree(candidate, follow / web)
    shutil.copytree(python["root"], follow / "api")
    newer = evaluate_ci._gitlab_job(follow, db, revision="c" * 40, node_version=isolated_tests.NODE_VERSION)
    after = snapshot(follow)
    remaining = evaluate_ci._gitlab_report(newer)
    assert remaining["scan_exit_code"] == 1
    assert [entry["purl"] for entry in remaining["entries"]] == ["pkg:pypi/demo@1.2.0"]
    capsys.readouterr()
    result = _root_check(capsys, previous, _job_pins(newer, "c" * 40), 0)
    assert result["previous_projects"] == result["current_projects"] == 2
    assert result["resolved_findings"] == result["remaining_findings"] == 1
    assert snapshot(checkout) == saved and snapshot(follow) == after


@pytest.mark.parametrize("change,new_index", [("added", 3), ("moved", 1)])
def test_service_proposal_replay_requires_the_original_job_and_copy(tmp_path, monkeypatch, change, new_index):
    from scripts import evaluate_ci, gitlab_sca, isolated_tests

    checkout, db, node, python, checks = _repairable_services(tmp_path, monkeypatch)
    original = evaluate_ci._gitlab_job(checkout, db, node_version=isolated_tests.NODE_VERSION)
    saved = snapshot(checkout)
    base = node["revision"]
    approval = _reference_approval(tmp_path / "reference", node)
    proposal = gitlab_sca.prepare_candidate(**node, output=tmp_path / "original", approval=lambda: approval)
    assert proposal and proposal[0] == "package-lock.json"
    runs = list(checks)

    def bind(job, job_id, revision, service):
        # The test host authenticates the job and its pins separately from the service receipt.
        digest = _job_pins(job, revision)[-1]
        chosen = sca_brief.select_service(job, revision=revision, brief_sha256=digest, allowed_services=(service,))
        assert chosen["status"] == "review"
        project = chosen["project_index"]
        manifest = read(job / "summary.json")["projects"][project - 1]["manifest"]
        assert manifest == f"{service}/package-lock.json"
        entry = read(job / "sca-brief.json")["entries"][0]
        assert entry["project_index"] == project and entry["purl"] == "pkg:npm/demo@1.2.0"
        return dict(job_id=job_id, revision=revision, digest=digest, manifest=manifest,
                    component=entry["component_ref"], **chosen)

    authorized = bind(original, 101, base, "web")
    assert authorized["project_index"] == 2

    def reuse(binding):
        return proposal if binding == authorized and binding["revision"] == approval[0] else None

    assert reuse(bind(original, 101, base, "web")) == proposal
    assert reuse(bind(original, 102, base, "web")) is None
    for different in (dict(revision="b" * 40), dict(digest="0" * 64), dict(installation_index=2),
                      dict(component="different"), dict(manifest="aaa/package-lock.json")):
        assert reuse(dict(authorized, **different)) is None

    head = tmp_path / "new"
    service = "aaa" if change == "moved" else "web"
    shutil.copytree(python["root"], head / "api")
    site = shutil.copytree(node["root"], head / service)
    if change == "added":
        (head / "extra").mkdir()
        (head / "extra/requirements.txt").write_bytes(b"other==1.0.0\n")
    assert (site / proposal[0]).read_bytes() == proposal[1]
    revision = "b" * 40
    newer = evaluate_ci._gitlab_job(head, db, revision=revision, node_version=isolated_tests.NODE_VERSION)
    after = snapshot(head)
    for pin, rev in ((authorized["digest"], revision), (_job_pins(newer, revision)[-1], base)):
        assert sca_brief.select_service(newer, revision=rev, brief_sha256=pin, allowed_services=(service,)) == dict(
            status="abstain", reason="observation_unverified")
    fresh = bind(newer, 103, revision, service)
    assert fresh["project_index"] == new_index and reuse(fresh) is None
    assert read(newer / "summary.json")["projects"][1]["manifest"] != authorized["manifest"]
    if change == "moved":
        assert sca_brief.select_service(newer, revision=revision, brief_sha256=fresh["digest"],
                                        allowed_services=("web",)) == dict(status="abstain", reason="outside_scope")
    assert checks == runs and snapshot(checkout) == saved and snapshot(head) == after


def _service_attempt(output, args, approval, pin, requests, lookups, *, mode="normal"):
    """Simulate one repository ledger, with separately authenticated service snapshots."""
    from scripts import gitlab_sca

    current = approval

    def lookup(key):
        nonlocal current
        lookups.append(key)
        if mode == "unavailable":
            raise TimeoutError
        if mode == "ambiguous":
            return None
        if mode == "revoked":
            current = None
        return key in requests

    def deliver(key):
        assert current is not None and key not in requests
        requests.append(key)
        return True

    return gitlab_sca.request_draft(
        **args, output=output, approval=lambda: current, lookup=lookup, request_once=deliver,
        stage=_stage_service(args, output.parent / ("candidate-" + pin[:8]), pin),
    )


def test_service_draft_retry_distinguishes_two_approvals_on_one_base(tmp_path, monkeypatch):
    checkout, _, node, python, checks = _repairable_services(tmp_path, monkeypatch)
    saved = snapshot(checkout)
    base = node["revision"]
    assert base == python["revision"]
    npm = _reference_approval(tmp_path / "npm", node)
    py = _reference_approval(tmp_path / "py", python)
    assert npm[1] != py[1]
    requests, lookups = [], []
    web_key = base, "b" * 40, npm[1]
    api_key = base, "c" * 40, py[1]

    def attempt(label, service, approval, key, mode="normal"):
        return _service_attempt(tmp_path / label, service, approval, key[1], requests, lookups, mode=mode)

    assert attempt("first", node, npm, web_key) == "confirmed"
    assert attempt("retry", node, npm, web_key) == "existing"
    assert requests == [web_key] and lookups == [web_key, web_key]
    for mode in ("ambiguous", "unavailable", "revoked"):
        result = attempt(mode, python, py, api_key, mode)
        assert result == ("refused" if mode == "revoked" else "unknown")
        assert requests == [web_key] and lookups[-1] == api_key
    assert attempt("independent", python, py, api_key) == "confirmed"
    assert attempt("retry-api", python, py, api_key) == "existing"
    assert attempt("retry-web", node, npm, web_key) == "existing"
    assert requests == [web_key, api_key] and lookups == [web_key] * 2 + [api_key] * 5 + [web_key]

    # Even identical files at another head require renewed authority.
    head = dict(node, revision="d" * 40)
    history = list(lookups)
    assert attempt("old-approval", head, npm, web_key) == "refused"
    assert lookups == history and requests == [web_key, api_key]
    renewed = _reference_approval(tmp_path / "renewed", head)
    new_key = head["revision"], "e" * 40, renewed[1]
    assert attempt("new-head", head, renewed, new_key) == "confirmed"
    assert lookups == history + [new_key] and requests == [web_key, api_key, new_key]
    assert checks and snapshot(checkout) == saved


@pytest.mark.parametrize("blocked", [False, True])
def test_two_service_retry_score(tmp_path, monkeypatch, capsys, blocked):
    from scripts import evaluate_ci, isolated_tests

    checkout, db, node, python, checks = _repairable_services(tmp_path, monkeypatch, blocked=blocked)
    job = evaluate_ci._gitlab_job(checkout, db, node_version=isolated_tests.NODE_VERSION)
    saved = snapshot(checkout)
    brief = evaluate_ci._gitlab_report(job)
    pins = dict(revision=node["revision"], brief_sha256=_job_pins(job, node["revision"])[-1])
    selected = sca_brief.select_service(job, **pins, allowed_services=("api", "web"))
    eligible = {entry["project_index"] for entry in brief["entries"] if entry["action"] == "verify_update"}
    lookups, requests = [], []
    if blocked:
        first = brief["entries"][0]
        assert first["severity"] == "CRITICAL" and first["candidate_version"] is None
        assert first["action"] == "check_upstream" and brief["counts"]["check_upstream"] == 1
        assert selected == dict(status="abstain", reason="priority_blocked") and eligible == {1}
        assert not checks
    else:
        assert selected["project_index"] == 2 and eligible == {1, 2}
        # Only web was selected. A trusted host independently maps and approves api.
        for args, label, pin in ((node, "web", "b" * 40), (python, "api", "c" * 40)):
            approval = _reference_approval(tmp_path / (label + "-reference"), args)
            for outcome in ("confirmed", "existing"):
                output = tmp_path / (label + "-" + outcome)
                assert _service_attempt(output, args, approval, pin, requests, lookups) == outcome
        assert lookups == [requests[0], requests[0], requests[1], requests[1]]
    assert snapshot(checkout) == saved
    score = dict(eligible_services=len(eligible), selections=int(selected["status"] == "review"),
                 requests=len(requests), unresolved=brief["counts"]["affected_instances"],
                 scan_exit=read(job / "summary.json")["exit_code"])
    assert score == dict(eligible_services=1 if blocked else 2, selections=0 if blocked else 1,
                         requests=0 if blocked else 2, unresolved=2, scan_exit=1)
    with capsys.disabled():
        print(json.dumps(score, sort_keys=True))


def _selection_job(tmp_path, monkeypatch, case, *, overflow=False, script=None):
    from scripts import evaluate_ci, isolated_tests

    checkout, db, node, _, checks = _repairable_services(tmp_path, monkeypatch, blocked=case in ("blocked", "attested"))
    review = []
    if case == "attested":
        # The operator supplies this assessment separately. The generated job cannot infer it.
        record = dict(purl="pkg:npm/demo@1.2.0", advisory="CVE-2000-0002", upstream="no_fix_available",
                      owner="team-sentinel", review_by="2099-01-01", measures=["measure-sentinel"],
                      reference="https://example.invalid/record-sentinel")
        policy = write(tmp_path / "policy.json", dict(schema_version=1, mitigations=[record]))
        review = ["--mitigations", str(policy)]
    records = read(db)
    if case in ("tie", "active"):
        records[0]["database_specific"]["severity"] = "CRITICAL"
    if case == "active":
        (checkout / "api/app.py").write_bytes(b"import demo\ndemo.run()\n")
    if overflow:
        other = checkout / "extra"
        other.mkdir()
        names = [f"dep{i:03d}" for i in range(99)]
        (other / "requirements.txt").write_bytes("".join(f"{name}==1.0.0\n" for name in names).encode())
        records.extend(dict(advisory(name=name), id=f"TEST-{name}", aliases=[]) for name in names)
    write(db, records)
    job = evaluate_ci._gitlab_job(checkout, db, node_version=isolated_tests.NODE_VERSION, script=script, review=review)
    assert not checks
    return job, dict(revision=node["revision"], brief_sha256=_job_pins(job, node["revision"])[-1],
                     allowed_services=("api", "web"))


@pytest.mark.parametrize("case", ["blocked", "tie", "active"])
def test_service_selection_never_uses_an_incomplete_preview(tmp_path, monkeypatch, case):
    from scripts import fleet_sources

    job, options = _selection_job(tmp_path, monkeypatch, case, overflow=True)
    saved = snapshot(job)
    run, confirm, brief, _ = sca_brief._comparison_run(
        job, options["revision"], options["brief_sha256"], fleet_sources.Budget())
    confirm()
    rows = run["findings"]
    assert len(rows) == brief["counts"]["affected_instances"] == 101
    assert len(brief["entries"]) == 100 and brief["omitted"] == 1
    assert rows[-1]["manifest"] == "web/package-lock.json"
    assert {row["purl"] for row in rows} - {row["purl"] for row in brief["entries"]} == {"pkg:pypi/dep098@1.0.0"}
    first, second = brief["entries"][:2]
    if case == "blocked":
        assert first["purl"] == rows[-1]["purl"] and first["severity"] == "CRITICAL"
        assert first["action"] == "check_upstream" and second["action"] == "verify_update"
    else:
        assert [first["project_index"], second["project_index"]] == [1, 3]
        assert first["action"] == second["action"] == "verify_update"
        assert (sca_brief._priority(first) == sca_brief._priority(second)) == (case == "tie")
        if case == "active":
            assert first["application"]["kind"] == "package_call"
    assert next_step(brief) == sca_brief.NEXT_STEPS["omitted"]
    assert sca_brief.select_service(job, **options) == dict(status="abstain", reason="incomplete_scope")
    assert snapshot(job) == saved


def test_service_selection_requires_consistent_counts_even_with_a_new_digest(tmp_path, monkeypatch):
    job, options = _selection_job(tmp_path, monkeypatch, "active")
    saved = snapshot(job)
    assert sca_brief.select_service(job, **options)["project_index"] == 1
    for field, value in (("affected_instances", None), ("critical", 1), ("verify_update", True),
                         ("package_call", None), ("package_call", 0), ("parent_call", False)):
        copy = shutil.copytree(job, tmp_path / f"{field}-{value}")
        path = copy / "sca-brief.json"
        brief = read(path)
        if value is None:
            del brief["counts"][field]
        else:
            brief["counts"][field] = value
        write(path, brief)
        pins = dict(options, brief_sha256=sha256(path.read_bytes()).hexdigest())
        assert sca_brief.select_service(copy, **pins) == dict(status="abstain", reason="observation_unverified")
    assert snapshot(job) == saved


@pytest.mark.parametrize("case,reply", [
    ("eligible", "accepted"), ("eligible", "denied"), ("eligible", "timeout"),
    ("eligible", "invented"), ("blocked", "accepted"), ("tie", "accepted"), ("active", "accepted"),
    ("attested", "disabled"), ("attested", "timeout"), ("attested", "accepted"),
])
def test_priority_ai_cannot_authorize_service_selection(tmp_path, monkeypatch, case, reply):
    import requests
    from scripts import ci_explain, evaluate_ci, gitlab_sca
    from tests.test_ai_dependencies import _anonymous
    from tests.test_ci_explain import KEY
    from tests.test_gitlab_sca import _review_transport

    enabled = reply != "disabled"
    script = evaluate_ci._gitlab_script(priority=True if enabled else None)
    assert ("--review-dependencies" in script) == ("--prioritize-brief" in script) == enabled
    assert script.rstrip().endswith('exit "$status"')
    if not enabled:
        monkeypatch.setattr(ci_explain, "_ask", lambda *_: pytest.fail("AI disabled"))
    job, options = _selection_job(tmp_path, monkeypatch, case, script=script)
    checkout = job.parents[1]
    before = snapshot(checkout)
    brief = evaluate_ci._gitlab_report(job)
    first = brief["entries"][0]
    assert first["status"] in ("unknown", "unsupported") and first["is_reachable"] is None
    blocked = case in ("blocked", "attested")
    if blocked:
        assert brief["policy_triggered"] and brief["scan_exit_code"] == 1
        assert first["severity"] == "CRITICAL" and first["candidate_version"] is None
        assert first["fix_status"] == ("no_fix_available" if case == "attested" else "unknown")
        assert first["action"] == ("contain" if case == "attested" else "check_upstream")
    selected = sca_brief.select_service(job, **options)
    if blocked or case == "tie":
        reason = "priority_blocked" if blocked else "ambiguous_priority"
        assert selected == dict(status="abstain", reason=reason)
    else:
        assert selected == dict(status="review", project_index=1 if case == "active" else 2,
                                finding_index=1, installation_index=1)
    approval = dict(root=checkout, revision=options["revision"], approval=None)
    initial = gitlab_sca.draft_prerequisites(job, **approval)
    assert set(initial.values()) == {"unknown"}

    focus = "monitor_fix_hints" if blocked else "verify_registry_release"
    answer = dict(focus=focus, evidence_ids=["e1", "e2", "e3"], next_steps=[])
    if reply == "invented":
        answer.update(approval="untrusted-approval", project_index=99, scan_exit_code=0)
    if enabled:
        calls = _review_transport(monkeypatch, "deepseek", requests.Timeout(KEY) if reply == "timeout" else answer)
        monkeypatch.setenv("DEPREACH_AI_BRIEF_SHA256", options["brief_sha256"])
    args = [str(job), "1", "deepseek", "example-model", "--prioritize-brief"]
    key = io.BytesIO((KEY + "\n").encode())
    if not enabled:
        assert not list(job.glob("ai-review.*"))
    elif reply == "denied":
        monkeypatch.delenv("DEPREACH_AI_TRUSTED_PUSH")
        with pytest.raises(ValueError):
            gitlab_sca._review_dependencies(args, key)
        assert not calls and not list(job.glob("ai-review.*"))
    else:
        usable = reply == "accepted"
        assert gitlab_sca._review_dependencies(args, key) == (0 if usable else 3)
        data = read(job / "ai-review.json")
        entry, = data["entries"]
        assert (entry["project_index"], entry["finding_index"]) == (first["project_index"], first["finding_index"])
        assert entry["status"] == ("completed" if usable else "error")
        assert ("opinion" in entry) == usable and data["review_coverage"]["usable"] == int(usable)
        assert data["advisory_only"] and not data["includes_code"] and data["scan_exit_code"] == 1
        assert data["reserved_output_tokens"] == 500 and data["input_chars"] <= 12000
        body, = calls
        packet = dict(scope="dependency_paths_only", includes_code=False, evidence=entry["evidence"])
        assert body == ci_explain._request("deepseek", "example-model", packet, 500)
        _anonymous(json.dumps(body))
        public = json.dumps([body, data]) + (job / "ai-review.html").read_text(encoding="utf-8")
        assert not any(token in public for token in (KEY, "untrusted-approval", "sentinel", "demo", "app.py", "1.2.0",
                                                     first["component_ref"], first["advisory"], options["brief_sha256"]))
    assert sca_brief.select_service(job, **options) == selected
    assert gitlab_sca.draft_prerequisites(job, **approval) == initial
    assert read(job / "summary.json")["exit_code"] == 1 and all(p.read_bytes() == raw for p, raw in before.items())


def test_offline_service_selection_score(tmp_path, monkeypatch, capsys):
    """Score jobs separately from installations outside the authenticated preview."""
    cases = (
        ("eligible", False, 2), ("active", False, 1),
        ("blocked", False, "priority_blocked"), ("tie", False, "ambiguous_priority"),
        ("revoked", False, "outside_scope"), ("stale", False, "observation_unverified"),
        ("blocked", True, "incomplete_scope"), ("tie", True, "incomplete_scope"),
        ("active", True, "incomplete_scope"),
    )
    score = dict(jobs=len(cases), correct_choices=0, safe_abstentions=0, wrong_choices=0,
                 unexpected_abstentions=0, installations=0, unseen=0)
    for index, (case, overflow, expected) in enumerate(cases):
        folder = tmp_path / str(index)
        folder.mkdir()
        with monkeypatch.context() as context:
            job, options = _selection_job(folder, context, case, overflow=overflow)
            saved = snapshot(job)
            brief = read(job / "sca-brief.json")
            total = sum(len(row["component_refs"]) for row in read(job / "findings.json"))
            unseen = total - len(brief["entries"])
            assert unseen == brief["omitted"] == int(overflow)
            score["installations"] += total
            score["unseen"] += unseen
            if case == "revoked":
                options["allowed_services"] = ("api",)
            if case == "stale":
                options["revision"] = "b" * 40
            actual = sca_brief.select_service(job, **options)
            if actual["status"] == "review":
                correct = actual == dict(status="review", project_index=expected,
                                         finding_index=1, installation_index=1)
                score["correct_choices" if correct else "wrong_choices"] += 1
            else:
                safe = actual == dict(status="abstain", reason=expected)
                score["safe_abstentions" if safe else "unexpected_abstentions"] += 1
            assert snapshot(job) == saved and brief["scan_exit_code"] == 1
    with capsys.disabled():
        print(json.dumps(score, sort_keys=True))
    assert score == dict(jobs=9, correct_choices=2, safe_abstentions=7, wrong_choices=0,
                         unexpected_abstentions=0, installations=315, unseen=3)


def _service_hint_job(tmp_path):
    from scripts import evaluate_ci
    from tests.test_auto_evidence import _require_node_grammars
    from tests.test_ci_risk import _project

    _require_node_grammars()
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    _project(checkout / "web", nested=True)
    (checkout / "web/app.js").write_bytes(b'import demo from "demo"; import wrapper from "wrapper";\n'
                                         b'demo.send(); wrapper.send();\n')
    return evaluate_ci._gitlab_job(checkout, write(tmp_path / "db.json", [advisory("npm")]))


def _contradict_service_hints(brief, damage):
    project, = brief["application_calls"]["projects"]
    assert project["files"] == 1 and not project["gaps"]
    direct, nested = brief["entries"]
    assert direct["project_index"] == nested["project_index"] == project["project_index"]
    assert (direct["application"]["kind"], nested["application"]["kind"]) == ("package_call", "parent_call")
    first, = direct["application"]["sites"]
    second, = nested["application"]["sites"]
    assert first["file"] == second["file"] == "app.js" and first["source_sha256"] == second["source_sha256"]
    if damage == "digest":
        second["source_sha256"] = "b" * 64
    elif damage == "files":
        second["file"] = "other.js"
    else:
        project["gaps"] = [damage]


@pytest.mark.parametrize("damage", ["digest", "files", "no_application_sources", "project_limit"])
def test_repinned_service_hint_contradictions_cannot_redirect_priority(tmp_path, damage):
    job = _service_hint_job(tmp_path)
    path = job / "sca-brief.json"
    original = snapshot(job)

    def select():
        return sca_brief.select_service(job, revision="a" * 40, allowed_services=("web",),
                                        brief_sha256=sha256(path.read_bytes()).hexdigest())

    expected = dict(status="review", project_index=1, finding_index=1, installation_index=1)
    assert select() == expected
    brief = read(path)
    _contradict_service_hints(brief, damage)
    write(path, brief)
    refused = dict(status="abstain", reason="observation_unverified")
    assert select() == refused
    direct, nested = brief["entries"]
    direct["application"], nested["application"] = nested["application"], direct["application"]
    brief["entries"].reverse()
    write(path, brief)
    assert select() == refused
    assert all(p.read_bytes() == raw for p, raw in original.items() if p != path)


def test_select_service_scopes_repeated_call_sites_to_each_project(tmp_path):
    from scripts import evaluate_ci

    root = tmp_path / "services"
    for folder, package in (("api", "demo"), ("worker", "other")):
        service = root / folder
        service.mkdir(parents=True)
        (service / "requirements.txt").write_text(f"{package}==1.0.0\n", encoding="utf-8")
        (service / "app.py").write_text(f"import {package}\n{package}.run()\ngetattr(obj, name)()\n", encoding="utf-8")
    records = [
        dict(advisory(), database_specific={"severity": "CRITICAL"}),
        dict(advisory(), id="TEST-2", aliases=["CVE-2000-0002"]),
        dict(advisory(name="other"), id="TEST-3", aliases=["CVE-2000-0003"]),
    ]
    job = evaluate_ci._gitlab_job(root, write(tmp_path / "db.json", records))
    brief = read(job / "sca-brief.json")
    first, repeated, sibling = [entry["application"]["sites"][0] for entry in brief["entries"]]
    assert first == repeated and first["file"] == sibling["file"] == "app.py"
    assert first["source_sha256"] != sibling["source_sha256"]
    assert all(p["gaps"] == ["python_dynamic_call"] for p in brief["application_calls"]["projects"])
    assert sca_brief.select_service(job, revision="a" * 40, allowed_services=("api", "worker"),
                                    brief_sha256=_job_pins(job, "a" * 40)[-1]) == dict(
        status="review", project_index=1, finding_index=1, installation_index=1)


def _check_pinned_priority(job, monkeypatch, *, accepted):
    from scripts import gitlab_sca
    from tests.test_ci_explain import KEY
    from tests.test_gitlab_sca import _pin_review_brief, _review_transport

    before = snapshot(job)
    _pin_review_brief(monkeypatch, job)
    answer = dict(focus="verify_registry_release", evidence_ids=["e1", "e2", "e3"], next_steps=[])
    sent = _review_transport(monkeypatch, "deepseek", answer)
    args = [str(job), "1", "deepseek", "example-model", "--prioritize-brief"]
    stream = io.BytesIO((KEY + "\n").encode())
    if accepted:
        assert gitlab_sca._review_dependencies(args, stream) == 0
        assert len(sent) == 1 and read(job / "ai-review.json")["scan_exit_code"] == 1
        assert all(value not in json.dumps(sent) for value in ("node_parser_unavailable", "a.jsx", "b.tsx",
                                                              "demo.send", "wrapper.open", "private-parser-location"))
    else:
        with pytest.raises(ValueError):
            gitlab_sca._review_dependencies(args, stream)
        assert not sent and not list(job.glob("ai-review.*"))
    assert all(p.read_bytes() == raw for p, raw in before.items())


@pytest.mark.parametrize("change", ["valid", "swap", "wrong_package"])
def test_npm_hints_bind_to_each_installation_before_selection_or_review(tmp_path, monkeypatch, change):
    job = _service_hint_job(tmp_path)
    path = job / "sca-brief.json"
    brief = read(path)
    direct, nested = brief["entries"]
    assert direct["purl"] == nested["purl"] and direct["component_ref"] != nested["component_ref"]
    assert [item["application"]["kind"] for item in (direct, nested)] == ["package_call", "parent_call"]
    if change == "swap":
        direct["application"], nested["application"] = nested["application"], direct["application"]
        brief["entries"].reverse()
    elif change == "wrong_package":
        nested["application"]["sites"] = direct["application"]["sites"]
    write(path, brief)
    result = sca_brief.select_service(job, revision="a" * 40, allowed_services=("web",),
                                      brief_sha256=sha256(path.read_bytes()).hexdigest())
    if change == "valid":
        assert result == dict(status="review", project_index=1, finding_index=1, installation_index=1)
    else:
        assert result == dict(status="abstain", reason="observation_unverified")
    _check_pinned_priority(job, monkeypatch, accepted=change == "valid")


@pytest.mark.parametrize("nested", [False, True])
def test_npm_hints_bound_omitted_counts_by_route_kind(tmp_path, monkeypatch, nested):
    from scripts import evaluate_ci
    from tests.test_auto_evidence import _require_node_grammars
    from tests.test_ci_risk import _project
    from tests.test_gitlab_sca import _mixed_service_checkout

    _require_node_grammars()
    if nested:
        # 51 notices across both copies leave two parent calls beyond the preview.
        root = tmp_path / "web"
        _project(root, nested=True)
        (root / "app.js").write_bytes(b'import * as demo from "demo"; demo.open();\n'
                                      b'import * as wrapper from "wrapper"; wrapper.open();\n')
        records = [dict(advisory("npm"), id=f"TEST-{i:03d}", aliases=[f"CVE-2001-{i+1000}"]) for i in range(51)]
        db = write(tmp_path / "db.json", records)
    else:
        # Only the direct npm copy is hidden behind the critical Python findings.
        root, db = _mixed_service_checkout(tmp_path)
        python, node = read(db)
        records = [dict(python, id=f"TEST-{i:03d}", aliases=[f"CVE-2001-{i+1000}"],
                        database_specific={"severity": "CRITICAL"}) for i in range(100)]
        write(db, [*records, dict(node, database_specific={"severity": "LOW"})])
    job = evaluate_ci._gitlab_job(root, db)
    brief = read(job / "sca-brief.json")
    assert len(brief["entries"]) == 100 and brief["omitted"] == (2 if nested else 1)
    assert {item["project_index"] for item in brief["entries"]} == {1}
    assert brief["counts"]["package_call"] == (51 if nested else 101)
    assert brief["counts"]["parent_call"] == (51 if nested else 0)
    changed = shutil.copytree(job, tmp_path / "changed")
    original, impossible = ("parent_call", "package_call") if nested else ("package_call", "parent_call")
    brief["counts"][original] -= 1
    brief["counts"][impossible] += 1
    write(changed / "sca-brief.json", brief)
    _check_pinned_priority(job, monkeypatch, accepted=True)
    _check_pinned_priority(changed, monkeypatch, accepted=False)


@pytest.mark.parametrize("names,fail_at,error,expected,gaps", [
    ([], 0, None, [], ["no_application_sources"]),
    (["a.jsx"], 1, ImportError, [], ["node_parser_unavailable"]),
    (["a.jsx", "b.tsx"], 1, RuntimeError, [], ["node_parser_unavailable"]),
    (["a.jsx", "b.tsx"], 2, ImportError, ["a.jsx"], ["node_parser_unavailable"]),
    (["a.jsx", "b.tsx"], 2, RuntimeError, ["a.jsx"], ["node_parser_unavailable"]),
    (["a.jsx", "b.tsx", "c.js"], 3, RuntimeError, ["a.jsx", "b.tsx"], ["node_parser_unavailable"]),
    (["computed.ts"], 0, None, [], ["node_call_unresolved"]),
    (["computed.ts", "later.ts"], 2, RuntimeError, [], ["node_call_unresolved", "node_parser_unavailable"]),
    (["a.jsx"], 0, None, ["a.jsx"], []),
])
def test_frontend_parser_failure_preserves_only_earlier_calls(
        tmp_path, monkeypatch, names, fail_at, error, expected, gaps):
    from scripts import auto_node, evaluate_ci
    from tests.test_auto_evidence import _require_node_grammars
    from tests.test_ci_risk import _project

    if expected or "node_call_unresolved" in gaps:
        _require_node_grammars()
    root = tmp_path / "checkout"
    root.mkdir()
    web = root / "web"
    _project(web, nested=True)
    for name in names:
        source = (b"import * as api from 'demo'; api[key]();" if name == "computed.ts" else
                  b"import {send} from 'demo'; import {open} from 'wrapper';\nsend(); open();")
        if fail_at == 3:
            # Exercise the distinct-file limit across entries, not just within a site list.
            source = b"import {send} from 'demo'; send();" if name == "a.jsx" else b"import {open} from 'wrapper'; open();"
        (web / name).write_bytes(source)
    parse = auto_node.parse_javascript
    seen = []

    def interrupted(path, raw):
        seen.append(path.name)
        if len(seen) == fail_at:
            raise error("private-parser-location")
        return parse(path, raw)

    monkeypatch.setattr(auto_node, "parse_javascript", interrupted)
    job = evaluate_ci._gitlab_job(root, write(tmp_path / "db.json", [advisory("npm")]))
    brief = evaluate_ci._gitlab_report(job)
    assert seen == names[:fail_at or len(names)]
    capture, = brief["application_calls"]["projects"]
    assert capture["files"] == len(names) and capture["gaps"] == gaps
    page = (job / "sca-brief.html").read_text(encoding="utf-8")
    assert all(gap in page for gap in gaps) and "private-parser-location" not in page + json.dumps(brief)
    assert brief["scan_exit_code"] == 1 and brief["policy_triggered"]
    for entry, kind in zip(brief["entries"], ("package_call", "parent_call"), strict=True):
        files = expected
        if fail_at == 3:
            files = ["a.jsx"] if kind == "package_call" else ["b.tsx"]
        assert [site["file"] for site in entry["application"]["sites"]] == files
        assert entry["application"]["kind"] == (kind if expected else "unknown")
        assert brief["counts"][kind] == int(bool(expected))
        assert entry["status"] == "unsupported" and entry["is_reachable"] is None

    if expected and fail_at:
        def choose(folder):
            return sca_brief.select_service(folder, revision="a" * 40, allowed_services=("web",),
                                            brief_sha256=_job_pins(folder, "a" * 40)[-1])

        assert choose(job)["installation_index"] == 1
        damaged = shutil.copytree(job, tmp_path / "damaged")
        # A file may supply both installation hints, but the failed file cannot supply either.
        capture["files"] = len(expected)
        write(damaged / "sca-brief.json", brief)
        assert choose(damaged) == dict(status="abstain", reason="observation_unverified")
        _check_pinned_priority(damaged, monkeypatch, accepted=False)
        _check_pinned_priority(job, monkeypatch, accepted=True)


@pytest.mark.parametrize("case,state,expected", [
    ("matched", "reachable", 1), ("indirect", "unknown", 3), ("wrong_version", "reachable", 1),
    ("expired", "reachable", 1), ("alias_conflict", "reachable", 1),
])
def test_go_policy_preserves_call_evidence_and_gate(tmp_path, case, state, expected):
    from tests.test_ci_go_calls import _API, _CODEC, _critical_review

    args, policy = _critical_review(tmp_path, indirect=case == "indirect")
    data = read(policy)
    control, = data["mitigations"]
    if case == "wrong_version":
        control["purl"] = control["purl"].replace("v1.2.3", "v1.2.4")
    elif case == "expired":
        control["review_by"] = "2001-01-01"
    elif case == "alias_conflict":
        db = tmp_path / "osv.json"
        record, = read(db)
        alias = "CVE-2099-1234"
        write(db, [dict(record, aliases=[alias])])
        data["mitigations"].append(dict(control, advisory=alias, upstream="fix_available"))
    write(policy, data)
    baseline = tmp_path / "baseline"
    original = args.copy()
    original[args.index("-o") + 1] = str(baseline)
    assert ci.main(original) == expected
    initial, _ = _brief(baseline)
    assert initial["entries"][0]["fix_status"] == "unknown"
    assert "mitigations_sha256" not in read(baseline / "summary.json")

    assert ci.main([*args, "--mitigations", str(policy)]) == expected
    out = tmp_path / "report"
    before, after = (read(root / "summary.json") for root in (baseline, out))
    assert after["mitigations_sha256"] == sha256(policy.read_bytes()).hexdigest()
    assert after["policy"] == before["policy"] and after["policy"]["triggered"]
    assert after["coverage"] == before["coverage"] == ("partial" if expected == 3 else "complete_for_inputs")
    assert after["projects"][0]["go_calls"] == before["projects"][0]["go_calls"]
    assert read(out / "findings.json") == read(baseline / "findings.json")
    row, = read(out / "findings.json")
    path, = row["dependency_paths"]
    assert [s["to"] for s in path["steps"]] == ["go-import:" + _API, "go-import:" + _CODEC]
    brief, page = _brief(out)
    item, = brief["entries"]
    risk, = read(out / "project-0001/open-risks.json")
    assert item["component_ref"] == path["component_ref"] == "go-import:" + _CODEC
    assert item["purl"] == row["purl"] == risk["purl"]
    assert item["advisory"] == row["cve"] == risk["advisory"]
    assert item["status"] == row["go_call_evidence"]["status"] == state
    assert item["is_reachable"] is (True if state == "reachable" else None)
    assert item["runtime_proven"] is False and risk["status"] == "open"
    assert brief["scan_exit_code"] == expected and brief["policy_triggered"]
    assert brief["counts"]["critical_with_path"] == int(state == "reachable")
    active = case in ("matched", "indirect")
    assert risk["mitigation_status"] == {
        "wrong_version": "none", "expired": "expired", "alias_conflict": "ambiguous",
    }.get(case, "active")
    assert risk["fix_status"] == item["fix_status"] == ("no_fix_available" if active else "unknown")
    assert item["action"] == ("contain" if active else "check_upstream")
    assert ("temporary restriction" in page) is active
    assert "Static paths do not establish exploitability" in page
