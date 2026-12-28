"""Verify automatic evidence against real offline CI artifacts."""
from hashlib import sha256
import json
import os

import pytest

from scripts import action_explain, auto_evidence, dependency_explain, sca_brief
from tests.test_ci import advisory, npm, read, repo, run, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


def _brief(monkeypatch, root, out, revision="a" * 40):
    original = {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}
    with monkeypatch.context() as context:
        context.setenv("DEPREACH_CALLS_ROOT", str(root))
        context.setenv("DEPREACH_CALLS_REVISION", revision)
        assert sca_brief.main([str(out)]) == 0
    assert all(p.read_bytes() == data for p, data in original.items())
    return read(out / "sca-brief.json")


def test_automatic_mixed_checkout_keeps_parent_and_package_separate(repo, monkeypatch):
    pytest.importorskip("tree_sitter_javascript")
    npm(repo / "web")
    data = b"import demo as local\nlocal.example('private-string')\n"
    (repo / "private&name.py").write_bytes(data)
    (repo / "web" / "entry.js").write_text("import {run} from 'parent'; run()")
    (repo / "web" / "feature").mkdir()
    write(repo / "web" / "feature" / "package.json", {})
    (repo / "web" / "feature" / "entry.js").write_text("import {nested} from 'parent'; nested()")
    code, out, _ = run(repo, "--fail-on", "high")
    assert code == 1
    result = _brief(monkeypatch, repo, out)
    assert result["scan_exit_code"] == 1
    assert result["counts"]["package_call"] == result["counts"]["parent_call"] == 1
    assert result["counts"]["critical_with_path"] == 0
    py, js = result["entries"]
    assert all(e["status"] == "unsupported" and e["is_reachable"] is None for e in (py, js))
    site, = py["application"]["sites"]
    assert site == {"package": "demo", "symbol": "demo.example", "line": 2, "file": "private&name.py",
                    "source_sha256": sha256(data).hexdigest()}
    assert js["application"]["kind"] == "parent_call"
    parent, = js["application"]["sites"]
    assert parent["symbol"] == "parent.run"
    assert result["application_calls"]["workflow_revision"] == "a" * 40
    assert "nested_project_skipped" in result["application_calls"]["projects"][1]["gaps"]
    public = (out / "sca-brief.md").read_text(encoding="utf-8")
    page = (out / "sca-brief.html").read_text(encoding="utf-8")
    assert "private&amp;name.py:2" in page and "private&name.py" not in page
    assert "private-string" not in page + json.dumps(result)
    assert "private" not in public and "demo.example" not in public


@pytest.mark.parametrize("case", ["changed", "link", "limit", "collision", "revision", "race", "moved"])
def test_gaps_preserve_inventory_and_call_uncertainty(repo, monkeypatch, case):
    file = repo / "app.py"
    file.write_bytes(b"import demo\ndemo.run()\n")
    _, out, _ = run(repo)
    expected = "inputs_changed"
    if case == "changed":
        (repo / "requirements.txt").write_bytes(b"demo==2.0\n")
    if case == "link":
        expected = "unsafe_file"
        try:
            os.link(file, repo.parent / "other.py")
        except PermissionError:
            pytest.skip("This filesystem cannot create hard links")
    if case == "limit":
        expected = "file_limit"
        file.write_bytes(b"x" * (auto_evidence._MAX_SOURCE + 1))
    if case == "collision":
        expected = "ambiguous_python_inputs"
        (repo / "requirements-dev.txt").write_text("demo==2.0")
    if case == "revision":
        expected = "revision_unavailable"
    if case == "moved":
        (repo / "requirements.in").write_bytes(b"demo\n")
    if case == "race":
        from scripts import auto_python
        original = auto_python.analyze

        def edit(files):
            st = file.stat()
            file.write_bytes(file.read_bytes().replace(b"demo.run", b"demo.new"))
            os.utime(file, ns=(st.st_atime_ns, st.st_mtime_ns))
            return original(files)

        monkeypatch.setattr(auto_python, "analyze", edit)
    brief = _brief(monkeypatch, repo, out, "bad" if case == "revision" else "0" * 39 + "1")
    assert brief["application_calls"]["projects"][0]["gaps"] == [expected]
    assert brief["entries"][0]["application"] == {"kind": "unknown", "sites": []}


def test_nested_local_module_still_shadows_package(repo, monkeypatch):
    (repo / "app.py").write_text("import demo\ndemo.run()\n")
    (repo / "demo").mkdir()
    (repo / "demo" / "__init__.py").write_text("def run(): pass\n")
    (repo / "demo" / "pyproject.toml").write_text("[tool.demo]\n")
    _, out, _ = run(repo)
    brief = _brief(monkeypatch, repo, out)
    assert brief["entries"][0]["application"]["kind"] == "unknown"
    assert "python_local_module" in brief["application_calls"]["projects"][0]["gaps"]


def test_priority_selects_a_later_finding_without_sending_source(repo, monkeypatch):
    names = ("amber", "bronze", "copper", "zinc")
    (repo / "requirements.txt").write_text("".join(f"{n}==1.2.0\n" for n in names))
    (repo / "app.py").write_text("import zinc\nzinc.unique_secret_method('private')\n")
    write(repo.parent / "db.json", [advisory(name=n) for n in names])
    _, out, _ = run(repo)
    brief = _brief(monkeypatch, repo, out)
    first = brief["entries"][0]
    assert "zinc" in first["purl"] and first["finding_index"] == 4
    order = [(1, e["finding_index"]) for e in brief["entries"][:3]]
    for k, v in {"DEPREACH_REVIEW_PRIORITY": json.dumps(order), "DEPREACH_AI_MODE": "preview",
                 "DEPREACH_AI_SCOPE": "auto", "DEPREACH_AI_PROVIDER": "openai"}.items():
        monkeypatch.setenv(k, v)
    assert action_explain.main([str(out)]) == 3  # Four findings, three review slots.
    ai = read(out / "ai-review.json")
    assert [(e["project_index"], e["finding_index"]) for e in ai["entries"]] == order
    assert ai["omitted"]["limit"] == 1
    assert all(s not in json.dumps(ai) for s in ("zinc", "unique_secret_method", "app.py"))
    for invalid in ([(1, 5)], [(1, 1)] * 2, [(True, 1)], [(1, "code")]):
        with pytest.raises(ValueError):
            dependency_explain.packets(out, 3, priority=invalid)
