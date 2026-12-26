"""An approval binds Julia General coordinates to one project and manifest."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from scripts.julia_manifest import GENERAL_UUID
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline
from tests.test_watch import rewrite_bom


pytestmark = pytest.mark.usefixtures("offline")
_GATEWAY = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
_CODEC = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
_PRIVATE = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
_DEP = f"pkg:julia/Codec_jll@1.2.3%2B1?uuid={_CODEC}"
_ROOT = f"pkg:julia/Gateway@2.0.0?uuid={_GATEWAY}"


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _prepare(tmp_path, *, mode="approved"):
    inventory = tmp_path / "source"
    inventory.mkdir(parents=True)
    spec = inventory / "Project.toml"
    lock = inventory / "Manifest.toml"
    spec.write_text(f'[deps]\nGateway = "{_GATEWAY}"\n', encoding="utf-8")
    target = _PRIVATE if mode == "private" else _CODEC
    deps = f'{{Codec_jll = "{target}"}}' if mode != "ambiguous" else '["Codec_jll"]'
    lock.write_text(f"""manifest_format = "2.1"
julia_version = "1.13.5"
[registries.General]
uuid = "{GENERAL_UUID}"
[[deps.Gateway]]
deps = {deps}
weakdeps = {{Plugin = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"}}
extensions = {{GatewayExt = "Plugin"}}
uuid = "{_GATEWAY}"
version = "2.0.0"
registries = "General"
git-tree-sha1 = "{'1' * 40}"
[[deps.Codec_jll]]
uuid = "{_PRIVATE}"
version = "1.2.3+1"
path = "../private-checkout"
[[deps.Codec_jll]]
uuid = "{_CODEC}"
version = "1.2.3+1"
registries = ["General"]
git-tree-sha1 = "{'2' * 40}"
""", encoding="utf-8")
    approval = write(tmp_path / "approval.json", {
        "schema": 1, "manifest_sha256": _sha(lock), "project_sha256": _sha(spec),
        "registry_uuid": GENERAL_UUID, "packages": [
            {"name": "Gateway", "uuid": _GATEWAY, "version": "2.0.0", "git_tree_sha1": "1" * 40},
            {"name": "Codec_jll", "uuid": _CODEC, "version": "1.2.3+1", "git_tree_sha1": "2" * 40},
        ]})
    hit = record("Julia", "Codec_jll")
    hit["affected"][0].update(versions=[], ranges=[{"type": "ECOSYSTEM", "events": [
        {"introduced": "1.2.3+1"}, {"fixed": "1.2.3+2"}]}])
    db = write(tmp_path / "snapshot.json", [hit, record("npm", "Codec_jll", "1.2.3+1"),
                                             dict(record("Julia", "Codec_jll", "1.2.3+2"), id="TEST-build2")])
    return [str(inventory), "--offline", "--advisories", str(db),
            *(["--julia-build", str(approval)] if mode != "raw" else []),
            "--fail-on", "any", "-o", str(tmp_path / "out")]


@pytest.mark.parametrize("mode", ["approved", "ambiguous", "private", "raw"])
def test_selected_general_uuid_and_rechecks(tmp_path, mode, monkeypatch):
    argv = _prepare(tmp_path, mode=mode)
    inventory, report = Path(argv[0]), Path(argv[-1])
    assert "julia" in detect_project_type(str(inventory))
    assert discover(inventory) == ([inventory / "Manifest.toml"], [])
    calls = []
    original = ci.Advisories.lookup

    def trace(self, purl):
        calls.append(purl)
        return original(self, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", trace)
    raw, linked = mode == "raw", mode == "approved"
    assert ci.main(argv) == (3 if raw else 1)
    summary = read(report / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "julia" and summary["coverage"] == "partial"
    assert calls == project["packages"] == ([] if raw else [_DEP, _ROOT])
    assert project["julia_counts"] == {
        "entries": 3, "approved": 0 if raw else 2, "other": 3 if raw else 1,
        "edges": int(linked), "missing_edges": int(not raw and not linked), "weak": 1,
        "extensions": 1, "roots": int(not raw), "missing_roots": 0}
    assert ("julia_build" in project) != raw
    assert "Julia" in (report / "index.html").read_text(encoding="utf-8")
    assert "Julia" in (report / "summary.md").read_text(encoding="utf-8")
    rows = read(report / "findings.json")
    if raw:
        assert not rows and project["completeness"] == "unknown"
        assert not watch._load(report)[0]["findings"]
    else:
        row, = rows
        assert row["purl"] == _DEP and row["installed_version"] == "1.2.3+1"
        assert row["osv_fix_versions"] == ["1.2.3+2"] and row["cve"] == "TEST-Julia"
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        path, = row["dependency_paths"]
        assert path["status"] == ("resolved" if linked else "unknown")
        assert [s["purl"] for s in path["steps"]] == ([_ROOT, _DEP] if linked else [])
        assert read(report / "results.sarif")["runs"][0]["results"][0]["properties"]["dependency_paths"] == [path]
        assert dependency_explain.packets(report, 1)[1]
        for number in range(2):
            output = tmp_path / str(number)
            assert watch.main([str(report), *argv[1:4], "-o", str(output)]) == 0
            assert read(output / "findings.json") == rows
            assert read(output / "summary.json")["projects"][0]["julia_build"] == project["julia_build"]
            report = output
        assert calls == project["packages"] * 3
    for root in (report, Path(argv[-1])):
        for file in root.rglob("*"):
            if file.is_file():
                data = file.read_bytes()
                assert _PRIVATE.encode() not in data and b"private-checkout" not in data
                assert not raw or (b"Gateway" not in data and b"Codec_jll" not in data)


@pytest.mark.parametrize("strict", [False, True])
def test_unresolved_advisory_is_visible_to_a_strict_gate(tmp_path, strict):
    argv = _prepare(tmp_path)
    db = Path(argv[3])
    hit = read(db)[0]
    hit["affected"][0]["ranges"][0]["type"] = "SEMVER"
    write(db, [hit])
    assert ci.main([*argv, *(["--require-complete"] if strict else [])]) == (3 if strict else 0)
    report = Path(argv[-1])
    assert read(report / "findings.json") == []
    summary = read(report / "summary.json")
    assert summary["coverage"] == "partial"
    assert "osv_range_unresolved" in summary["projects"][0]["lookup_issues"]


def test_missing_project_root_preserves_only_the_recorded_parent(tmp_path):
    argv = _prepare(tmp_path)
    spec, receipt = Path(argv[0]) / "Project.toml", Path(argv[5])
    spec.write_text(f'[deps]\nGateway = "{_PRIVATE}"\n', encoding="utf-8")
    write(receipt, dict(read(receipt), project_sha256=_sha(spec)))
    assert ci.main(argv) == 1
    report = Path(argv[-1])
    row, = read(report / "findings.json")
    path, = row["dependency_paths"]
    assert path["status"] == "unknown" and not path["steps"]
    assert [p["purl"] for p in path["locked_parents"]] == [_ROOT]
    assert "Recorded parents in Manifest.toml" in (report / "index.html").read_text(encoding="utf-8")
    assert watch._load(report)[0]["summary"]["projects"][0]["julia_counts"]["missing_roots"] == 1


@pytest.mark.parametrize("case", ["digest", "project", "missing", "registry", "uuid", "tree", "schema", "empty",
                                  "unknown", "overlap", "mixed", "JuliaProject.toml", "JuliaManifest.toml",
                                  "Manifest-v1.13.toml", "JuliaManifest-v1.13.toml", "juliaproject.toml",
                                  "JULIAMANIFEST.TOML", "manifest-v1.13.toml"])
def test_unapproved_or_ambiguous_environment_blocks_lookup(tmp_path, case, monkeypatch):
    argv = _prepare(tmp_path)
    root, receipt = Path(argv[0]), Path(argv[5])
    approval = read(receipt)
    if case == "digest":
        approval["manifest_sha256"] = "0" * 64
    elif case == "project":
        approval["project_sha256"] = "0" * 64
    elif case == "missing":
        (root / "Project.toml").rename(root / "absent")
    elif case == "registry":
        approval["registry_uuid"] = _PRIVATE
    elif case == "uuid":
        approval["packages"][1]["uuid"] = _PRIVATE
    elif case == "tree":
        approval["packages"][1]["git_tree_sha1"] = "0" * 40
    elif case == "schema":
        approval["schema"] = True
    elif case == "empty":
        approval["packages"] = []
    elif case == "unknown":
        approval["roots"] = [_ROOT]
    elif case == "overlap":
        receipt = root / "approval.json"
        argv[5] = str(receipt)
    elif case == "mixed":
        write(root / "nested" / "renv.lock", {})
    else:
        (root / case).write_bytes(b"")
    write(receipt, approval)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("No untrusted lookup"))
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


@pytest.mark.parametrize("input_name", ["Manifest.toml", "Project.toml", "approval.json",
                                        "JuliaProject.toml", "Manifest-v1.13.toml", "JuliaManifest.toml",
                                        "juliaproject.toml", "JULIAMANIFEST-V1.13.TOML"])
def test_late_drift_prevents_publication(tmp_path, input_name, monkeypatch):
    argv = _prepare(tmp_path)
    target = tmp_path / input_name if input_name == "approval.json" else Path(argv[0]) / input_name
    original = ci.write_json

    def change(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            target.write_bytes(target.read_bytes() + b" " if target.exists() else b"")

    monkeypatch.setattr(ci, "write_json", change)
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


def test_project_name_must_have_exact_spelling_even_on_windows(tmp_path, monkeypatch):
    argv = _prepare(tmp_path)
    spec = Path(argv[0]) / "Project.toml"
    spec.rename(spec.with_name("temp")).rename(spec.with_name("project.toml"))
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("No untrusted lookup"))
    assert ci.main(argv) == 4


@pytest.mark.parametrize("case", ["roots", "build", "digest", "registry", "count", "graph", "link", "uuid", "tree",
                                  "complete", "row", "provider", "manifest", "authority", "role", "versions", "fix",
                                  "aliases", "source", "duplicate", "severity"])
def test_recheck_refuses_contradictory_evidence(tmp_path, case, monkeypatch):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    report = Path(argv[-1])
    path = report / "summary.json"
    summary = read(path)
    project, = summary["projects"]
    if case == "roots":
        project["julia_build"]["roots"] = ["depreach:julia:1"]
    elif case == "registry":
        project["julia_build"]["registry_uuid"] = _PRIVATE
    elif case == "build":
        del project["julia_build"]
    elif case == "digest":
        project["manifest_sha256"] = "a" * 64
    elif case == "graph":
        project["julia_graph_sha256"] = "a" * 64
    elif case == "count":
        project["julia_counts"]["approved"] = 2.0
    elif case in ("link", "uuid", "tree"):
        def mutate(bom):
            part = bom["components"][0]
            if case == "link":
                bom["dependencies"].clear()
            elif case == "uuid":
                part["purl"] = _DEP.replace(_CODEC, _PRIVATE)
            else:
                part["properties"][0]["value"] = "a" * 40
        rewrite_bom(report, mutate)
        summary = read(path)
    elif case == "manifest":
        project["manifest"] = "renv.lock"
    elif case == "provider":
        project["provider"] = "cyclonedx"
    elif case == "complete":
        summary["coverage"] = "complete_for_inputs"
    elif case == "authority":
        summary["advisories"]["source"] = "vdb"
    else:
        findings = report / "findings.json"
        row, = read(findings)
        if case == "role":
            row["reachability"].update(status="reachable", is_reachable=True)
        elif case == "versions":
            row["source_records"][0]["ranges"] = []
        elif case == "aliases":
            row["aliases"] = [row["cve"]]
        elif case == "source":
            row["source_records"][0]["package"] = {"purl": _DEP.replace(_CODEC, _PRIVATE)}
        elif case == "duplicate":
            row["source_records"].append(row["source_records"][0])
        elif case == "severity":
            row["severity"] = "CRITICAL"
        elif case == "fix":
            row["osv_fix_versions"] = ["1.2.3+3"]
        else:
            row["dependency_paths"][0]["steps"] = []
        write(findings, [row])
        if case not in ("duplicate", "severity"):
            write(report / project["artifacts"] / "findings.json", [row])
        summary["findings_sha256"] = _sha(findings)
    write(path, summary)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("No untrusted lookup"))
    assert watch.main([str(report), *argv[1:4], "-o", str(tmp_path / "again")]) == 4


@pytest.mark.parametrize("extra", [["--omit-dev"], ["--julia-build", "other"], ["--apply"], ["--base-root", "."],
                                   ["--renv-build", "other"]])
def test_approval_is_isolated(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_prepare(tmp_path), *extra])
    assert exc.value.code == 2
