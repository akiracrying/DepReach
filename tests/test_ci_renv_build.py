"""R lock entries identify package parents independently of project roots."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline
from tests.test_watch import rewrite_bom


pytestmark = pytest.mark.usefixtures("offline")
_CODEC = "pkg:cran/Codec@1.2-3"
_GATEWAY = "pkg:cran/Gateway@2.0"


def _prepare(tmp_path, *, roots=True, registry="https://cloud.r-project.org", modern=False):
    inventory = tmp_path / "source"

    def pin(name, version="1.0", **fields):
        return {"Package": name, "Version": version, "Source": "Repository", "Repository": "CRAN", **fields}

    edges = {"Imports": ["Codec (>= 1.2.3)", "Secret"], "Suggests": ["Optional"]} if modern else {
        "Requirements": ["R", "Codec", "Secret"]}
    lock = write(inventory / "renv.lock", {
        "R": {"Version": "4.4.2", "Repositories": [{"Name": "CRAN", "URL": registry}]},
        "Packages": {"Gateway": pin("Gateway", "2.0", **edges), "Codec": pin("Codec", "1.2-3"),
                     "Optional": pin("Optional"), "Secret": pin("Secret", RemoteUrl="https://private.invalid")},
    })
    approval = write(tmp_path / "approval.json", {
        "schema": 1, "lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(), "roots": ["Gateway"]})
    snapshot = write(tmp_path / "snapshot.json", [
        record("CRAN", "Codec", "1.2.3"), dict(record("CRAN", "codec", "1.2-3"), id="TEST-case"),
        dict(record("CRAN", "Secret", "1.0"), id="TEST-private"), record("npm", "Codec", "1.2-3"),
    ])
    return [str(inventory), "--offline", "--advisories", str(snapshot),
            *(["--renv-build", str(approval)] if roots else []), "--fail-on", "any", "-o", str(tmp_path / "out")]


@pytest.mark.parametrize("roots", [False, True])
@pytest.mark.parametrize("modern", [False, True])
def test_paths_only_from_selected_roots(tmp_path, roots, modern, monkeypatch):
    argv = _prepare(tmp_path, roots=roots, modern=modern)
    inventory, report = Path(argv[0]), Path(argv[-1])
    assert "r" in detect_project_type(str(inventory))
    assert discover(inventory) == ([inventory / "renv.lock"], [])
    calls = []
    original = ci.Advisories.lookup

    def trace(self, purl):
        calls.append(purl)
        return original(self, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", trace)
    assert ci.main(argv) == 1
    summary = read(report / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "renv" and summary["coverage"] == "partial"
    assert project["renv_counts"] == {"packages": 4, "public": 3, "other": 1, "edges": 1,
                                      "missing_edges": 1, "optional": int(modern)}
    assert ("renv_roots_unknown" in project["inventory_reasons"]) is (not roots)
    assert ("renv_build" in project) is roots
    assert calls == project["packages"] == [_CODEC, _GATEWAY, "pkg:cran/Optional@1.0"]
    row, = read(report / "findings.json")
    assert row["purl"] == _CODEC and row["installed_version"] == "1.2-3" and row["cve"] == "TEST-CRAN"
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    path, = row["dependency_paths"]
    if roots:
        assert path["status"] == "resolved" and [s["purl"] for s in path["steps"]] == [_GATEWAY, _CODEC]
    else:
        assert path["status"] == "unknown" and not path["steps"]
        assert [p["purl"] for p in path["locked_parents"]] == [_GATEWAY]
        assert "Recorded parents in renv.lock" in (report / "index.html").read_text(encoding="utf-8")
    assert "renv" in (report / "summary.md").read_text(encoding="utf-8")
    assert read(report / "results.sarif")["runs"][0]["results"][0]["properties"]["dependency_paths"] == [path]
    assert dependency_explain.packets(report, 1)[1]
    for number in range(2):
        output = tmp_path / str(number)
        assert watch.main([str(report), *argv[1:4], "-o", str(output)]) == 0
        assert read(output / "findings.json") == [row]
        assert read(output / "summary.json")["projects"][0]["renv_counts"] == project["renv_counts"]
        report = output
    assert calls == project["packages"] * 3
    assert all(b"Secret" not in p.read_bytes() and b"private.invalid" not in p.read_bytes()
               for root in (report, Path(argv[-1])) for p in root.rglob("*") if p.is_file())


@pytest.mark.parametrize("approve_extra", [True, False])
def test_alternate_parent_requires_its_own_path(tmp_path, approve_extra):
    argv = _prepare(tmp_path)
    lock, receipt = Path(argv[0]) / "renv.lock", Path(argv[5])
    doc = read(lock)
    doc["Packages"]["Optional"]["Requirements"] = ["Codec"]
    write(lock, doc)
    roots = ["Gateway", "Optional"] if approve_extra else ["Gateway"]
    write(receipt, dict(read(receipt), lock_sha256=hashlib.sha256(lock.read_bytes()).hexdigest(), roots=roots))
    assert ci.main(argv) == 1
    row, = read(Path(argv[-1]) / "findings.json")
    path, = row["dependency_paths"]
    assert path["steps"][-1]["alternate_parents"] == (["depreach:renv:3"] if approve_extra else [])
    assert watch._load(Path(argv[-1]))[0]["findings"]


@pytest.mark.parametrize("omit", [True, False])
def test_private_registry_with_public_name_cannot_be_queried(tmp_path, monkeypatch, omit):
    argv = _prepare(tmp_path, roots=False, registry="https://private.invalid")
    monkeypatch.setattr(ci.Advisories, "lookup", lambda *a: pytest.fail("No private coordinates"))
    assert ci.main([*argv, *(["--omit-dev"] if omit else [])]) == 3
    report = Path(argv[-1])
    summary = read(report / "summary.json")
    assert summary["versions_checked"] == 0 and summary["projects"][0]["packages"] == []
    assert "renv_registry_unknown" in summary["projects"][0]["inventory_reasons"]
    assert not watch._load(report)[0]["findings"]
    assert b"private.invalid" not in (report / "index.html").read_bytes()


@pytest.mark.parametrize("case", ["digest", "lower", "private", "duplicate", "absent", "type", "schema",
                                  "extra", "empty", "overlap", "mixed", "late", "late_receipt"])
def test_conflicting_roots_fail_before_publication(tmp_path, case, monkeypatch):
    argv = _prepare(tmp_path)
    receipt = Path(argv[5])
    approval = read(receipt)
    if case == "digest":
        approval["lock_sha256"] = "0" * 64
    elif case == "schema":
        approval["schema"] = True
    elif case == "extra":
        approval["edges"] = []
    elif case == "overlap":
        argv[5] = str(Path(argv[0]) / "approval.json")
        receipt = Path(argv[5])
    elif case == "mixed":
        write(Path(argv[0]) / "renv2" / "renv.lock", {})
    elif case.startswith("late"):
        original = ci.write_json
        file = receipt if case == "late_receipt" else Path(argv[0]) / "renv.lock"

        def change(path, data):
            original(path, data)
            if path.name == "open-risks.json":
                file.write_bytes(file.read_bytes() + b" ")

        monkeypatch.setattr(ci, "write_json", change)
    else:
        approval["roots"] = {"empty": [], "type": [True], "duplicate": ["Gateway"] * 2, "lower": ["gateway"],
                             "private": ["Secret"], "absent": ["Absent"]}[case]
    write(receipt, approval)
    if not case.startswith("late"):
        monkeypatch.setattr(ci.Advisories, "lookup", lambda *a: pytest.fail("Untrusted approval"))
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


@pytest.mark.parametrize("case", ["roots", "build", "digest", "count", "graph", "link", "registry", "row",
                                  "role", "complete", "package", "provider", "manifest", "authority",
                                  "labels", "versions", "fix", "relabel"])
def test_recheck_rejects_spliced_reports_before_lookup(tmp_path, case, monkeypatch):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    report = Path(argv[-1])
    path = report / "summary.json"
    summary = read(path)
    project, = summary["projects"]
    if case == "roots":
        project["renv_build"]["roots"] = ["depreach:renv:1"]
    elif case == "build":
        del project["renv_build"]
    elif case == "digest":
        project["input_sha256"] = "a" * 64
    elif case == "graph":
        project["renv_graph_sha256"] = "a" * 64
    elif case == "count":
        project["renv_counts"]["edges"] = True
    elif case in ("link", "registry"):
        def mutate(bom):
            if case == "link":
                bom["dependencies"].clear()
            else:
                bom["components"][0]["purl"] += "?repository_url=private"
        rewrite_bom(report, mutate)
        summary = read(path)
    elif case == "manifest":
        project["manifest"] = "mix.lock"
    elif case == "provider":
        project["provider"] = "cyclonedx"
    elif case == "relabel":
        project.update(provider="cyclonedx", manifest="sbom.json")
        for field in ("renv_build", "renv_counts", "renv_graph_sha256"):
            del project[field]
    elif case == "complete":
        summary["coverage"] = "complete_for_inputs"
    elif case == "authority":
        summary["advisories"]["source"] = "vdb"
    else:
        findings = report / "findings.json"
        row, = read(findings)
        if case == "role":
            row["reachability"].update(status="reachable", is_reachable=True)
        elif case == "package":
            row["package"] = "codec"
        elif case == "versions":
            row["source_records"][0]["versions"] = ["9.9"]
        elif case == "labels":
            row["source_records"][0]["id"] = "TEST-other"
        elif case == "fix":
            row["osv_fix_versions"] = ["2.0"]
        else:
            row["dependency_paths"][0]["steps"] = []
        write(findings, [row])
        write(report / project["artifacts"] / "findings.json", [row])
        summary["findings_sha256"] = hashlib.sha256(findings.read_bytes()).hexdigest()
    write(path, summary)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("No untrusted lookup"))
    assert watch.main([str(report), *argv[1:4], "-o", str(tmp_path / "again")]) == 4


@pytest.mark.parametrize("extra", [["--omit-dev"], ["--renv-build", "other"], ["--apply"], ["--base-root", "."],
                                   ["--vcpkg-status", "status"]])
def test_root_selection_requires_an_isolated_scan(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_prepare(tmp_path), *extra])
    assert exc.value.code == 2
