"""Guard the common offline approval and replay boundaries for OS package exports."""
from hashlib import sha256
from pathlib import Path

import pytest

from scripts import ci, watch
from tests import apk_fixtures, deb_fixtures
from tests.test_ci import read, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


@pytest.fixture(params=["dpkg", "apk"])
def adapter(request):
    return request.param


@pytest.fixture
def prepare(adapter):
    return (deb_fixtures if adapter == "dpkg" else apk_fixtures).prepare


@pytest.fixture
def purl(adapter):
    return (deb_fixtures if adapter == "dpkg" else apk_fixtures).PURL


@pytest.fixture
def export_name(adapter):
    return {"dpkg": "dpkg-status", "apk": "apk-installed"}[adapter]


def test_new_source_advisory_reuses_three_distinct_installed_binaries(tmp_path, prepare, purl, adapter):
    argv = prepare(tmp_path, "multiarch" if adapter == "dpkg" else "siblings")
    previous = write(tmp_path / "previous.json", [])
    assert ci.main([*argv[:3], str(previous), *argv[4:]]) == 0
    output = tmp_path / "watch"
    assert watch.main([argv[-1], *argv[1:4], "--previous-advisories", str(previous), "-o", str(output)]) == 0
    assert read(output / "watch.json")["events"]
    row, = read(output / "findings.json")
    assert row["purl"] == purl and len(row["dependency_paths"]) == 3
    assert watch._load(output)[0]["findings"]


@pytest.mark.parametrize("case", ["transitive", "raw", "other_release", "ambiguous", "missing"])
def test_no_complete_coverage_claim(tmp_path, prepare, adapter, case):
    if case == "ambiguous":
        case = "alternative" if adapter == "dpkg" else "virtual"
    argv = prepare(tmp_path, case)
    del argv[-4:-2]
    assert ci.main([*argv, "--require-complete"]) == 3


@pytest.mark.parametrize("extra", [["--duplicate", "other"], ["--apply"], ["--base-root", "."],
                                   ["--julia-build", "other"], ["--omit-dev"], ["--target-os", "linux"]])
def test_selection_is_read_only(tmp_path, prepare, adapter, extra):
    if extra[0] == "--duplicate":
        extra = [f"--{adapter}-build", "other"]
    with pytest.raises(SystemExit) as exc:
        ci.main([*prepare(tmp_path), *extra])
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("filename", ["inventory", "approval.json"])
def test_verify_selected_bytes_after_lookup(tmp_path, prepare, export_name, filename, monkeypatch):
    if filename == "inventory":
        filename = export_name
    argv = prepare(tmp_path)
    target = Path(argv[0]) / filename if filename != "approval.json" else tmp_path / filename
    original = ci.write_json

    def change(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            target.write_bytes(target.read_bytes() + b" ")

    monkeypatch.setattr(ci, "write_json", change)
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


@pytest.mark.parametrize("mutate", [
    lambda r, adapter: r.update(package=r["dependency_paths"][0][adapter]["binary"]),
    lambda r, adapter: r.update(installed_version=deb_fixtures.BINARY if adapter == "dpkg" else apk_fixtures.FIX),
    lambda r, adapter: r.update(osv_fix_versions=["1:2.0-1" if adapter == "dpkg" else "1.2.3-r1"]),
    lambda r, adapter: r.update(installation_paths=[]),
    lambda r, adapter: r.update(gleam_call_evidence={}),
    lambda r, adapter: r["source_records"][0].update(matched=False),
    lambda r, adapter: r["source_records"][0].update(ranges=[], versions=["1:2.0-1" if adapter == "dpkg" else apk_fixtures.FIX]),
    lambda r, adapter: r["dependency_paths"][0][adapter].update(architecture="i386"),
    lambda r, adapter: r["dependency_paths"][0][adapter].update(
        version=deb_fixtures.VERSION if adapter == "dpkg" else apk_fixtures.FIX),
    lambda r, adapter: r["dependency_paths"][0]["steps"][-1][adapter].update(root=True),
    lambda r, adapter: r["dependency_paths"][0]["steps"][-1].update(
        purl=r["purl"].replace("13", "12").replace("3.24", "3.23")),
    lambda r, adapter: r["dependency_paths"][0].update(steps=[]),
])
def test_watch_rechecks_identity_and_scope_before_lookup(tmp_path, adapter, prepare, mutate, monkeypatch):
    argv = prepare(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    findings = saved / "findings.json"
    row, = read(findings)
    mutate(row, adapter)
    write(saved / "project-0001/findings.json", [row])
    write(findings, [row])
    summary = saved / "summary.json"
    write(summary, dict(read(summary), findings_sha256=sha256(findings.read_bytes()).hexdigest()))
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("unexpected lookup"))
    output = tmp_path / "rejected"
    assert watch.main([str(saved), *argv[1:4], "-o", str(output)]) == 4
    assert read(output / "watch.json")["error"]["stage"] == "previous_report"
    assert not (output / "findings.json").exists()


@pytest.mark.parametrize("filename", ["bom.json", "spdx.json"])
def test_imported_sbom_does_not_authorize_sources(tmp_path, prepare, export_name, purl, filename, monkeypatch):
    from tests.test_polyglot import cdx
    from tests.test_spdx import _doc, _pkg, CHILD
    argv = prepare(tmp_path, "raw")
    (Path(argv[0]) / export_name).rename(tmp_path / "archived-status")
    data = cdx({"name": "codec", "purl": purl}) if filename == "bom.json" else _doc(_pkg(CHILD, "codec", purl))
    write(Path(argv[0]) / filename, data)
    monkeypatch.setattr(ci.Advisories, "lookup", lambda *a: pytest.fail("unapproved lookup"))
    assert ci.main(argv) == 3
    project, = read(Path(argv[-1]) / "summary.json")["projects"]
    assert not project["packages"] and project["versions_checked"] == 0


def test_source_path_budget_accounts_for_all_advisories(tmp_path, prepare, export_name, monkeypatch):
    argv = prepare(tmp_path)
    original = ci.Advisories.lookup

    def repeat(self, purl):
        rows, gaps = original(self, purl)
        return rows * 30_000, gaps

    monkeypatch.setattr(ci.Advisories, "lookup", repeat)
    assert ci.main(argv) == 4
    assert read(Path(argv[-1]) / "findings.json") == []
    assert read(Path(argv[-1]) / "summary.json")["errors"] == [
        {"stage": "scan", "manifest": export_name, "kind": "ValueError"}]
