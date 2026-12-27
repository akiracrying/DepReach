"""Reconcile a mixed R selection with OSV data and its saved graph."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, ci_data, dependency_explain, watch
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline
from tests.test_shadow_candidates import _rewrite
from tests.test_watch import rewrite_bom


pytestmark = pytest.mark.usefixtures("offline")
_CHANNELS = {"software": "bioc", "annotation": "data/annotation", "experiment": "data/experiment",
             "workflows": "workflows", "books": "books"}
_GATEWAY = "pkg:cran/Gateway@2.0"
_INDEX = "a" * 64
_PREFIX = "https://bioconductor.org/packages/"


def _purl(channel="software", release="3.21"):
    return f"pkg:generic/bioconductor/Codec@1.2-3?bioconductor_release={release}&channel={channel}"


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _prepare(root, *, schema=2, channel="software", release="3.21", requirement="Codec (>= 1.2.3)"):
    lock = write(root / "source/renv.lock", {
        "R": {"Version": "4.5.2", "Repositories": [{"Name": "CRAN", "URL": "https://cloud.r-project.org"}]},
        "Bioconductor": {"Version": release},
        "Packages": {
            "Gateway": {"Package": "Gateway", "Version": "2.0", "Repository": "CRAN", "Source": "Repository",
                        "Imports": [requirement]},
            "Codec": {"Package": "Codec", "Version": "1.2-3", "Source": "Bioconductor"},
            "Private": {"Package": "Private", "Version": "1.0", "Source": "Bioconductor",
                        "RemoteUrl": "https://privateMarker.invalid"},
        }})
    receipt = {"schema": schema, "lock_sha256": _sha(lock), "roots": ["Gateway"]}
    if schema == 2:
        pin = {"name": "Codec", "version": "1.2-3", "repository": _PREFIX + release + "/" + _CHANNELS[channel],
               "index_sha256": _INDEX}
        receipt["bioconductor"] = {"release": release, "r_version": "4.5.2", "packages": [pin]}
    build = write(root / "build.json", receipt)
    match = record("Bioconductor", "Codec")
    match["affected"][0].update(versions=[], ranges=[{"type": "ECOSYSTEM", "events": [
        {"introduced": "1.2-2"}, {"fixed": "1.2-4"}]}])
    db = write(root / "snapshot.json", [
        match, record("CRAN", "Codec", "1.2-3"),
        dict(record("Bioconductor", "codec"), id="TEST-case"),
        dict(record("Bioconductor", "Gateway", "2.0"), id="TEST-other"),
        dict(record("Bioconductor", "Private", "1.0"), id="TEST-private")])
    return [str(lock.parent), "--offline", "--advisories", str(db),
            *(["--renv-build", str(build)] if schema else []),
            "--fail-on", "any", "-o", str(root / "out")]


def _scan(argv, status=1):
    assert ci.main(argv) == status
    out = Path(argv[-1])
    summary = read(out / "summary.json")
    assert summary["exit_code"] == status and summary["coverage"] == "partial" and not summary["errors"]
    watch._load(out)
    return out, summary["projects"][0], read(out / "findings.json")


@pytest.mark.parametrize("channel", _CHANNELS)
def test_mixed_registry_path(tmp_path, channel):
    argv = _prepare(tmp_path, channel=channel)
    out, project, rows = _scan(argv)
    assert project["packages"] == [_GATEWAY, _purl(channel)] and project["versions_checked"] == 2
    assert project["renv_counts"] == {"packages": 3, "public": 2, "other": 1, "edges": 1,
                                      "missing_edges": 0, "optional": 0}
    assert project["renv_build"]["bioconductor"] == {"release": "3.21", "packages": 1, "r_version": "4.5.2"}
    row, = rows
    assert row["purl"] == _purl(channel) and row["package"] == "Codec" and row["installed_version"] == "1.2-3"
    assert row["cve"] == "TEST-Bioconductor" and row["osv_fix_versions"] == ["1.2-4"]
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    path, = row["dependency_paths"]
    assert path["status"] == "resolved" and [s["purl"] for s in path["steps"]] == [_GATEWAY, _purl(channel)]
    assert path["bioconductor"] == {"channel": channel, "release": "3.21", "index_sha256": _INDEX}
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["dependency_paths"] == [path]
    assert "CRAN (1) and Bioconductor 3.21 (1)" in (out / "summary.md").read_text(encoding="utf-8")
    page = (out / "index.html").read_text(encoding="utf-8")
    assert f"Bioconductor 3.21 · {channel}" in page and _INDEX in page
    assert all(b"privateMarker" not in p.read_bytes() for p in out.rglob("*") if p.is_file())
    assert dependency_explain.packets(out, 1)[1]
    for index in range(2):
        next_report = tmp_path / f"watch-{index}"
        assert watch.main([str(out), *argv[1:4], "-o", str(next_report)]) == 0
        assert read(next_report / "findings.json") == rows
        assert read(next_report / "summary.json")["projects"][0]["renv_build"] == project["renv_build"]
        watch._load(next_report)
        out = next_report


@pytest.mark.parametrize("schema", [0, 1])
def test_old_approval_never_relabels_a_bioconductor_entry(tmp_path, schema, monkeypatch):
    argv = _prepare(tmp_path, schema=schema)
    calls = []
    original = ci.Advisories.lookup

    def lookup(self, purl):
        calls.append(purl)
        return original(self, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", lookup)
    out, project, rows = _scan(argv, 0)
    assert calls == project["packages"] == [_GATEWAY] and not rows
    assert project["renv_counts"]["missing_edges"] == 1 and project["renv_counts"]["other"] == 2
    assert b"Codec" not in (out / "project-0001/sbom.json").read_bytes()


def test_version_gap_keeps_the_advisory_but_drops_the_route(tmp_path):
    out, project, rows = _scan(_prepare(tmp_path, requirement="Codec (> 1.2.3)"))
    path, = rows[0]["dependency_paths"]
    assert path["status"] == "unknown" and not path["steps"]
    assert "renv_version_mismatch" in project["inventory_reasons"]
    assert "renv.lock" in (out / "index.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("mode", ["software", "annotation", "release"])
def test_scoped_purl_does_not_cross_channels_or_releases(tmp_path, mode):
    argv = _prepare(tmp_path)
    snapshot = Path(argv[3])
    data = read(snapshot)
    purl = _purl(release="3.22") if mode == "release" else _purl(mode)
    data[0]["affected"][0]["package"]["purl"] = purl
    write(snapshot, data)
    _, project, rows = _scan(argv, 1 if mode == "software" else 0)
    assert bool(rows) == (mode == "software")
    if mode != "software":
        assert "osv_bioconductor_scope_unresolved" in project["lookup_issues"]


@pytest.mark.parametrize("mode", ["version", "name", "index", "release", "runtime", "remote", "source", "ambiguous",
                                   "mirror", "channel", "duplicate", "lock", "roots", "case"])
def test_contradictions_abort_before_lookup(tmp_path, mode, monkeypatch):
    argv = _prepare(tmp_path)
    path, approval = Path(argv[0]) / "renv.lock", Path(argv[5])
    lock, receipt = read(path), read(approval)
    packages = lock["Packages"]
    data = receipt["bioconductor"]
    pin, = data["packages"]
    if mode == "version":
        pin["version"] = "1.2.3"
    elif mode == "name":
        pin["name"] = "codec"
    elif mode == "index":
        pin["index_sha256"] = True
    elif mode == "release":
        lock["Bioconductor"]["Version"] = "3.22"
    elif mode == "runtime":
        lock["R"]["Version"] = "4.4.0"
    elif mode == "remote":
        packages["Codec"]["RemoteSha"] = "b" * 40
    elif mode == "source":
        packages["Codec"].update(Source="Repository", Repository="CRAN")
    elif mode == "ambiguous":
        packages["Codec"]["Repository"] = "Bioconductor 3.22"
    elif mode == "mirror":
        pin["repository"] = "https://privateMarker.invalid/packages/3.21/bioc"
    elif mode == "channel":
        pin["repository"] += "/../data/annotation"
    elif mode == "duplicate":
        data["packages"].append(pin)
    elif mode == "roots":
        receipt["roots"] = ["Private"]
    elif mode == "case":
        packages["codec"] = dict(packages["Codec"], Package="codec")
    write(path, lock)
    receipt["lock_sha256"] = "b" * 64 if mode == "lock" else _sha(path)
    write(approval, receipt)
    monkeypatch.setattr(ci_data.Advisories, "prefetch", lambda *_: pytest.fail("unexpected prefetch"))
    assert ci.main(argv) == 4
    assert not (Path(argv[-1]) / "findings.json").exists()


@pytest.mark.parametrize("change", ["index", "channel", "purl", "path", "release", "runtime", "count", "schema"])
def test_watch_refuses_altered_registry_binding(tmp_path, change, monkeypatch):
    argv = _prepare(tmp_path)
    out, project, rows = _scan(argv)
    if change in {"index", "channel", "purl"}:
        def edit(bom):
            item, = [c for c in bom["components"] if c["name"] == "Codec"]
            if change == "index":
                item["properties"][0]["value"] = "b" * 64
            else:
                item["purl"] = _purl("annotation") if change == "channel" else "pkg:cran/Codec@1.2-3"

        rewrite_bom(out, edit)
    elif change == "path":
        rows[0]["dependency_paths"][0]["bioconductor"]["release"] = "3.22"
        _rewrite(out, rows)
    else:
        summary = read(out / "summary.json")
        build = summary["projects"][0]["renv_build"]
        if change == "schema":
            build["schema"] = 1
        else:
            field = {"release": "release", "runtime": "r_version", "count": "packages"}[change]
            build["bioconductor"][field] = {"release": "3.22", "runtime": "4.4.0", "count": True}[change]
        write(out / "summary.json", summary)
    monkeypatch.setattr(watch, "Advisories", lambda *_a, **_k: pytest.fail("provider loaded"))
    assert watch.main([str(out), *argv[1:4], "-o", str(tmp_path / "fresh")]) == 4


@pytest.mark.parametrize("kind", ["version", "git"])
def test_a_positive_record_does_not_hide_unresolved_evidence(tmp_path, kind):
    argv = _prepare(tmp_path)
    out, project, rows = _scan(argv)
    assert project["lookup_issues"] == []
    record, = rows[0]["source_records"]
    if kind == "version":
        record["versions"].append("v1")
        gap = "osv_invalid_version"
    else:
        record["ranges"].append({"type": "GIT", "events": [{"introduced": "0"}]})
        gap = "osv_range_unresolved"
    _rewrite(out, rows)
    with pytest.raises(ValueError):
        watch._load(out)
    with pytest.raises(ValueError):
        dependency_explain.packets(out, 1)
    # A real match with an explicit gap must remain inspectable.
    summary = read(out / "summary.json")
    summary["projects"][0]["lookup_issues"] = [gap]
    write(out / "summary.json", summary)
    watch._load(out)
    assert dependency_explain.packets(out, 1)[1]
