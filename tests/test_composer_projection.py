"""Replay a bound Composer projection without trusting a new set of root edges."""
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import doctor, watch
from tests.test_ci import read, write
from tests.test_composer_paths import _project, _record, _scan
from tests.test_fleet import offline
from tests.test_watch import recheck


@pytest.mark.parametrize("change", [
    "removed", "hash", "input", "manifest", "scope", "counter", "extra", "removed_roots", "include_dev",
    "added_root", "runtime_dev", "cycle", "orphan", "unknown", "bad_type", "coordinate", "untrusted_label",
])
def test_watch_rejects_relabelled_composer_evidence(tmp_path, change, monkeypatch):
    folder = tmp_path / "source"
    _project(folder)
    source = _scan(folder, [])
    sbom = source / "project-0001/sbom.json"
    data, summary = read(sbom), read(source / "summary.json")
    project, = summary["projects"]
    graph = project["composer_graph"]
    assert graph["direct"] == 2 and graph["transitive"] == graph["development"] == 1
    refs = [row["bom-ref"] for row in data["components"]]
    root = data["metadata"]["component"]["bom-ref"]
    edges = {row["ref"]: row["dependsOn"] for row in data["dependencies"]}
    if change == "removed":
        del project["composer_graph"]
    elif change == "removed_roots":
        del edges[root]
    elif change in ("input", "manifest"):
        project[change + "_sha256"] = "1" * 64
    elif change == "hash":
        graph["sha256"] = "a" * 64
    elif change == "scope":
        data["components"][-1]["properties"][0]["value"] = "runtime"
    elif change == "bad_type":
        graph["development"] = True
    elif change == "untrusted_label":
        data["components"][0]["properties"][0]["private"] = "omitted"
    elif change == "counter":
        graph["direct"] += 1
    elif change == "extra":
        graph["unexpected"] = True
    elif change == "include_dev":
        summary["include_dev"] = False
    elif change == "added_root":
        edges[root] = sorted(refs)
    elif change == "runtime_dev":
        edges[refs[0]].append(refs[2])
    elif change == "cycle":
        edges[refs[1]] = [refs[0]]
    elif change == "orphan":
        del edges[refs[0]]
        edges[refs[2]] = [refs[1]]  # The leaf would now depend solely on a development ancestor.
    elif change == "coordinate":
        row = data["components"][0]
        row.update(name="alt", purl="pkg:composer/example/alt@1.0.0")
        project["packages"] = sorted(row["purl"] for row in data["components"])
    else:
        project["inventory_reasons"] = ["composer_root_requirements_unknown"]
    data["dependencies"] = [{"ref": key, "dependsOn": children} for key, children in edges.items()]
    write(sbom, data)
    project["sbom_sha256"] = hashlib.sha256(sbom.read_bytes()).hexdigest()
    write(source / "summary.json", summary)
    monkeypatch.setattr(watch, "Advisories", lambda *_a, **_kw: pytest.fail("inconsistent evidence"))
    result, info = recheck(source, [_record()], code=4)
    assert info["status"] == "error" and not info["events"]
    assert not (result / "summary.json").exists()


@pytest.mark.parametrize("mode", ["valid", "stale", "invalid", "large", "duplicate", "hardlink"])
def test_doctor_only_describes_a_matched_graph(tmp_path, capsys, monkeypatch, mode):
    root = tmp_path / "project"
    _project(root)
    file = root / "composer.json"
    if mode == "stale":
        file.write_bytes(file.read_bytes().replace(b"private-root/app", b"private-root/new"))
    elif mode == "invalid":
        file.write_bytes(b"{")
    elif mode == "large":
        file.write_bytes(file.read_bytes() + b" " * (1024 * 1024))
    elif mode == "duplicate":
        file.write_bytes(b'{"require":{},' + file.read_bytes()[1:])
    elif mode == "hardlink":
        try:
            os.link(file, tmp_path / "second-link.json")
        except PermissionError:
            # Some Windows sandboxes deny even two names inside one test directory.
            lstat = Path.lstat

            def linked(path):
                info = lstat(path)
                if path != file:
                    return info
                return SimpleNamespace(st_mode=info.st_mode, st_file_attributes=0, st_nlink=2)

            monkeypatch.setattr(Path, "lstat", linked)
    options = [str(root), "--advisories", str(write(tmp_path / "snapshot.json", [_record()]))]
    assert doctor.main([*options, "--json"]) == 0
    state = json.loads(capsys.readouterr().out)
    project, = state["projects"]
    assert project["status"] == "ready" and project["completeness"] == "partial"
    assert ("composer_graph" in project) is (mode == "valid")
    assert any("composer.json" in hint for hint in state["hints"]) is (mode != "valid")
    assert "private-root" not in json.dumps(state)
    assert doctor.main(options) == 0
    output = capsys.readouterr().out
    assert ("Composer requirements · 2 direct · 1 transitive · 1 development" in output) is (mode == "valid")
