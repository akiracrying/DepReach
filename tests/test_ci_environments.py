"""Check installed metadata and Yarn through discovery, findings, export and recheck."""
import hashlib
import json
import sys

import pytest

from scripts import ci, export_inventory, watch
from scripts.python_environment import read_environment
from tests.test_ci import advisory, read, write
from tests.test_python_environment import inspect_report, distribution, package, SECRET, URL, TARGET


def _scan(root, snapshot, name):
    out = root.parent / name
    args = [str(root), "--advisories", str(snapshot), "--offline", "--python-version", TARGET, "-o", str(out)]
    assert ci.main(args) == 0
    assert all(SECRET.encode() not in path.read_bytes() for path in out.rglob("*") if path.is_file())
    return out, read(out / "summary.json"), read(out / "findings.json")


@pytest.mark.parametrize("local", [False, True])
def test_auto_pip_inspect_exact_transitive_version_and_local_parent(tmp_path, local):
    root = tmp_path / "src"
    root.mkdir()
    parent = package("root", requires=["demo>=1"], requested=True)
    if local:
        parent["direct_url"] = {"url": URL, "dir_info": {"editable": True}}
    inspect_report(root, parent, package("demo", "1.0"))
    db = write(tmp_path / "db.json", [advisory()])
    out, summary, rows = _scan(root, db, "report")
    assert summary["projects"][0]["provider"] == "pip-inspect"
    assert summary["coverage"] == "partial" and not summary["applied"] and not summary["skipped"]
    assert len(rows) == 1 and rows[0]["purl"] == "pkg:pypi/demo@1.0"
    path = rows[0]["dependency_paths"][0]
    assert len(path["steps"]) == (0 if local else 2)
    assert path["status"] == ("unknown" if local else "resolved")
    assert watch.main([str(out), "-o", str(tmp_path / "watch"), "--advisories", str(db), "--offline"]) == (
        3 if local else 0)


@pytest.mark.parametrize("kind", ["site-packages", "pip-inspect"])
def test_inventory_command_sanitized_export_reimport(tmp_path, kind, monkeypatch):
    import depreach
    site = tmp_path / "private"
    site.mkdir()
    if kind == "site-packages":
        distribution(site, "parent", "Requires-Dist: demo>=1\n", requested=True)
        distribution(site, "demo")
        source = site
    else:
        source = inspect_report(site, package("parent", requires=["demo>=1"], requested=True), package("demo"))
    target = tmp_path / "out" / "installed.cdx.json"
    args = [f"--{kind}", str(source), "-o", str(target), "--python-version", TARGET]
    monkeypatch.setattr(sys, "argv", ["depreach", "inventory", *args])
    assert depreach.main() == 0
    data = target.read_bytes()
    assert SECRET.encode() not in data and b"private" not in data
    assert export_inventory.main(args) == 4 and target.read_bytes() == data
    result = json.loads(data)
    assert "depreach" not in result and result["bomFormat"] == "CycloneDX"
    assert {"name": "depreach:completeness", "value": "partial"} in result["metadata"]["properties"]
    _, summary, rows = _scan(target.parent, write(tmp_path / "db.json", [advisory()]), "report")
    assert summary["projects"][0]["provider"] == "cyclonedx"
    assert len(rows) == 1 and len(rows[0]["dependency_paths"][0]["steps"]) == 2


def test_inventory_does_not_write_to_imported_environment(tmp_path):
    with pytest.raises(SystemExit) as exc:
        export_inventory.main(["--site-packages", str(tmp_path), "-o", str(tmp_path / "unsafe.cdx.json")])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())


@pytest.mark.parametrize("filename", ["installed.json", "My project snapshot.v1.json"])
def test_arbitrary_inspect_filename_requires_explicit_export(tmp_path, filename, capsys):
    root = tmp_path / "source"
    root.mkdir()
    app = package("root", requires=["demo>=1"], requested=True)
    app["direct_url"] = {"url": URL, "dir_info": {"editable": True}}
    source = inspect_report(root, app, package("demo", "1.0")).rename(root / filename)
    before = source.read_bytes()
    with pytest.raises(ValueError):
        read_environment(source, python_version=TARGET)
    target = tmp_path / "export" / "installed.cdx.json"
    assert export_inventory.main(["--pip-inspect", str(source), "--python-version", TARGET,
                                  "-o", str(target)]) == 0
    assert capsys.readouterr() == ("DepReach inventory | 2 components | 1 with PURL | 1 without PURL | partial\n", "")
    assert source.read_bytes() == before
    assert SECRET.encode() not in target.read_bytes() and filename.encode() not in target.read_bytes()
    bom = read(target)
    assert {c["name"]: c.get("purl") for c in bom["components"]} == {"root": None, "demo": "pkg:pypi/demo@1.0"}
    metadata = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert metadata["depreach:provider"] == "pip-inspect"
    assert metadata["depreach:input_sha256"] == hashlib.sha256(before).hexdigest()

    # This same snapshot contains an advisory match. Ordinary discovery must ignore it.
    (root / "requirements.txt").write_bytes(b"other==1.0\n")
    _, summary, rows = _scan(root, write(tmp_path / "advisories.json", [advisory()]), "report")
    assert [p["manifest"] for p in summary["projects"]] == ["requirements.txt"]
    assert not rows and not summary["skipped"]


def test_explicit_report_with_only_direct_url_is_exported_without_purl(tmp_path, capsys):
    app = package("demo", "1.0", requested=True)
    app["direct_url"] = {"url": URL, "archive_info": {}}
    source = inspect_report(tmp_path, app).rename(tmp_path / "direct source.json")
    target = tmp_path / "direct.cdx.json"
    assert export_inventory.main(["--pip-inspect", str(source), "-o", str(target)]) == 3
    out, err = capsys.readouterr()
    assert not err and "0 with PURL | 1 without PURL | partial" in out
    component, = read(target)["components"]
    assert component["name"] == "demo" and not component.get("purl")
    assert SECRET not in out and SECRET.encode() not in target.read_bytes()


@pytest.mark.parametrize("data", [b"{", b'{"version":"2","installed":[]}', b'{"version":"1","installed":{}}'])
def test_explicit_report_rejects_bad_data_without_creating_export(tmp_path, data, capsys):
    source = tmp_path / f"{SECRET}.json"
    source.write_bytes(data)
    target = tmp_path / "invalid.cdx.json"
    assert export_inventory.main(["--pip-inspect", str(source), "-o", str(target)]) == 4
    out, err = capsys.readouterr()
    assert not out and err and SECRET not in err and str(tmp_path) not in err
    assert not target.exists() and source.read_bytes() == data


@pytest.mark.parametrize("kind", ["wrong_suffix", "directory"])
def test_explicit_report_requires_a_json_file(tmp_path, kind):
    if kind == "directory":
        source = tmp_path / "directory.json"
        source.mkdir()
        inspect_report(source, package("demo"))
    else:
        source = inspect_report(tmp_path, package("demo")).rename(tmp_path / "snapshot.json.txt")
    target = tmp_path / "invalid.cdx.json"
    with pytest.raises(SystemExit) as exc:
        export_inventory.main(["--pip-inspect", str(source), "-o", str(target)])
    assert exc.value.code == 2 and not target.exists()


def test_python_epoch_survives_export_and_watch(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    site = tmp_path / "installed"
    distribution(site, "demo", version="1!2.0", requested=True)
    target = root / "installed.cdx.json"
    assert export_inventory.main(["--site-packages", str(site), "-o", str(target)]) == 0
    db = write(tmp_path / "db.json", [advisory(fix="1!2.1")])
    out, summary, rows = _scan(root, db, "report")
    assert len(rows) == 1 and rows[0]["installed_version"] == "1!2.0"
    assert watch.main([str(out), "-o", str(tmp_path / "watch"), "--advisories", str(db), "--offline"]) == 0


@pytest.mark.parametrize("generation", ["classic", "berry"])
def test_yarn_automatic_two_step_path(tmp_path, generation):
    root = tmp_path / "app"
    write(root / "package.json", {"name": "example", "dependencies": {"parent": "^2.0.0"}})
    if generation == "classic":
        lock = """# yarn lockfile v1
parent@^2.0.0:
  version "2.0.0"
  resolved "https://registry.yarnpkg.com/parent/-/parent-2.0.0.tgz"
  dependencies:
    demo "^1.0.0"
demo@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/demo/-/demo-1.0.0.tgz"
"""
    else:
        lock = """__metadata:
  version: 8
"example@workspace:.":
  version: 0.0.0-use.local
  resolution: "example@workspace:."
  dependencies:
    parent: "npm:^2.0.0"
"parent@npm:^2.0.0":
  version: 2.0.0
  resolution: "parent@npm:2.0.0"
  dependencies:
    demo: "npm:^1.0.0"
"demo@npm:^1.0.0":
  version: 1.0.0
  resolution: "demo@npm:1.0.0"
"""
    (root / "yarn.lock").write_text(lock, encoding="utf-8")
    out, summary, rows = _scan(root, write(tmp_path / "db.json", [advisory("npm")]), "scan")
    assert not summary["skipped"] and len(summary["projects"]) == 1
    assert summary["projects"][0]["provider"] == "yarn" and summary["projects"][0]["update"] == "not_requested"
    assert len(rows) == 1 and rows[0]["purl"] == "pkg:npm/demo@1.0.0"
    assert len(rows[0]["dependency_paths"][0]["steps"]) == 2
    assert not (out / "project-0001/proposal.json").exists()
