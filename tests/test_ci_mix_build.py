"""Bind only the public portion of a selected production Mix graph."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, ci_data
from tests.test_ci import read, write
from tests.test_ci_hex import _CODEC, _PUBLIC, _pin, _scan
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _package(app, name):
    return {"app": app, "name": name, "version": "1.2.3", "outer_sha256": "b" * 64}


def _prepare(root):
    args = _scan(root)
    source = Path(args[0])
    lock = source / "mix.lock"
    # A legitimate public development pin must stay outside the production selection.
    lock.write_text(lock.read_text(encoding="utf-8").replace(
        "%{", "%{" + _pin("local_dev", "unused_package") + ","), encoding="utf-8")
    receipt = {"schema": 1, "environment": "prod", "lock_sha256": _sha(lock),
               "manifest_sha256": _sha(source / "mix.exs"),
               "public_packages": [_package("local_codec", "public_codec"), _package("private_gateway", "gateway")],
               "roots": ["private_gateway"], "edges": [{"from": "private_gateway", "to": "local_codec"}]}
    build = write(root / "build.json", receipt)
    return [*args[:-2], "--mix-build", str(build), "--fail-on", "any", *args[-2:]]


def test_mix_production_selection_follows_the_approved_application_alias(tmp_path, monkeypatch):
    args = _prepare(tmp_path)
    seen = set()
    original = ci_data.Advisories.lookup

    def track(self, purl):
        seen.add(purl)
        return original(self, purl)

    monkeypatch.setattr(ci_data.Advisories, "lookup", track)
    assert ci.main(args) == 1
    assert seen == {_PUBLIC, _CODEC}
    out = Path(args[-1])
    summary = read(out / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "hex" and project["manifest"] == "mix.lock"
    assert project["completeness"] == summary["coverage"] == "partial"
    assert project["versions_checked"] == project["instances"] == 2
    assert sorted(project["packages"]) == [_PUBLIC, _CODEC]
    assert set(project["inventory_reasons"]) == {
        "hex_requirements_unverified", "mix_coverage_unverified", "mix_unapproved_pins"}
    build = project["mix_build"]
    assert (build["pins"], build["selected"], build["roots"], build["edges"]) == (6, 2, 1, 1)
    assert build["manifest_sha256"] == project["manifest_sha256"] == _sha(Path(args[0]) / "mix.exs")
    assert build["lock_sha256"] == project["input_sha256"] == _sha(Path(args[0]) / "mix.lock")
    assert build["build_sha256"] == _sha(tmp_path / "build.json")
    row, = read(out / "findings.json")
    assert row["purl"] == _CODEC and row["component_refs"] == ["depreach:hex:2"]
    path, = row["dependency_paths"]
    assert path["status"] == "resolved" and path["outer_sha256"] == "b" * 64
    assert [s["purl"] for s in path["steps"]] == [_PUBLIC, _CODEC]
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    item, = read(out / "results.sarif")["runs"][0]["results"]
    assert item["properties"]["dependency_paths"] == [path] and "codeFlows" not in item
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "Mix production" in html and "b" * 64 in html and "2 of 6 pins approved" in html
    for report in out.rglob("*"):
        if report.is_file():
            assert not any(token in report.read_bytes() for token in (
                b"local_codec", b"private_gateway", b"private_org", b"private_package", b"unused_package",
                b"private.invalid", b"local_dev", b"1.1.1", b"Private manifest"))
    assert ci.main([*args[:-1], str(tmp_path / "strict"), "--require-complete"]) == 3


@pytest.mark.parametrize("damage", ["lock", "manifest", "absent", "nested", "second", "inside", "inside_output",
                                    "checkout", "stale", "private", "missing", "extra", "float", "duplicate_key"])
def test_invalid_mix_build_stops_before_lookup(tmp_path, monkeypatch, damage):
    args = _prepare(tmp_path)
    root, document = Path(args[0]), tmp_path / "build.json"
    build = read(document)
    if damage in ("lock", "manifest"):
        path = root / ("mix.lock" if damage == "lock" else "mix.exs")
        path.write_bytes(path.read_bytes() + b"\n")
    elif damage == "absent":
        (root / "mix.exs").rename(root / "absent")
    elif damage in ("nested", "second"):
        nested = root / "sub"
        nested.mkdir()
        (nested / "mix.lock").write_bytes((root / "mix.lock").read_bytes())
        if damage == "nested":
            (root / "mix.lock").rename(root / "absent")
    elif damage in ("inside", "inside_output"):
        base = root if damage == "inside" else Path(args[-1])
        base.mkdir(exist_ok=True)
        args[5] = str(write(base / "approval.json", build))
    elif damage == "checkout":
        build["public_packages"][0]["app"] = "private_git"
    elif damage == "stale":
        build["public_packages"][0]["outer_sha256"] = "f" * 64
    elif damage == "private":
        build["public_packages"][0].update(app="private_org", version="1.1.1")
        build["edges"][0]["to"] = "private_org"
    elif damage == "missing":
        build["edges"].clear()
    elif damage == "extra":
        build["command"] = "private-command"
    elif damage == "float":
        build["schema"] = 1.0
    write(document, build)
    if damage == "duplicate_key":
        document.write_bytes(b'{"schema":1,' + document.read_bytes()[1:])
    monkeypatch.setattr(ci_data.Advisories, "lookup", lambda *_: pytest.fail("unexpected lookup"))
    assert ci.main(args) == 4
    out = Path(args[-1])
    assert not (out / "findings.json").exists()


@pytest.mark.parametrize("flags", [["--omit-dev"], ["--rebar-build", "other"], ["--mix-build", "second"],
                                   ["--target-os", "linux"], ["--apply"]])
def test_production_receipt_has_one_read_only_selection(tmp_path, flags):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_prepare(tmp_path), *flags])
    assert exc.value.code == 2
