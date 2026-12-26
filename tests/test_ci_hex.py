"""Trace public Mix lock instances without evaluating the project or exposing private sources."""
import json

import pytest

from scripts import ci, dependency_explain, polyglot, watch
from scripts.discovery import discover
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline
from tests.test_spdx import _doc, _pkg
from tests.test_watch import rewrite_bom


pytestmark = pytest.mark.usefixtures("offline")
_CODEC = "pkg:hex/public_codec@1.2.3"
_PUBLIC = "pkg:hex/gateway@1.2.3"


def _pin(app, name, deps="", repo="hexpm", version="1.2.3"):
    return (f'"{app}": {{:hex, :{name}, "{version}", "{"a" * 64}", [:mix], '
            f'[{deps}], "{repo}", "{"b" * 64}"}}')


def _project(root):
    root.mkdir(parents=True)
    (root / "mix.exs").write_text('raise "Private manifest must not run"\n', encoding="utf-8")
    dep = '{:local_codec, "~> 1.0", [hex: :public_codec, repo: "hexpm", optional: false]}'
    pins = [_pin("private_gateway", "gateway", dep),
            _pin("local_codec", "public_codec"),
            _pin("private_org", "public_codec", repo="hexpm:private", version="1.1.1"),
            _pin("private_alias", "private_package", repo="mirror"),
            '"private_git": {:git, "https://private.invalid/lib", "' + "c" * 40 + '", []}']
    lock = root / "mix.lock"
    lock.write_text("%{\n  " + ",\n  ".join(pins) + ",\n}\n", encoding="utf-8")
    return lock


def _scan(tmp_path):
    root, out = tmp_path / "source", tmp_path / "out"
    _project(root)
    db = write(tmp_path / "osv.json", [
        record("Hex", "public_codec"), dict(record("Hex", "private_package"), id="TEST-Other"),
        dict(record("Hex", "public_codec", "1.1.1"), id="TEST-Older"),
    ])
    return [str(root), "--offline", "--advisories", str(db), "-o", str(out)]


def test_mix_lock_aliases_keep_public_edges_without_manufacturing_roots(tmp_path):
    args = _scan(tmp_path)
    assert ci.main([*args, "--fail-on", "any"]) == 1
    out = tmp_path / "out"
    data = read(out / "summary.json")
    project, = data["projects"]
    assert project["provider"] == "hex" and project["manifest"] == "mix.lock"
    assert not data["skipped"] and data["versions_checked"] == 2 and data["coverage"] == "partial"
    assert {"hex_non_public_registry", "hex_source_unmodeled", "hex_roots_unknown"} <= set(project["inventory_reasons"])
    bom = read(out / project["artifacts"] / "sbom.json")
    refs = {c["purl"]: c["bom-ref"] for c in bom["components"]}
    assert refs.keys() == {_PUBLIC, _CODEC}
    assert bom["dependencies"] == [{"ref": refs[_PUBLIC], "dependsOn": [refs[_CODEC]]}]
    row, = read(out / "findings.json")
    assert row["purl"] == _CODEC and row["component_refs"] == [refs[_CODEC]]
    assert row["dependency_paths"][0]["status"] == "unknown"
    assert row["dependency_paths"][0]["locked_parents"] == [{"component_ref": refs[_PUBLIC], "purl": _PUBLIC}]
    assert "Recorded parents in mix.lock" in (out / "index.html").read_text(encoding="utf-8")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    item, = read(out / "results.sarif")["runs"][0]["results"]
    assert item["properties"]["dependency_paths"] == row["dependency_paths"] and "codeFlows" not in item
    assert "public_codec" in (out / "index.html").read_text(encoding="utf-8")
    for path in out.rglob("*"):
        if path.is_file():
            assert not any(token in path.read_bytes().lower() for token in (b"private", b"local_codec", b"1.1.1"))
    assert ci.main([*args[:-1], str(tmp_path / "strict"), "--require-complete"]) == 3
    _, packets, _ = dependency_explain.packets(out, 1)
    packet = packets[0][-1]
    assert packet["evidence"][0]["value"]["unknown"] == 1 and "public_codec" not in json.dumps(packet)
    refresh = tmp_path / "refresh"
    assert watch.main([str(out), *args[1:4], "-o", str(refresh)]) == 0
    again, = read(refresh / "findings.json")
    assert again["purl"] == _CODEC and again["dependency_paths"] == row["dependency_paths"]


@pytest.mark.parametrize("damage", ["removed_edge", "coverage"])
def test_watch_rejects_stale_hex_evidence(tmp_path, damage):
    args = _scan(tmp_path)
    assert ci.main(args) == 0
    out = tmp_path / "out"
    if damage == "removed_edge":
        rewrite_bom(out, lambda bom: bom["dependencies"].clear())
    else:
        path = out / "summary.json"
        write(path, dict(read(path), coverage="complete_for_inputs"))
    assert watch.main([str(out), *args[1:4], "-o", str(tmp_path / "again")]) == 4


def test_mix_lock_parent_preview_is_bounded_and_never_a_root_path(tmp_path):
    args = _scan(tmp_path)
    dep = '{:local_codec, "~> 1.0", [hex: :public_codec, repo: "hexpm", optional: false]}'
    pins = [_pin(f"parent{i}", f"gateway_{i}", dep) for i in range(12)]
    pins.append(_pin("local_codec", "public_codec"))
    (tmp_path / "source/mix.lock").write_text("%{" + ", ".join(pins) + "}", encoding="utf-8")
    assert ci.main(args) == 0
    row, = read(tmp_path / "out/findings.json")
    path, = row["dependency_paths"]
    assert path["steps"] == [] and path["status"] == "unknown"
    assert len(path["locked_parents"]) == 8 and path["omitted_locked_parents"] == 4
    assert "and 4 more" in (tmp_path / "out/index.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("ref", ["depreach:root", "depreach:hex:2"])
def test_hex_watch_rejects_artificial_root_or_self_edge(tmp_path, ref):
    args = _scan(tmp_path)
    assert ci.main(args) == 0
    out = tmp_path / "out"
    rewrite_bom(out, lambda bom: bom["dependencies"][0].update(ref=ref))
    assert watch.main([str(out), *args[1:4], "-o", str(tmp_path / "again")]) == 4


@pytest.mark.parametrize("change", ["absent", "private", "mismatch", "optional"])
def test_hex_missing_or_unproven_parent_edges_stay_unresolved(tmp_path, change):
    path = _project(tmp_path / "app")
    before = path.read_text(encoding="utf-8")
    old, new, reason = {
        "absent": (":local_codec,", ":missing,", "missing_dependency"),
        "private": (":local_codec,", ":private_org,", "unmodeled_dependency"),
        "mismatch": ("hex: :public_codec", "hex: :gateway", "hex_dependency_identity_mismatch"),
        "optional": ("optional: false", "optional: true", "hex_optional_dependency_unresolved"),
    }[change]
    path.write_text(before.replace(old, new), encoding="utf-8")
    bom = polyglot.read_lock(path, include_dev=False)
    assert not bom["dependencies"] and len(bom["components"]) == 2
    assert {reason, "dev_scope_not_distinguishable", "hex_roots_unknown"} <= set(bom["depreach"]["reasons"])


@pytest.mark.parametrize("locator", [_CODEC, "pkg:hex/org/public_codec@1.2.3", _CODEC + "?type=other",
                                     "pkg:hex/%2F/public_codec@1.2.3", "pkg:hex/%20/public_codec@1.2.3",
                                     _CODEC + "?repository_url=", _CODEC + "#private", "pkg:hex/public_codec@1"])
@pytest.mark.parametrize("format", ["spdx", "cyclonedx"])
def test_hex_sbom_import_never_projects_private_organizations_to_public_coordinates(tmp_path, locator, format):
    if format == "spdx":
        data = _doc(_pkg("SPDXRef-Codec", "public_codec", locator))
    else:
        data = {"bomFormat": "CycloneDX", "specVersion": "1.5",
                "components": [{"type": "library", "name": "public_codec", "purl": locator}]}
    bom = polyglot.read_lock(write(tmp_path / (format + ".json"), data))
    assert [c["purl"] for c in bom["components"]] == ([_CODEC] if locator == _CODEC else [])


def test_mix_manifest_alone_remains_a_visible_gap(tmp_path):
    source = tmp_path / "service"
    path = _project(source)
    assert discover(tmp_path) == ([path], [])
    path.unlink()
    assert discover(tmp_path) == ([], [{"path": "service/mix.exs", "reason": "unsupported_or_missing_lock"}])


@pytest.mark.parametrize("suffix", ['\nraise "private"', '\nSystem.cmd("private", [])', '\n%{}'])
def test_invalid_mix_lock_cannot_produce_a_partial_public_scan(tmp_path, suffix):
    args = _scan(tmp_path)
    with (tmp_path / "source/mix.lock").open("a", encoding="utf-8") as file:
        file.write(suffix)
    assert ci.main(args) == 4
    out = tmp_path / "out"
    assert read(out / "summary.json")["errors"] and not read(out / "findings.json")
    assert b"private" not in (out / "summary.json").read_bytes()
