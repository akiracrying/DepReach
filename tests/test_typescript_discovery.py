"""Verify that first-party TypeScript discovery needs a protected, explicit opt-in."""
import json
import os

import pytest

from scripts import evidence_bundle as bundle
from scripts.reach_entrypoints import discover
from tests.test_node_resolution import write
from tests.test_reach_entrypoints import offline


_PROFILE = "node24-strip"
_MARKER = {"schema_version": 1, "typescript_profile": _PROFILE}
_DESCRIPTOR = {"schema_version": 2, "typescript_profile": _PROFILE, "ecosystem": "npm",
               "targets": "reviewed.json", "archives": "archives", "entrypoints": ["./main.cts"]}


@pytest.fixture
def capture(tmp_path):
    root, directory, output = tmp_path / "source", tmp_path / "trusted", tmp_path / "output"
    write(root / "package.json", {"type": "module"})
    write(root / "package-lock.json", {})
    write(directory / "reviewed.json", "catalog read later")
    (directory / "archives").mkdir()
    return directory, root, output


@pytest.mark.parametrize("data,name", [
    ({}, "main.mts"), ({}, "main.cts"), ({"type": "commonjs"}, "main.ts"),
    ({}, "index.mts"), ({}, "index.cts"), ({"type": "module"}, "index.ts"),
    ({"main": "./src/start.cts"}, "src/start.cts"),
    ({"bin": "cli.mts"}, "cli.mts"),
    ({"bin": {"tool": "bin/tool.ts"}, "type": "commonjs"}, "bin/tool.ts"),
    ({"main": "cli.cts", "bin": {"tool": "./cli.cts"}}, "cli.cts"),
])
def test_automatic_and_manual_typed_selection_agree(capture, data, name):
    directory, root, out = capture
    raw = json.dumps(_MARKER, indent=2).encode() + b"\r\n"
    (directory / "typescript.json").write_bytes(raw)
    assert bundle.read_typescript_marker(directory) == (_PROFILE, raw)
    write(root / "package.json", data)
    write(root / name, 'throw Error("Never run the project")')
    if "main" in data or "bin" in data:
        write(root / "main.js", "ignored")
    expected = {"npm_entry_file": [name], "npm_typescript": _PROFILE,
                "npm_reviewed_targets": directory / "reviewed.json", "npm_archive_cache": directory / "archives"}
    assert bundle.load_directory(*capture) == expected
    path = directory / "explicit.json"
    write(path, dict(_DESCRIPTOR, entrypoints=["./" + name]))
    assert bundle.load(path, root, out) == expected
    assert not out.exists()


def test_nearest_package_selects_ts_format(capture):
    directory, root, _ = capture
    write(directory / "typescript.json", _MARKER)
    write(root / "package.json", {"type": "module", "main": "./src/lib/entry.ts"})
    write(root / "src/lib/entry.ts", "")
    assert bundle.load_directory(*capture)["npm_entry_file"] == ["src/lib/entry.ts"]
    for package in ({}, {"type": "auto"}, '{"type":"module","type":"commonjs"}'):
        write(root / "src/package.json", package)
        with pytest.raises(ValueError):
            bundle.load_directory(*capture)
    write(root / "src/lib/package.json", {"type": "commonjs"})
    assert bundle.load_directory(*capture)["npm_entry_file"] == ["src/lib/entry.ts"]


def test_source_and_legacy_descriptors_cannot_opt_in(capture):
    directory, root, out = capture
    write(root / "typescript.json", _MARKER)
    write(root / "package.json", {"typescript_profile": _PROFILE})
    write(root / "main.cts", "")
    assert bundle.read_typescript_marker(directory) is None
    with pytest.raises(ValueError, match="^entrypoint_missing$"):
        bundle.load_directory(*capture)
    write(root / "main.js", "")
    fields = bundle.load_directory(*capture)
    assert fields["npm_entry_file"] == ["main.js"] and "npm_typescript" not in fields
    path = directory / "legacy.json"
    data = dict(_DESCRIPTOR, schema_version=1)
    del data["typescript_profile"]
    write(path, data)
    assert "npm_typescript" not in bundle.load(path, root, out)


@pytest.mark.parametrize("other", ["main.mts", "index.ts", "index.js", "main.js", "main.cjs", "index.mjs"])
def test_ambiguous_defaults_never_choose_a_profile(capture, other):
    directory, root, _ = capture
    write(directory / "typescript.json", _MARKER)
    for name in ("main.cts", other):
        write(root / name, "")
    with pytest.raises(ValueError, match="^entrypoint_ambiguous$"):
        bundle.load_directory(*capture)


@pytest.mark.parametrize("main", ["index.js", "index.tsx", "index.d.mts", "index.D.cts", "Index.TS",
                                   "/main.cts", "node_modules/private/main.mts", "src/../main.cts", "missing.cts"])
def test_unsupported_declarations_never_fall_back(capture, main):
    directory, root, _ = capture
    write(directory / "typescript.json", _MARKER)
    write(root / "package.json", {"main": main})
    write(root / "main.cts", "")
    with pytest.raises(ValueError, match="^entrypoint_"):
        bundle.load_directory(*capture)


@pytest.mark.parametrize("ecosystem,profile", [("pypi", _PROFILE), ("npm", "node22"), ("npm", False), ("npm", "")])
def test_unknown_discovery_profiles_are_rejected_before_access(capture, ecosystem, profile):
    with pytest.raises(ValueError, match="^entrypoint_unsupported$"):
        discover(capture[1], ecosystem, typescript=profile)


@pytest.mark.parametrize("raw", [
    "[]", "null", "{}", '{"schema_version":1,"typescript_profile":"private"}',
    '{"schema_version":true,"typescript_profile":"node24-strip"}',
    '{"schema_version":1.0,"typescript_profile":"node24-strip"}',
    '{"schema_version":1,"typescript_profile":"node24-strip","entrypoints":[]}',
    '{"schema_version":1,"typescript_profile":"node24-strip","typescript_profile":"node24-strip"}',
    '{"schema_version":1,"typescript_profile":"node24-strip","schema_version":1}',
    json.dumps(_MARKER).ljust(4097),
], ids=["list", "null", "empty", "profile", "bool", "float", "extra", "duplicate", "version", "size"])
def test_invalid_markers_do_not_resort_to_javascript(capture, raw):
    directory, root, _ = capture
    write(root / "main.js", "")
    write(directory / "typescript.json", raw)
    with pytest.raises(ValueError, match="^invalid_external_review_directory$"):
        bundle.load_directory(*capture)


@pytest.mark.parametrize("case", ["TypeScript.json", "typescript.JSON", "installed", "Coverage.json",
                                  "coverage.json", "PROVENANCE.JSON", "provenance.ＪＳＯＮ"])
def test_marker_cannot_alias_another_file_or_mix_with_coverage(capture, case):
    directory, root, _ = capture
    if case.lower() == "typescript.json":
        write(root / "main.js", "")
        write(directory / case, _MARKER)
    else:
        write(directory / "typescript.json", _MARKER)
        write(root / "main.cts", "")
        if case == "installed":
            (directory / case).mkdir()
        else:
            write(directory / case, {})
    with pytest.raises(ValueError, match="^invalid_external_review_directory$"):
        bundle.load_directory(*capture)


def test_marker_prevents_autodiscovery_for_python(capture):
    directory, root, _ = capture
    (root / "package-lock.json").unlink()
    write(root / "requirements.txt", "demo==1.0")
    write(root / "app.py", "def main(): pass")
    write(directory / "typescript.json", _MARKER)
    with pytest.raises(ValueError, match="^entrypoint_unsupported$"):
        bundle.load_directory(*capture)


@pytest.mark.parametrize("kind", ["hard", "soft", "broken", "directory"])
def test_marker_is_one_regular_file(capture, kind):
    directory, root, out = capture
    write(root / "main.js", "")
    target, marker = directory / "private", directory / "typescript.json"
    if kind != "broken":
        write(target, _MARKER)
    try:
        if kind == "hard":
            os.link(target, marker)
        elif kind == "directory":
            marker.mkdir()
        else:
            marker.symlink_to(target)
    except OSError:
        pytest.skip("Filesystem link support required")
    with pytest.raises(ValueError, match="^invalid_external_review_directory$"):
        bundle.load_directory(*capture)
    assert not out.exists()


def test_marker_cannot_change_while_read(capture, monkeypatch):
    directory, root, _ = capture
    write(directory / "typescript.json", _MARKER)
    write(root / "main.cts", "")
    original = bundle.read_catalog

    def replace(path, **kwargs):
        data, raw = original(path, **kwargs)
        path.write_bytes(raw + b" ")
        return data, raw

    monkeypatch.setattr(bundle, "read_catalog", replace)
    with pytest.raises(ValueError, match="^invalid_external_review_directory$"):
        bundle.load_directory(*capture)


@pytest.mark.parametrize("change", [
    {"schema_version": 1}, {"schema_version": 2.0}, {"schema_version": 3},
    {"typescript_profile": None}, {"typescript_profile": "node22"}, {"ecosystem": "pypi"},
    {"entrypoints": ["app.js"]}, {"entrypoints": ["app.cts", "app.js"]},
    {"entrypoints": ["app.cts", "./app.cts"]}, {"entrypoints": ["app.d.ts"]},
    {"entrypoints": ["node_modules/inner/app.ts"]}, {"coverage": {}}, {"unknown": "private"},
])
def test_manual_schema_is_closed_and_typed(capture, change):
    directory, root, out = capture
    path = directory / "inputs.json"
    write(path, dict(_DESCRIPTOR, **change))
    with pytest.raises(ValueError, match="^Invalid reviewed evidence bundle$"):
        bundle.load(path, root, out)


def test_manual_descriptor_cannot_bypass_sealed_directory_approval(capture):
    directory, root, out = capture
    path = directory / "inputs.json"
    write(path, dict(_DESCRIPTOR, entrypoints=["src/main.mts", "./app.cts"]))
    assert bundle.load(path, root, out)["npm_entry_file"] == ["app.cts", "src/main.mts"]
    write(directory / "provenance.json", {})
    with pytest.raises(ValueError, match="^Invalid reviewed evidence bundle$"):
        bundle.load(path, root, out)


@pytest.mark.parametrize("resource", ["targets", "archives"])
def test_moving_a_descriptor_above_the_upload_does_not_remove_approval(capture, resource):
    directory, root, out = capture
    path = directory / "inputs.json"
    nested = directory / "build" / "data"
    nested.mkdir(parents=True)
    name = _DESCRIPTOR[resource]
    (directory / name).rename(nested / name)
    write(path, {**_DESCRIPTOR, resource: "build/data/" + name})
    assert bundle.load(path, root, out)["npm_typescript"] == _PROFILE
    write(directory / "build" / "Provenance.json", {})
    with pytest.raises(ValueError, match="^Invalid reviewed evidence bundle$"):
        bundle.load(path, root, out)
