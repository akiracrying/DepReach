"""Expand only explicitly named synthetic evidence. Never run or parse a target."""
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import discovery, evidence_bundle


_PRIVATE = "private-resource"


def _write(case):
    case.path.write_bytes(json.dumps(case.data).encode())
    return case


@pytest.fixture
def bundle(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or project execution is permitted")

    for operation in ("subprocess.Popen", "socket.socket.connect", "socket.getaddrinfo", "requests.Session.request"):
        monkeypatch.setattr(operation, forbidden)
    base = tmp_path / "trusted parent"
    root = base / "checkout"
    for path in (root, base / "archives", base / "reports", base / ".venv/lib/site-packages"):
        path.mkdir(parents=True)
    path = base / "evidence.json"
    (base / "reviewed.json").write_bytes(b"catalog parsed later")
    (base / "reports/coverage.json").write_bytes(b"coverage parsed later")
    data = {"schema_version": 1, "ecosystem": "pypi", "targets": "reviewed.json", "archives": "archives",
            "entrypoints": ["server.run", "app.main"],
            "coverage": {"report": "reports/coverage.json", "root": ".venv/lib/site-packages"}}
    return _write(SimpleNamespace(path=path, base=base, root=root, output=base / "output/report", data=data))


def _load(case):
    return evidence_bundle.load(case.path, case.root, case.output)


def _invalid(case):
    with pytest.raises(ValueError) as error:
        _load(case)
    assert str(error.value) == "Invalid reviewed evidence bundle"
    assert error.value.__suppress_context__
    assert not case.output.exists() or case.output.is_dir()


@pytest.mark.parametrize("ecosystem", ["pypi", "npm"])
@pytest.mark.parametrize("coverage", [False, True])
def test_common_parent_outside_both_scopes_and_only_config_bytes_are_read(bundle, monkeypatch, ecosystem, coverage):
    base = bundle.base
    expected = {"python_reviewed_targets": base / "reviewed.json", "python_wheel_cache": base / "archives",
                "python_entrypoint": ["app.main", "server.run"]}
    prefix = "python"
    if ecosystem == "npm":
        bundle.data.update(ecosystem=ecosystem, entrypoints=["src/main.js", "./index.cjs"])
        expected = {"npm_reviewed_targets": base / "reviewed.json", "npm_archive_cache": base / "archives",
                    "npm_entry_file": ["index.cjs", "src/main.js"]}
        prefix = "npm"
    if coverage:
        expected[prefix + "_coverage"] = base / "reports/coverage.json"
        expected[prefix + "_coverage_root"] = base / ".venv/lib/site-packages"
    else:
        del bundle.data["coverage"]
    _write(bundle)
    original = Path.open

    def guard(path, *args, **kwargs):
        assert path == bundle.path and args == ("rb",)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guard)
    assert _load(bundle) == expected
    assert not bundle.output.parent.exists() and not list(bundle.root.iterdir())


def test_limit_is_inclusive_and_never_uses_cwd_to_resolve_resources(bundle, monkeypatch):
    monkeypatch.chdir(bundle.root)
    bundle.output = Path(".depreach-ci/new")
    bundle.path.write_bytes(bundle.path.read_bytes().ljust(64 * 1024, b" "))
    assert _load(bundle)["python_reviewed_targets"] == bundle.base / "reviewed.json"
    assert not bundle.output.parent.exists()
    bundle.path.write_bytes(bundle.path.read_bytes() + b" ")
    _invalid(bundle)


@pytest.mark.parametrize("field,value", [
    ("schema_version", True), ("schema_version", 1.0), ("schema_version", 2),
    ("ecosystem", "python"), ("ecosystem", ["npm"]), ("ecosystem", None), ("extra", True),
    ("targets", None), ("archives", []), ("entrypoints", "app.main"), ("entrypoints", []),
    ("entrypoints", ["app.main", "app.main"]), ("entrypoints", ["app.main", None]),
    ("entrypoints", ["private-resource.run"]), ("entrypoints", ["app.class"]),
    ("entrypoints", [f"app.fn_{i}" for i in range(33)]),
    ("coverage", None), ("coverage", {}), ("coverage", []),
    ("coverage", {"report": "reports/coverage.json"}), ("coverage", {"report": 1, "root": True}),
    ("coverage", {"report": "reports/coverage.json", "root": ".venv", "other": "secret"}),
])
def test_fields_are_closed_and_strictly_typed(bundle, field, value):
    bundle.data[field] = value
    _invalid(_write(bundle))


@pytest.mark.parametrize("name", ["schema_version", "ecosystem", "entrypoints", "archives", "targets"])
def test_required_fields(bundle, name):
    del bundle.data[name]
    _invalid(_write(bundle))


@pytest.mark.parametrize("bad", [
    b"[]", b"null", b"{", b"\xff", b'{"a":NaN}', b"[" * 4000 + b"]" * 4000,
    b'{"schema_version":1,', b'{"ecosystem":"pypi",',
])
def test_bad_json_and_duplicate_fields_never_leak_details(bundle, bad):
    if bad.endswith(b","):
        bad += bundle.path.read_bytes()[1:]
    bundle.path.write_bytes(bad)
    _invalid(bundle)


def test_duplicate_coverage_key_is_not_normalized_away(bundle):
    raw = bundle.path.read_bytes()
    bundle.path.write_bytes(raw.replace(b'"coverage": {', b'"coverage": {"report":"private-resource",'))
    _invalid(bundle)


@pytest.mark.parametrize("items", [
    ["main.js", "./main.js"], ["../private-resource.js"], ["node_modules/pkg/run.cjs"],
    ["/absolute.js"], ["C:\\entry.js"], ["a" * 513], ["\ud800.js"], [False], [],
])
def test_node_validation_and_duplicate_normalization(bundle, items):
    bundle.data.update(ecosystem="npm", entrypoints=items)
    _invalid(_write(bundle))


def test_errors_from_the_entry_validator_are_redacted(bundle, monkeypatch, capsys):
    def reject(names):
        raise ValueError(_PRIVATE)

    monkeypatch.setattr("scripts.python_reviewed.validate_entries", reject)
    _invalid(bundle)
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("value", [
    "../private-resource", "./archives", "archives/", "", "a//b", "archives/./x", "archives/../archives",
    "https://example.invalid", "C:/cache", "C:archives", "//server/private-resource", "dir\\cache",
    "dir:secret", "x%2farchive", "a\x00name", "a\nname", "a ", "dir.", "con", "cOn.txt", "NUL",
    "AUX/cache", "LPT0.txt", "Com9.foo", "x/*", "r\xfc", "a" * 121, "a/" * 16 + "b", "abcdefghij" * 52,
])
def test_reject_unsafe_portable_paths_before_accessing_them(bundle, monkeypatch, value):
    bundle.data["archives"] = value
    _write(bundle)
    original = evidence_bundle._checked

    def named_only(path, *args, **kwargs):
        assert path in {bundle.path, bundle.base / "reviewed.json"}
        return original(path, *args, **kwargs)

    monkeypatch.setattr(evidence_bundle, "_checked", named_only)
    _invalid(bundle)


@pytest.mark.parametrize("case", [
    "relative", "extension", "missing", "config_dir", "target_missing", "target_dir", "archive_file",
    "report_dir", "coverage_file", "root_missing", "duplicate_report", "duplicate_cache", "self_reference",
])
def test_all_references_are_distinct_existing_objects_of_the_expected_type(bundle, monkeypatch, case):
    if case == "relative":
        monkeypatch.chdir(bundle.base)
        bundle.path = Path("evidence.json")
    elif case == "extension":
        bundle.path = bundle.path.rename(bundle.base / "evidence.txt")
    elif case == "missing":
        bundle.path = bundle.base / "missing.json"
    elif case == "config_dir":
        bundle.path = bundle.base / "directory.json"
        bundle.path.mkdir()
    else:
        if case in {"target_missing", "target_dir"}:
            bundle.data["targets"] = _PRIVATE if case == "target_missing" else ".venv"
        elif case == "archive_file":
            bundle.data["archives"] = "reports/coverage.json"
        elif case == "report_dir":
            bundle.data["coverage"]["report"] = "reports"
        elif case in {"coverage_file", "root_missing", "duplicate_cache"}:
            bundle.data["coverage"]["root"] = {
                "coverage_file": "reviewed.json", "root_missing": _PRIVATE, "duplicate_cache": "archives"}[case]
        elif case == "duplicate_report":
            bundle.data["coverage"]["report"] = "reviewed.json"
        elif case == "self_reference":
            bundle.data["targets"] = bundle.path.name
        _write(bundle)
    _invalid(bundle)


@pytest.mark.parametrize("subject", ["checkout", "output"])
@pytest.mark.parametrize("resource", ["config", "catalog", "cache", "report", "installation", "ancestor"])
def test_no_resource_can_overlap_checkout_or_output(bundle, subject, resource):
    other = bundle.root if subject == "checkout" else bundle.output
    other.mkdir(parents=True, exist_ok=True)
    rel = other.relative_to(bundle.base).as_posix()
    if resource == "config":
        bundle.path = other / "evidence.json"
    elif resource in ("catalog", "report"):
        (other / "private.json").write_bytes(b"{}")
        if resource == "catalog":
            bundle.data["targets"] = rel + "/private.json"
        else:
            bundle.data["coverage"]["report"] = rel + "/private.json"
    elif resource == "cache":
        bundle.data["archives"] = rel
    elif resource == "installation":
        bundle.data["coverage"]["root"] = rel
    elif subject == "checkout":
        bundle.root = bundle.base / "archives/checkout"
        bundle.root.mkdir()
    else:
        bundle.output = bundle.base / ".venv/lib/site-packages/new-report"
    _invalid(_write(bundle))


@pytest.mark.parametrize("name", ["evidence.json", "reviewed.json", "reports/coverage.json"])
def test_hardlinked_file_is_rejected(bundle, name, monkeypatch):
    source = bundle.base / name
    try:
        os.link(source, bundle.base / "alias")
    except PermissionError:
        if os.name != "nt":
            raise
        # Some Windows sandboxes disallow link creation. Exercise the same
        # st_nlink guard there while still creating real hardlinks on Linux.
        original = Path.lstat

        def linked(path):
            info = original(path)
            return SimpleNamespace(st_mode=info.st_mode, st_nlink=2) if path == source else info

        monkeypatch.setattr(Path, "lstat", linked)
    _invalid(bundle)


@pytest.mark.parametrize("name", ["evidence.json", "reviewed.json", "reports", ".venv", "archives"])
def test_linked_inputs_and_parent_directories_are_rejected(bundle, name):
    path = bundle.base / name
    original = path.rename(bundle.base / "actual")
    try:
        path.symlink_to(original, target_is_directory=original.is_dir())
    except OSError:
        pytest.skip("Filesystem symlinks are unavailable")
    _invalid(bundle)


def test_reparse_point_fails_before_the_resource_is_loaded(bundle, monkeypatch):
    real = discovery.redirected
    directory = (bundle.base / "reports").lstat()
    monkeypatch.setattr(discovery, "redirected", lambda info: os.path.samestat(directory, info) or real(info))
    _invalid(bundle)
