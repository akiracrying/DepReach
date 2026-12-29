"""Catalog and capture boundaries independent of graph matching."""
from copy import deepcopy
import hashlib
import json

import pytest

from scripts import python_reviewed as reviewed


WHEEL = {"purl": "pkg:pypi/leaf@1.2.0", "sha256": "a" * 64, "filename": "leaf-1.2.0-py3-none-any.whl"}
TARGET = {"advisory": "TEST-123", "purl": WHEEL["purl"], "line": 2, "relative_file": "leaf/core.py",
          "qualified_name": "leaf.core.run", "module_source_sha256": "b" * 64, "reference": "https://example.test/a"}
DOC = {"schema": 1, "wheels": [WHEEL], "targets": [TARGET]}


def _load(tmp_path, doc):
    path = tmp_path / "trusted.json"
    raw = json.dumps(doc).encode()
    path.write_bytes(raw)
    catalog = reviewed.load_catalog(path)
    assert catalog.sha256 == hashlib.sha256(raw).hexdigest()
    return catalog


@pytest.mark.parametrize("change,expected", [
    ("advisory", "reviewed_advisory_absent"), ("version", "reviewed_version_unmatched"),
    ("source", "reviewed_python_module_mismatch"), ("wheel", "reviewed_python_wheel_unverified"),
    ("references", "ambiguous_reviewed_reference"), ("limit", "ambiguous_reviewed_reference"), ("control", None),
])
def test_local_selection_reason_does_not_change_python_evidence(tmp_path, change, expected):
    doc = deepcopy(DOC)
    if change == "references":
        doc["targets"].append(dict(TARGET, qualified_name="leaf.core.other", line=3,
                                   reference="https://example.test/other"))
    catalog = _load(tmp_path, doc)
    row = {"cve": "TEST-99", "aliases": [] if change == "advisory" else ["TEST-123"],
           "purl": "pkg:pypi/leaf@1.2.1" if change == "version" else WHEEL["purl"],
           "component_refs": ["python:leaf@1.2.0"]}
    stats = {"scope": "reviewed_python_static_paths",
             "reasons": ["reviewed_python_wheel_unverified"] if change == "wheel" else []}
    paths = {}
    if change == "source":
        paths[reviewed._coordinates(TARGET)] = [{"steps": [{"target": {"module_source_sha256": "c" * 64}}]}]
    evidence = reviewed._record(row, reviewed._matching(row, catalog), stats, paths, catalog)
    row["reviewed_static_evidence"] = evidence
    if change == "limit":
        row["references"] = [TARGET["reference"]] * 129
    original = deepcopy(row)
    assert reviewed.selection_reason(row, catalog) == expected
    assert row == original and evidence["is_reachable"] is None and not evidence["witnesses"]
    if change in ("advisory", "version"):
        assert evidence["status"] == "unsupported"
        assert evidence["reasons"] == ["no_reviewed_target_for_advisory_version"]


def test_catalog(tmp_path):
    catalog = _load(tmp_path, DOC)
    assert catalog.targets == (TARGET,)
    assert catalog.wheels == {WHEEL["purl"]: (WHEEL["filename"], WHEEL["sha256"])}
    assert reviewed.validate_entries(["app.main", "app.main", "app.a"]) == ["app.a", "app.main"]


@pytest.mark.parametrize("entries", [[], ["x"], ["a.b()"], ["a.class"], ["a.λ"], ["x.y"] * 33, ["a./data"]])
def test_bad_entry(entries):
    with pytest.raises(ValueError):
        reviewed.validate_entries(entries)


@pytest.mark.parametrize("edit", [
    {"schema": True}, {"extra": "nonstandard"}, {"wheels": []}, {"targets": []},
    {"wheels": [WHEEL, WHEEL]}, {"targets": [TARGET, TARGET]},
    {"targets": [TARGET, {**TARGET, "line": 3}]},
    {"targets": [TARGET, {**TARGET, "module_source_sha256": "c" * 64, "qualified_name": "leaf.core.other"}]},
    *[{"wheels": [{**WHEEL, key: value}]} for key, value in [
        ("sha256", None), ("sha256", "d" * 63), ("purl", "pkg:pypi/leaf@1.2"),
        ("filename", "leaf-1.2.0-py3-none-linux_x86_64.whl"), ("filename", "../" + WHEEL["filename"]),
        ("filename", "x.whl")]],
    *[{"targets": [{**TARGET, key: value}]} for key, value in [
        ("advisory", "unsafe field"), ("advisory", 4), ("line", False), ("line", 0), ("line", 0.1),
        ("relative_file", "/other.py"), ("relative_file", "../core.py"), ("relative_file", "core.c"),
        ("qualified_name", "leaf.core.class"), ("purl", "pkg:pypi/other@1.0.0"), ("purl", {}),
        ("module_source_sha256", 0), ("reference", "https://user:secret@example.test/"),
        ("reference", "file:///local"), ("other", "")]],
])
def test_invalid_catalog(tmp_path, edit):
    with pytest.raises(ValueError):
        _load(tmp_path, {**DOC, **deepcopy(edit)})


@pytest.mark.parametrize("raw", [b'{"schema":1,"schema":1}', b"[NaN]", b"[]", b"{" * 10000, b"\xff"])
def test_malformed_catalog(tmp_path, raw):
    path = tmp_path / "trusted.json"
    path.write_bytes(raw)
    with pytest.raises(ValueError):
        reviewed.load_catalog(path)


def test_same_sources_stable_across_roots_and_exclusions(tmp_path):
    results = []
    for location in ("one", "two"):
        root = tmp_path / location
        root.mkdir()
        (root / "app.py").write_bytes(b"def main(): pass\n")
        for ignored in ("venv", "tests", "output", ".private"):
            (root / ignored).mkdir()
            (root / ignored / "app.py").write_bytes(location.encode())
        snapshot = reviewed._capture(root, root / "output")
        assert [p for p, _ in snapshot.files] == [root / "app.py"]
        results.append(snapshot.digest)
    assert len(set(results)) == 1
    (root / "app.py").write_bytes(b"def main(): return 42\n")
    assert reviewed._capture(root, root / "output").digest != results[0]


@pytest.mark.parametrize("budget", ["MAX_SOURCES", "MAX_FILE", "MAX_FILES"])
def test_capture_limits(tmp_path, monkeypatch, budget):
    monkeypatch.setattr(reviewed, budget, 1)
    for name in ("app.py", "mod.py"):
        (tmp_path / name).write_bytes(b"pass")
    with pytest.raises(ValueError):
        reviewed._capture(tmp_path, tmp_path / "output")


@pytest.mark.parametrize("filename", ["requirements.txt", "uv.lock"])
def test_inventory_and_hash_describe_the_parsed_bytes(tmp_path, monkeypatch, filename):
    from scripts import python_locks
    from scripts.discovery import load_inventory
    from tests.test_python_locks import APP, LOCK

    raw = b"\xef\xbb\xbfexample==1.0\r\n" if filename == "requirements.txt" else LOCK.encode()
    path = tmp_path / filename
    path.write_bytes(raw)
    if filename == "uv.lock":
        (tmp_path / "pyproject.toml").write_bytes(APP.encode())
    saved = python_locks._read
    def capture(file):
        data = saved(file)
        file.write_bytes(b"other==9.9.9")
        return data

    monkeypatch.setattr(python_locks, "_read", capture)
    bom, inventory, _, pins = load_inventory(path, include_dev=True, python_version="3.11")
    assert inventory["input_sha256"] == hashlib.sha256(raw).hexdigest()
    assert bom["components"] and all(c["name"] != "other" for c in bom["components"])
    if filename == "uv.lock":
        assert inventory["manifest_sha256"] == hashlib.sha256(APP.encode()).hexdigest()
        assert pins is None
    else:
        assert pins == raw
