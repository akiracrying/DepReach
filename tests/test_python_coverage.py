"""Use authored coverage records and plain source bytes. Never import a target."""
import hashlib
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import python_coverage as coverage


_RELATIVE = "inner/core.py"
_SOURCE = b"def run(value):\r\n    return value\r\n"
_SHA = hashlib.sha256(_SOURCE).hexdigest()
_RECORD = {"executed_lines": [1, 2], "missing_lines": [], "excluded_lines": [],
           "functions": {"run": {"start_line": 1, "executed_lines": [2], "missing_lines": [],
                                 "excluded_lines": []}, "": {"executed_lines": [1]}},
           "contexts": {"2": ["test_context"]}, "summary": {"percent_covered": 100.0}}


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network calls, commands or imported project code")

    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request", "runpy.run_path"):
        monkeypatch.setattr(operation, forbidden)


def _write(path, files):
    data = {"meta": {"format": 3, "version": "7.8.0", "branch_coverage": False, "show_contexts": True},
            "files": files, "totals": {}}
    raw = json.dumps(data, indent=2).replace("\n", "\r\n").encode()
    path.write_bytes(raw)
    return raw


@pytest.fixture
def case(tmp_path):
    root = tmp_path / "trusted site-packages"
    source = root / _RELATIVE
    source.parent.mkdir(parents=True)
    source.write_bytes(_SOURCE)
    excluded = tmp_path / "repo", tmp_path / "other", tmp_path / "output"
    for path in excluded:
        path.mkdir()
    report = tmp_path / "external.json"
    _write(report, {_RELATIVE: _RECORD})
    return SimpleNamespace(root=root, source=source, excluded=excluded, report=report)


def _load(case):
    return coverage.load_coverage(case.report, case.root, case.excluded)


def _invalid(case):
    with pytest.raises(ValueError, match="^invalid_python_coverage$") as exc:
        _load(case)
    assert exc.value.__cause__ is None and "private" not in str(exc.value)


@pytest.mark.parametrize("kind", ["relative", "absolute", "posix", "inside", "minimal"])
def test_exact_file_record_and_sha_preserve_raw_bytes(case, kind):
    name = {"absolute": str(case.source.resolve()), "posix": case.source.resolve().as_posix()}.get(kind, _RELATIVE)
    if kind == "inside":
        case.report = case.root / "coverage.json"
    if kind == "minimal":
        raw = json.dumps({"meta": {"format": 3}, "files": {name: _RECORD}}).encode()
        case.report.write_bytes(raw)
    else:
        raw = _write(case.report, {name: _RECORD})
    report = _load(case)
    assert report.sha256 == hashlib.sha256(raw).hexdigest()
    assert report.get(_RELATIVE, _SHA) == (_RECORD, None)
    normalized = hashlib.sha256(_SOURCE.replace(b"\r\n", b"\n")).hexdigest()
    assert report.get(_RELATIVE, normalized) == (None, "source_mismatch")
    assert report.get(_RELATIVE, _SHA) == (_RECORD, None)


def test_only_the_validated_catalog_target_is_accessed(case, monkeypatch):
    labels = {"private-cwd/" + _RELATIVE: _RECORD, "unrelated/run.py": {},
              str(case.excluded[0] / _RELATIVE): _RECORD,
              str(case.root.parent / (case.root.name + "-other") / _RELATIVE): _RECORD}
    _write(case.report, labels)
    opened = []
    real_open = os.open

    def guarded(path, flags, *args, **kwargs):
        assert Path(path) in (case.source, case.report)
        assert not flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT)
        opened.append(Path(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", guarded)
    report = _load(case)
    assert report.get(_RELATIVE, _SHA) == (None, "coverage_file_missing")
    assert opened == [case.report]
    _write(case.report, {**labels, _RELATIVE: _RECORD})
    report = _load(case)
    assert opened == [case.report, case.report]
    for _ in range(512):
        assert report.get(_RELATIVE, _SHA) == (_RECORD, None)
    assert opened == [case.report, case.report, case.source]


@pytest.mark.parametrize("other", ["case", "relative_and_absolute", "prefix_case", "case_only"])
def test_aliases_do_not_select_a_winner_or_poison_unrelated_targets(case, other):
    source = case.root / "second.py"
    source.write_bytes(_SOURCE)
    absolute = case.source.resolve().as_posix()
    labels = {"second.py": _RECORD}
    if other != "case_only":
        labels[_RELATIVE] = _RECORD
    alias = {"case": "INNER/Core.py", "relative_and_absolute": absolute,
             "prefix_case": absolute.replace("site-packages", "Site-Packages"),
             "case_only": "INNER/Core.py"}[other]
    labels[alias] = _RECORD
    _write(case.report, labels)
    report = _load(case)
    assert report.get(_RELATIVE, _SHA) == (None, "ambiguous_coverage_file")
    assert report.get("second.py", _SHA) == (_RECORD, None)


def test_line_details_are_passed_unchanged_to_the_separate_line_validator(case):
    value = {"functions": {"": {}}, "executed_lines": "not a line list", "summary": {"x": False}}
    _write(case.report, {_RELATIVE: value})
    assert _load(case).get(_RELATIVE, _SHA) == (value, None)


@pytest.mark.parametrize("name", [
    True, None, [], {}, Path(_RELATIVE), "demo", "class.py", "a.b.py", "../inner/core.py", "inner//core.py",
    "inner/./core.py", "inner\\core.py", "/root/core.py", "inner/core.py:extra", "inner/core.py\n",
    "inner/ñ.py", "C:/inner/core.py", "nul.py", "aux/data.py", "inner/COM1.py", "a/" * 65 + "x.py",
    "s" * 510 + ".py",
])
def test_non_catalog_paths_never_reach_the_filesystem(case, monkeypatch, name):
    report = _load(case)
    monkeypatch.setattr(coverage, "_directories", lambda *_: pytest.fail("Unexpected path access"))
    assert report.get(name, _SHA) == (None, "invalid_target")


@pytest.mark.parametrize("digest", [None, b"0" * 64, [], "", "f" * 63, "G" * 64, _SHA.upper(), _SHA + "\n"])
def test_invalid_expected_digest(case, digest):
    assert _load(case).get(_RELATIVE, digest) == (None, "invalid_target")


@pytest.mark.parametrize("label", [
    "", ".", "..", "../inner/core.py", "inner/../inner/core.py", "inner/./core.py",
    "inner//core.py", "inner/./", "//host/share/inner/core.py", "C:inner/core.py", "inner/core.py:extra",
    "inner/core.py\0", "inner/core.py ", "inner/core.py\n", "a" * 4097, "https://private.invalid/core.py",
])
def test_unsafe_coverage_labels_are_invalid_without_path_resolution(case, label):
    _write(case.report, {label: _RECORD})
    _invalid(case)


def test_missing_source_and_changed_bytes_are_distinct_from_absent_coverage(case):
    report = _load(case)
    case.source.unlink()
    assert report.get(_RELATIVE, _SHA) == (None, "source_missing")
    case.source.write_bytes(_SOURCE + b"raise SystemExit(1)")
    assert report.get(_RELATIVE, _SHA) == (None, "source_mismatch")
    assert report.get("other.py", _SHA) == (None, "coverage_file_missing")


def test_cached_digest_cannot_outlive_a_changed_source(case):
    report = _load(case)
    assert report.get(_RELATIVE, _SHA) == (_RECORD, None)
    case.source.write_bytes(_SOURCE + b"changed")
    assert report.get(_RELATIVE, _SHA) == (None, "source_unsafe")


@pytest.mark.parametrize("target", ["source", "report"])
def test_torn_read_cannot_be_retried_for_a_second_target(case, monkeypatch, target):
    report = _load(case) if target == "source" else None
    reads = []
    real = os.fstat

    def unstable(fd):
        info = real(fd)
        reads.append(fd)
        if len(reads) == 2:
            copy = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
            copy["st_size"] += 1
            return SimpleNamespace(**copy)
        return info

    monkeypatch.setattr(os, "fstat", unstable)
    if report is None:
        _invalid(case)
    else:
        for _ in range(2):
            assert report.get(_RELATIVE, _SHA) == (None, "source_unsafe")
    assert len(reads) == 2


@pytest.mark.parametrize("where", ["report", "root", "ancestor", "same", "output"])
def test_source_and_report_must_not_overlap_analysis_roots(case, where):
    if where == "report":
        case.report = case.excluded[1] / "report.json"
        _write(case.report, {})
    elif where == "root":
        case.root = case.excluded[0] / "site-packages"
        case.root.mkdir()
    elif where == "same":
        case.root = case.excluded[0]
    elif where == "ancestor":
        case.root = case.root.parent
    else:
        case.excluded = (case.root / "new-output",)
    _invalid(case)


@pytest.mark.parametrize("location,kind", [
    ("report", "hardlink"), ("report", "symlink"), ("report", "reparse"), ("root", "reparse"),
    ("source", "symlink"), ("source", "hardlink"), ("source", "special"), ("parent", "reparse"),
])
def test_linked_and_special_inputs_are_rejected_before_open(case, monkeypatch, location, kind):
    case.parent = case.source.parent
    target = getattr(case, location)
    report = _load(case) if location in ("source", "parent") else None
    original = Path.lstat

    def changed(path):
        info = original(path)
        if path != target:
            return info
        mode = {"symlink": stat.S_IFLNK, "special": stat.S_IFIFO}.get(kind, info.st_mode)
        return SimpleNamespace(st_mode=mode, st_size=info.st_size, st_nlink=2 if kind == "hardlink" else 1,
                               st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT if kind == "reparse" else 0)

    monkeypatch.setattr(Path, "lstat", changed)
    monkeypatch.setattr(os, "open", lambda *_: pytest.fail("Unexpected linked file access"))
    if report:
        assert report.get(_RELATIVE, _SHA) == (None, "source_unsafe")
    else:
        _invalid(case)


@pytest.mark.parametrize("raw", [
    b"private input", b"\xff", b"[]", b"{}", b'{"meta":{},"files":{}}',
    b'{"meta":{"format":3,"format":3},"files":{}}',
    b'{"meta":{"format":3},"files":{"a":{},"a":{}}}',
    b'{"meta":{"format":3},"files":{"a":{"summary":1,"summary":2}}}',
    b'{"meta":{"format":3},"files":{"a":{"number":NaN}}}',
    b'{"meta":{"format":3},"files":{"a":{"number":1e9999}}}',
    b'{"meta":{"format":3},"files":{"a":{"number":123456789012345678901}}}',
    b'{"meta":{"format":true},"files":{}}', b'{"meta":{"format":3.0},"files":{}}',
    b'{"meta":{"format":2},"files":{}}', b'{"meta":{"format":3},"files":[]}',
    b'{"meta":{"format":3},"files":{"file.py":null}}',
    b'{"meta":{"format":3},"files":{},"totals":[]}', b'{"meta":{"format":3},"files":{},"error":true}',
    b'{"meta":{"format":3},"files":{"a":{"x":' + b"[" * 20 + b"]" * 20 + b'}}}',
])
def test_invalid_or_unbounded_envelope_has_one_non_identifying_diagnostic(case, raw):
    case.report.write_bytes(raw)
    _invalid(case)


@pytest.mark.parametrize("limit", ["_MAX_REPORT", "_MAX_FILES", "_MAX_COMMAS", "_MAX_CONTAINERS"])
def test_report_limits(case, monkeypatch, limit):
    monkeypatch.setattr(coverage, limit, 0)
    _invalid(case)


def test_maximum_file_size_and_aggregate_read_budget(case, monkeypatch):
    second = case.root / "second.py"
    second.write_bytes(_SOURCE)
    _write(case.report, {_RELATIVE: _RECORD, "second.py": _RECORD})
    monkeypatch.setattr(coverage, "_MAX_TOTAL", len(_SOURCE))
    report = _load(case)
    for _ in range(3):
        assert report.get(_RELATIVE, _SHA) == (_RECORD, None)
    assert report.get("second.py", _SHA) == (None, "source_limit")
    monkeypatch.setattr(coverage, "_MAX_TOTAL", 32 * 1024 * 1024)
    blob = b"#" * (2 * 1024 * 1024)
    case.source.write_bytes(blob)
    assert _load(case).get(_RELATIVE, hashlib.sha256(blob).hexdigest()) == (_RECORD, None)
    case.source.write_bytes(blob + b"x")
    assert _load(case).get(_RELATIVE, _SHA) == (None, "source_limit")
