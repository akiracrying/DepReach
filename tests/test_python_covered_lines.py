"""Synthetic coverage.py records. None of the supplied modules are executed."""
from copy import deepcopy

import pytest

from scripts import python_covered_lines as covered


_SOURCE = b"def run(value):\n    return value\n"


def _lines(executed=(), missing=(), excluded=()):
    return {"executed_lines": list(executed), "missing_lines": list(missing), "excluded_lines": list(excluded)}


def _record(executed=(2,), missing=(), excluded=(), line=1):
    return {**_lines([line, *executed], missing, excluded),
            "functions": {"run": {"start_line": line, **_lines(executed, missing, excluded)},
                          "": {"start_line": 1, **_lines([line])}},
            "contexts": {"1": ["private-test-context"]}}


def _abstains(result, status="unknown", reason=None):
    assert result["status"] == status
    assert result["first_line"] is None and result["lines_reported"] == 0
    assert result["reason"] and "private" not in result["reason"]
    if reason:
        assert result["reason"] == reason


@pytest.mark.parametrize("source", [_SOURCE, b"\xef\xbb\xbf" + _SOURCE.replace(b"\n", b"\r\n")])
def test_import_and_body_are_distinct(source):
    seen = _record()
    before = deepcopy(seen)
    assert covered.assess(source, "run", 1, seen) == {
        "status": "body_line_reported", "reason": None, "first_line": 2, "lines_reported": 1}
    assert seen == before
    assert covered.assess(source, "run", 1, _record((), (2,))) == {
        "status": "not_observed", "reason": None, "first_line": None, "lines_reported": 0}
    _abstains(covered.assess(source, "run", 1, _record(())), reason="inconsistent_coverage_lines")


def test_only_count_the_target_body_without_loading_the_module():
    source = b'''import private_unavailable_dependency
def other():
    return 0
def run(value):
    """Private
    docstring."""
    data: int = value
    data += 1
    notify(data)
    return data
'''
    record = _record([9, 7, 8], [10], line=4)
    record["executed_lines"].extend([1, 2, 3])
    record["functions"]["other"] = {"start_line": 2, **_lines([3])}
    record["functions"][""]["executed_lines"].extend([1, 2])
    assert covered.assess(source, "run", 4, record) == {
        "status": "body_line_reported", "reason": None, "first_line": 7, "lines_reported": 3}
    record["executed_lines"].append(5)
    record["functions"]["run"]["executed_lines"].append(5)
    _abstains(covered.assess(source, "run", 4, record))


@pytest.mark.parametrize("source,line", [
    (b"async " + _SOURCE, 1),
    (b"@decorator\n" + _SOURCE, 2),
    (b"def run(): return 1", 1),
    (b"def run(\n): return 1", 1),
    (b"def run(x=':#',\n): return 1", 1),
    (b"class X:\n    def run(self):\n        return 1", 2),
    (b"def outer():\n    def run():\n        return 1", 2),
    (b"if False:\n    def run():\n        return 1", 2),
])
def test_only_simple_top_level_functions(source, line):
    _abstains(covered.assess(source, "run", line, _record([line + 1], line=line)), "unsupported")


@pytest.mark.parametrize("body", [
    b"'only documentation'", b"pass", b"...", b"import private_dependency", b"assert value", b"x: int",
    b"yield value", b"return lambda: value", b"return [v for v in value]", b"return value()",
    b"def child():\n        return value\n    return child()", b"if value:\n        return 1",
    b"x = value; return x", b"return (\n        value\n    )", b"return value\n    return 42",
])
def test_do_not_attribute_ambiguous_or_compiled_away_bodies(body):
    source = b"def run(value):\n    " + body
    _abstains(covered.assess(source, "run", 1, _record()), "unsupported")


@pytest.mark.parametrize("suffix", [
    _SOURCE, b"class A:\n    def run(self):\n        return 0", b"run = replacement",
    b"from other import run", b"import other as run", b"from other import *",
    b"try:\n    pass\nexcept Exception as run:\n    pass", b"match item:\n    case [*run]: pass",
    b"match item:\n    case {'a': x, **run}: pass", b"match item:\n    case run: pass",
])
def test_ambiguous_source_definition(suffix):
    _abstains(covered.assess(_SOURCE + suffix, "run", 1, _record()), reason="ambiguous_definition")


@pytest.mark.parametrize("name,line", [("other", 1), ("run", 2), ("module.run", 1), ("run", True), ("run", 0)])
def test_exact_name_and_line_required(name, line):
    _abstains(covered.assess(_SOURCE, name, line, _record()))


@pytest.mark.parametrize("source", [
    b"", b"\xff", b"\0", b"def run(value", b"def run(v, v):\n    return v", b"return 1\n" + _SOURCE,
])
def test_invalid_module_cannot_claim_evidence(source):
    _abstains(covered.assess(source, "run", 1, _record()))


def test_reject_codec_instead_of_looking_it_up():
    source = b"# coding: private-codec\n" + _SOURCE
    _abstains(covered.assess(source, "run", 2, _record([3], line=2)), "unsupported", "unsupported_encoding")


@pytest.mark.parametrize("key, start, lines", [
    ("run@2", 2, []), ("Other.run", 2, []), ("other", 1, []), ("other", 2, [2]), ("", 1, [1, 2]),
])
def test_ambiguous_function_region(key, start, lines):
    record = _record()
    record["functions"][key] = {"start_line": start, **_lines(lines)}
    _abstains(covered.assess(_SOURCE, "run", 1, record), reason="ambiguous_coverage_function")


@pytest.mark.parametrize("function", [None, {}, _lines([2]), {"start_line": True}, {"start_line": 2}])
def test_function_start_required(function):
    record = _record()
    record["functions"]["run"] = function
    _abstains(covered.assess(_SOURCE, "run", 1, record), reason="coverage_function_mismatch")
    del record["functions"]["run"]
    _abstains(covered.assess(_SOURCE, "run", 1, record), reason="coverage_function_missing")


@pytest.mark.parametrize("level", ["file", "function"])
@pytest.mark.parametrize("changes", [
    {"executed_lines": [2, 2]}, {"executed_lines": [True]}, {"executed_lines": ["2"]},
    {"executed_lines": [0]}, {"executed_lines": [3]}, {"executed_lines": None},
    {"missing_lines": [2]}, {"excluded_lines": [2]}, _lines([], [2]), _lines([]),
])
def test_malformed_or_disagreeing_coverage_arrays(level, changes):
    record = _record()
    data = record if level == "file" else record["functions"]["run"]
    data.update(changes)
    _abstains(covered.assess(_SOURCE, "run", 1, record))


def test_excluded_and_missing_lines_have_different_meanings():
    _abstains(covered.assess(_SOURCE, "run", 1, _record((), (), [2])), reason="coverage_excluded")
    record = _record()
    record.update(_lines([2], [], [1]))
    _abstains(covered.assess(_SOURCE, "run", 1, record), reason="coverage_excluded")


def test_definition_is_not_a_function_body_hit():
    record = _record((), (2,))
    record["functions"]["run"]["executed_lines"].append(1)
    _abstains(covered.assess(_SOURCE, "run", 1, record), reason="inconsistent_coverage_lines")


def test_aggregate_coverage_work_is_bounded(monkeypatch):
    monkeypatch.setattr(covered, "_MAX_LINES", 2)
    record = _record()
    record["functions"].update({str(i): {"start_line": 2, **_lines([1])} for i in range(13)})
    _abstains(covered.assess(_SOURCE, "run", 1, record), reason="coverage_limit")


@pytest.mark.parametrize("limit,reason", [
    ("_MAX_SOURCE", "source_limit"), ("_MAX_LINES", "source_limit"), ("_MAX_NODES", "source_limit"),
    ("_MAX_FUNCTIONS", "coverage_limit"),
])
def test_limits_abstain(monkeypatch, limit, reason):
    monkeypatch.setattr(covered, limit, 1)
    _abstains(covered.assess(_SOURCE, "run", 1, _record()), reason=reason)
