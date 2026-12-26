"""Static witnesses over in-memory bytes. No project, wheel or installation is opened."""
import hashlib
import json
from pathlib import Path

import pytest

from scripts import python_witness
from scripts.python_graph import SourceSnapshot
from scripts.python_witness import analyze


_LIB = "pkg:pypi/vision@1.2.3"
_BRIDGE = "pkg:pypi/bridge@2.0.0"
_TARGET = (_LIB, "vision/core.py", "vision.core.run", 1)
_BODY = "def run(value):\n    return value\n"
_DIRECT = "from vision.core import run\ndef main():\n    return run(1)\n"


def _sha(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode()).hexdigest()


def _snapshot(files, root="checkout", *, package=False):
    base = Path("/virtual") / root
    data = tuple((base / name, source if isinstance(source, bytes) else source.encode())
                 for name, source in files.items())
    return SourceSnapshot(base, False, data, "a" * 64, package)


def _scan(source=_DIRECT, *, body=_BODY, package="", extra=None, entries=None, targets=None):
    app = _snapshot({"app.py": source, **(extra or {})})
    wheel = _snapshot({"vision/__init__.py": package, "vision/core.py": body}, "wheel")
    found, reasons = analyze(app, {_LIB: wheel}, ["app.main"] if entries is None else entries,
                             [_TARGET] if targets is None else targets)
    assert reasons == sorted(set(reasons)) and "private" not in json.dumps([*found.values(), reasons])
    return found, reasons


def test_two_wheel_path_is_qualified_and_hashes_original_bytes_without_io(monkeypatch):
    source = b"\xef\xbb\xbffrom bridge.api import forward as send\r\ndef main():\r\n    return send('private')\r\n"
    bridge = "import vision.core as ops\n\ndef forward(value):\n    return ops.run(value)\n"
    app = _snapshot({"src/app.py": source})
    wheels = {_LIB: _snapshot({"vision/__init__.py": "", "vision/core.py": _BODY}, "inner"),
              _BRIDGE: _snapshot({"bridge/__init__.py": "", "bridge/api.py": bridge}, "outer")}
    mid = (_BRIDGE, "bridge/api.py", "bridge.api.forward", 3)

    def forbidden(*args, **kwargs):
        pytest.fail("the witness builder may inspect only captured bytes")

    with monkeypatch.context() as guards:
        for operation in ("open", "stat", "lstat", "resolve", "read_bytes"):
            guards.setattr(Path, operation, forbidden)
        guards.setattr("subprocess.Popen", forbidden)
        guards.setattr("socket.socket.connect", forbidden)
        found, gaps = analyze(app, wheels, ["app.main"], [_TARGET, mid])
    assert gaps == []
    start = {"purl": None, "relative_file": "src/app.py", "symbol": "app.main", "module_source_sha256": _sha(source)}
    middle = {"purl": _BRIDGE, "relative_file": mid[1], "symbol": mid[2], "module_source_sha256": _sha(bridge)}
    end = {"purl": _LIB, "relative_file": _TARGET[1], "symbol": _TARGET[2], "module_source_sha256": _sha(_BODY)}
    first = {"caller": start, "target": middle, "line": 3}
    second = {"caller": middle, "target": end, "line": 4}
    assert found == {mid: [{"entry": "app.main", "steps": [first]}],
                     _TARGET: [{"entry": "app.main", "steps": [first, second]}]}
    assert "private" not in json.dumps(list(found.values()))


@pytest.mark.parametrize(("source", "package"), [
    (_DIRECT, ""),
    ("from vision.core import run as go\ndef main(): return go(0)", ""),
    ("import vision.core\ndef main(): return vision.core.run(0)", ""),
    ("import vision.core as m\ndef main(): return m.run(0)", ""),
    ("from vision import core as m\ndef main(): return m.run(0)", ""),
    ("from vision import run\ndef main(): return run(0)", "from .core import run"),
    ("import vision\ndef main(): return vision.go(0)", "from .core import run as go"),
    ("import vision\ndef main(): return vision.core.run(0)", "from . import core"),
    ("def main():\n    from vision.core import run as go\n    return go(0)", ""),
    ("def main():\n    import vision.core\n    return vision.core.run(0)", ""),
    (_DIRECT + "\nif __name__ == '__main__':\n    main()\n", ""),
])
def test_direct_explicit_alias_and_relative_imports(source, package):
    found, gaps = _scan(source, package=package)
    assert not gaps and set(found) == {_TARGET}
    assert found[_TARGET][0]["steps"][-1]["target"]["symbol"] == _TARGET[2]


def test_package_entry_and_multi_level_import_keep_file_identity():
    app = _snapshot({"__init__.py": "", "app.py": "import vision.impl.core\ndef main(): return vision.impl.core.run(0)"},
                    "service", package=True)
    wheel = _snapshot({"vision/impl/core.py": _BODY}, "wheel")
    target = (_LIB, "vision/impl/core.py", "vision.impl.core.run", 1)
    found, gaps = analyze(app, {_LIB: wheel}, ["service.app.main"], [target])
    assert not gaps
    event, = found[target][0]["steps"]
    assert event["caller"]["relative_file"] == "app.py" and event["caller"]["symbol"] == "service.app.main"


@pytest.mark.parametrize("source", [
    "from vision.core import run\ndef main(): return 42",
    "from vision.core import run\ndef main(): return run",
    "import vision.core\ndef main(): chosen = vision.core.run",
    "from vision.core import run\ndef unused(): return run(0)\ndef main(): pass",
    "from vision.core import run\ndef main():\n    return 0\n    run(0)",
    "from vision.core import run\ndef main(): print(run)",
    "from vision.core import run\ndef main():\n    'run(0)'  # run(0)\n    pass",
])
def test_import_assignment_or_dead_helper_is_not_a_call(source):
    assert _scan(source) == ({}, [])


@pytest.mark.parametrize("expression", ["1 < 0 < run(1)", "value is None == run(1)", "(1 < 2 < run(1),)"])
def test_chained_comparisons_leave_conditional_operands_unresolved(expression):
    source = f"from vision.core import run\ndef main(value=None): return {expression}"
    assert _scan(source) == ({}, ["unsupported_expression"])


def test_single_comparison_evaluates_its_right_operand():
    found, gaps = _scan("from vision.core import run\ndef main(): return 0 < run(1)")
    assert not gaps and set(found) == {_TARGET}


@pytest.mark.parametrize("source", [
    "from vision.core import run\ndef main(run): return run(0)",
    "from vision.core import run\ndef main():\n    run = print\n    return run(0)",
    "from vision.core import run\ndef main():\n    run(0)\n    run = print",
    "from vision.core import run\ndef main():\n    return run(0)\n    (run := print)",
    "from vision.core import run\ndef patch():\n    global run\n    run = print\ndef main(): patch(); run(0)",
    "import vision.core as lib\ndef patch(): lib.run = print\ndef main(): patch(); lib.run(0)",
    "import vision.core as lib\ndef patch(): del lib.run\ndef main(): patch(); lib.run(0)",
    "from vision.core import run\ndef main():\n    run(0)\n    from other import run",
    "from vision.core import run\nrun = print\ndef main(): return run(0)",
    "from vision.core import run\ndef run(value): pass\ndef main(): return run(0)",
    "from vision.core import run\ndef main(): run(0)\ndef main(): pass",
    "import vision.core as lib\ndef main(lib): return lib.run(0)",
    "import vision.core as lib\ndef main():\n    lib.run = print\n    lib.run(0)",
    "import vision.core as lib\nlib.run = print\ndef main(): lib.run(0)",
    "from vision.core import run\ndef main():\n    copy = run\n    return copy(0)",
    "from vision.core import run\ndef apply(f): return f(0)\ndef main(): return apply(run)",
    "from vision.core import run\ndef main(): return lambda: run(0)",
    "from vision.core import run\ndef main(): return (run(x) for x in values)",
    "from vision.core import run\ndef main(): return [run(0) for run in values]",
    "from vision.core import run\ndef main():\n    if False: run(0)",
    "from vision.core import run\ndef main():\n    def nested(): run(0)\n    return nested()",
    "from vision.core import run\ndef main(): return globals()['run'](0)",
    "import vision.core as lib\ndef main(): return getattr(lib, 'run')(0)",
    "import vision\ndef main(): return vision.core.run(0)",
    "from vision.core import *\ndef main(): return run(0)",
    "from .vision.core import run\ndef main(): return run(0)",
    "from other.core import run\ndef main(): return run(0)",
])
def test_speculative_callbacks_shadowing_and_dynamic_lookup_are_gaps(source):
    found, gaps = _scan(source)
    assert not found and gaps


@pytest.mark.parametrize("body", [
    _BODY + "def run(value): pass\n",
    _BODY + "run = print\n",
    "async def run(value): return value",
    "def run(value): yield value",
    "@wrapper\ndef run(value): return value",
    "class run: pass",
])
def test_only_ordinary_unambiguous_function_definitions_are_targets(body):
    line = 2 if body.startswith("@") else 1
    found, gaps = _scan(body=body, targets=[(*_TARGET[:3], line)])
    assert not found and "target_not_found" in gaps


@pytest.mark.parametrize("coordinate", [
    (_BRIDGE, _TARGET[1], _TARGET[2], 1), (_LIB, "core.py", _TARGET[2], 1),
    (_LIB, "vision/core.py", "core.run", 1), (*_TARGET[:3], 2), (*_TARGET[:3], True),
])
def test_target_is_bound_to_all_four_coordinates(coordinate):
    assert _scan(targets=[coordinate]) == ({}, ["target_not_found"])


@pytest.mark.parametrize("entries", [[], ["app.absent"], ["vision.core.run"], ["app.run"], ["main"]])
def test_no_fallback_to_all_functions_or_dependency_roots(entries):
    assert _scan(entries=entries) == ({}, ["entrypoint_not_found"])


@pytest.mark.parametrize("extra", [
    {"vision/core.py": _BODY}, {"vision/__init__.py": ""}, {"vision.py": ""}, {"src/app.py": _DIRECT},
])
def test_first_party_shadowing_blocks_identical_dependency_bytes(extra):
    found, gaps = _scan(extra=extra)
    assert not found and "duplicate_module" in gaps


def test_duplicate_wheel_namespace_is_not_resolved_by_mapping_order():
    app = _snapshot({"app.py": _DIRECT})
    wheels = {_LIB: _snapshot({"vision/core.py": _BODY}, "one"),
              _BRIDGE: _snapshot({"vision/other.py": _BODY}, "two")}
    left = analyze(app, wheels, ["app.main"], [_TARGET])
    right = analyze(app, dict(reversed(list(wheels.items()))), ["app.main"], [_TARGET])
    assert left == right and not left[0] and "duplicate_module" in left[1]


def test_package_export_and_module_of_same_name_are_ambiguous():
    found, gaps = _scan(package="import other as core")
    assert not found and "ambiguous_import" in gaps


def test_module_getattr_can_intercept_a_submodule_import():
    source = "from vision import core\ndef main(): return core.run(0)"
    assert _scan(source, package="def __getattr__(name): return other") == ({}, ["dynamic_module_attributes"])


@pytest.mark.parametrize(("source", "reason"), [
    ("def main(: pass", "parse_error"), (b"\xff\xfe", "parse_error"),
    ("# coding: private-codec-name\n" + _DIRECT, "unsupported_encoding"),
    ("# first line\r# coding: private-codec-name\r" + _DIRECT, "unsupported_encoding"),
    ("# coding: ascii\n# naïve\n" + _DIRECT, "unsupported_encoding"),
])
def test_syntax_and_unknown_codecs_are_sanitized(source, reason):
    found, gaps = _scan(source)
    assert not found and reason in gaps


def test_reexport_cycles_are_bounded_and_do_not_invent_a_call():
    app = _snapshot({"app.py": "from vision.a import run\ndef main(): return run(0)"})
    wheel = _snapshot({"vision/a.py": "from .b import run", "vision/b.py": "from .a import run",
                       "vision/core.py": _BODY}, "wheel")
    assert analyze(app, {_LIB: wheel}, ["app.main"], [_TARGET]) == ({}, ["import_depth_limit"])


def test_shortest_path_is_deterministic_with_recursion_and_a_missing_entry():
    source = ("from vision.core import run\ndef short(): return run(1)\n"
              "def chain():\n    chain()\n    return short()\ndef direct(): return run(2)")
    entries = ["app.chain", "app.direct", "app.absent"]
    found, gaps = _scan(source, entries=entries)
    assert gaps == ["entrypoint_not_found"]
    assert found[_TARGET][0]["entry"] == "app.direct" and len(found[_TARGET][0]["steps"]) == 1
    assert _scan(source, entries=entries[::-1]) == (found, gaps)


@pytest.mark.parametrize("length", [24, 25])
def test_depth_limit_is_explicit(length):
    source = "from vision.core import run\n"
    source += "".join(f"def f{i}(): return f{i + 1}()\n" for i in range(length - 1))
    source += f"def f{length - 1}(): return run(0)\n"
    found, gaps = _scan(source, entries=["app.f0"])
    if length == 24:
        assert not gaps and len(found[_TARGET][0]["steps"]) == 24
    else:
        assert not found and gaps == ["path_depth_limit"]


@pytest.mark.parametrize(("limit", "reason"), [
    ("_MAX_FILES", "source_limit"), ("_MAX_BYTES", "source_limit"), ("_MAX_FILE", "source_limit"),
    ("_MAX_NODES", "syntax_tree_limit"), ("_MAX_CALLS", "call_limit"),
])
def test_analysis_limits_do_not_look_like_a_negative_result(monkeypatch, limit, reason):
    monkeypatch.setattr(python_witness, limit, 0)
    assert _scan() == ({}, [reason])


def test_token_dense_input_is_bounded_before_allocating_an_ast(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("oversized tree would be allocated")

    with monkeypatch.context() as guards:
        guards.setattr(python_witness, "_MAX_NODES", 50)
        guards.setattr(python_witness.ast, "parse", forbidden)
        result = _scan("pass\n" * 30_000)
    assert result == ({}, ["syntax_tree_limit"])
