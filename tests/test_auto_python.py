"""Offline call-site checks on synthetic application bytes."""
import json
from pathlib import Path

import pytest

from scripts.auto_python import analyze


def _call(line, *, file="app.py", symbol="widget.core.run"):
    return {"package": "widget", "symbol": symbol, "file": file, "line": line}


@pytest.mark.parametrize(("program", "line"), [
    ("import widget\nwidget.core.run('private')", 2),
    ("import widget.core as api\napi.run('private')", 2),
    ("import widget.core\nif __name__ == '__main__':\n    widget.core.run()", 3),
    ("from widget.core import run\nrun()", 2),
    ("from widget.core import run as start\ndef main():\n    return start('private')", 3),
    ("from widget import core as c\nasync def worker(arg):\n    await c.run(arg)", 3),
    ("def main():\n    import widget as w\n    w.core.run()", 3),
    ("def main():\n    from widget.core import run as f\n    return f()", 3),
    ("import widget as api\nclass Worker:\n    def work(self):\n        api.core.run()", 4),
    ("import widget as api\nanswer: str = api.core.run()", 2),
])
def test_direct_import_bound_calls(program, line):
    assert analyze({"app.py": program.encode()}) == ([_call(line)], [])


def test_sources_are_only_parsed_and_arguments_stay_private(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The source snapshot is the only input")

    program = "\ufeffimport widget\r\nraise RuntimeError('private')\r\nwidget.core.run('private')"
    with monkeypatch.context() as guards:
        guards.setattr(Path, "read_bytes", forbidden)
        guards.setattr("subprocess.Popen", forbidden)
        guards.setattr("socket.socket.connect", forbidden)
        calls, gaps = analyze({"src/é.py": program.encode(), "src/__init__.py": b""})
    assert calls == [_call(3, file="src/é.py")]
    assert not gaps and "private" not in json.dumps(calls)


@pytest.mark.parametrize("program", [
    "import widget",
    "from widget.core import run\ncallback = run",
    "import widget\nx = 'widget.core.run()'  # widget.core.run()",
    "import widget\ndef main(value: widget.core.run()): pass",
    "import widget\nx: widget.core.run()",
    "import json\njson.loads('[]')",
    "import widget\ndef f():\n    widget.core.run = None\nwidget.core.run()",
    "import widget as api\nimport widget as x\nx.core.run = None\napi.core.run()",
    "import widget as api\nproxy = api.core\nproxy.run = None\napi.core.run()",
    "import widget\n(proxy,) = (widget,)\nproxy.run = None\nwidget.run()",
    "from widget.core import run\ndef f():\n    global run\n    run = None\nrun()",
    "import widget\nwidget = local\nwidget.core.run()",
    "import widget as w\nimport local as w\nw.core.run()",
    "from widget.core import run\nrun = lambda: None\nrun()",
    "import widget\ndef f(widget): widget.core.run()",
    "import widget\ndef f():\n    widget.core.run()\n    widget = None",
    "import widget\nfor widget in seq:\n    widget.core.run()",
    "import widget\nwith manager() as widget:\n    widget.core.run()",
    "import widget\ntry: pass\nexcept Exception as widget: widget.core.run()",
    "import widget\nmatch value:\n    case [widget]: widget.core.run()",
    "import widget\ndel widget\nwidget.core.run()",
    "import widget\ndef widget(): pass\nwidget.core.run()",
    "import widget\nclass widget: pass\nwidget.core.run()",
    "import widget\nif (widget := other()): widget.core.run()",
    "import widget\n[widget.core.run() for widget in seq]",
])
def test_no_import_edge_from_mentions_annotations_or_shadowed_names(program):
    assert not analyze({"app.py": program.encode()})[0]


@pytest.mark.parametrize(("program", "reason"), [
    ("from .widget import run\nrun()", "python_indirect_import"),
    ("from widget import *\nrun()", "python_star_import"),
    ("if enabled:\n    import widget\nwidget.core.run()", "python_indirect_import"),
    ("import widget\ngetattr(widget, 'run')()", "python_dynamic_call"),
    ("__import__('widget').core.run()", "python_dynamic_call"),
    ("import widget\nsetattr(widget, 'core', other)\nwidget.core.run()", "python_dynamic_binding"),
    ("import sys\nsys.modules['widget'] = local\nimport widget\nwidget.core.run()", "python_dynamic_binding"),
    ("widget.core.run()\nimport widget", "python_unresolved_call"),
    ("import widget\nwidget()", "python_unresolved_call"),
    ("import widget as w\ndef main(w): w.core.run()", "python_shadowed_binding"),
    ("import widget\n(lambda widget: widget.core.run())(other)", "python_nested_expression"),
    ("# coding: unknown-private\nimport widget\nwidget.core.run()", "python_invalid_encoding"),
    ("import widget\nwidget.core.run(\x00)", "python_invalid_python"),
    ("import widget\nwidget.core.run(", "python_parse_error"),
])
def test_unsupported_bindings_and_parse_limits_are_explicit(program, reason):
    calls, gaps = analyze({"app.py": program.encode()})
    assert not calls and reason in gaps
    assert gaps == sorted(set(gaps)) and "private" not in json.dumps(gaps)


@pytest.mark.parametrize("name", ["widget.py", "src/widget/__init__.py", "lib/Widget/core.py"])
def test_local_source_shadows_distribution_even_if_empty(name):
    assert analyze({"app.py": b"import widget\nwidget.core.run()", name: b""}) == ([], ["python_local_module"])


def test_calls_do_not_leak_between_files_or_functions_and_input_order_does_not_matter():
    files = {"b.py": b"widget.core.run()", "app.py": b"import widget\ndef f(widget): widget.core.run()\n"
             b"def g(): widget.core.run()", "a.py": b"import widget as w\nw.start()"}
    expected = [_call(2, file="a.py", symbol="widget.start"), _call(3)]
    for data in (files, dict(reversed(files.items()))):
        assert analyze(data) == (expected, ["python_shadowed_binding"])


def test_limit_is_deterministic_and_does_not_silently_hide_more_sites():
    source = b"import widget\n" + b"widget.core.run()\n" * 257
    calls, gaps = analyze({"app.py": source})
    assert calls == [_call(i) for i in range(2, 258)] and gaps == ["python_call_limit"]


def test_invalid_or_excessive_source_does_not_cancel_other_files():
    files = {"first.py": b"import widget\nwidget.core.run()\n" + b" " * 262144,
             "bad.py": b"if : pass", "app.py": b"import widget\nwidget.core.run()"}
    assert analyze(files) == ([_call(2)], ["python_parse_error", "python_source_limit"])
