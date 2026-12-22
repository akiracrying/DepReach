import copy

import pytest

from scripts.python_graph import build_python_graph, select_entrypoints


TARGET = "lib.danger"


def _graph(tmp_path, app, library="", other=None):
    source, dependency = tmp_path / "project", tmp_path / "dependency"
    source.mkdir()
    dependency.mkdir()
    (source / "app.py").write_text(app, encoding="utf-8")
    (dependency / "lib.py").write_text("def danger(): pass\ndef safe(): pass\n" + library, encoding="utf-8")
    if other:
        (source / "other.py").write_text(other, encoding="utf-8")
    return build_python_graph(source, dependency_sources=[dependency])


def test_unused_functions_and_their_dynamic_gaps_are_out_of_scope(tmp_path):
    graph = _graph(tmp_path, """from lib import danger
def serve(): pass
def unused(): danger()
def plugin(obj, attr): getattr(obj, attr)()
""")
    assert graph.path([TARGET], include_speculative=False) == ["app.unused", TARGET]
    assert "dynamic_dispatch" in graph.gaps()
    selected, info = select_entrypoints(graph, ["app.serve"])
    assert info == {"mode": "selected", "requested": ["app.serve"], "resolved": ["app.serve"],
                    "reasons": [], "rejected": []}
    assert selected.roots == {"app.serve"}
    assert not selected.path([TARGET]) and not selected.gaps([TARGET]) and not selected.gaps()
    dynamic, _ = select_entrypoints(graph, ["app.plugin"])
    assert "dynamic_dispatch" in dynamic.gaps([TARGET])
    assert "app.unused" in graph.roots and "app.unused" not in dynamic.roots


def test_multiple_explicit_roots_share_paths_without_changing_caches(tmp_path):
    graph = _graph(tmp_path, """from lib import danger
def helper(): danger()
def beta(): helper()
def alpha(): helper()
def idle(): pass
""")
    all_parents = graph.root_parents()
    strict = graph.root_parents(include_speculative=False)
    graph.gaps()
    cached = graph._gaps_cache
    names = (s for s in ["app.beta", "app.alpha", "app.alpha"])
    selected, info = select_entrypoints(graph, names)
    idle, _ = select_entrypoints(graph, "app.idle")
    assert selected.path([TARGET], include_speculative=False) == ["app.alpha", "app.helper", TARGET]
    assert info["requested"] == info["resolved"] == ["app.alpha", "app.beta"]
    assert selected.root_parents()["app.beta"] is None
    assert selected.root_parents() is not all_parents and selected.root_parents(False) is not strict
    assert not idle.path([TARGET], include_speculative=False) and not idle.path([TARGET])
    assert graph.root_parents() is all_parents and graph.root_parents(False) is strict
    assert graph._gaps_cache is cached
    assert graph.path([TARGET]) == ["app.helper", TARGET]


def test_registering_a_handler_does_not_infer_framework_invocation(tmp_path):
    graph = _graph(tmp_path, """from lib import danger
from framework import register
async def handler(request):
    danger()
def configure():
    register(handler)
""")
    configure, _ = select_entrypoints(graph, ["app.configure"])
    assert not configure.path([TARGET], include_speculative=False)
    assert configure.path([TARGET]) == ["app.configure", "app.handler", TARGET]
    assert "callback_argument" in configure.gaps([TARGET])
    selected, info = select_entrypoints(graph, ["app.handler"])
    assert not info["reasons"] and not selected.gaps()
    assert selected.path([TARGET], include_speculative=False) == ["app.handler", TARGET]
    assert selected.callback_models == []


def test_user_selects_decorated_handler_body_and_class_method(tmp_path):
    graph = _graph(tmp_path, """from lib import danger
@router.get("/demo")
def handler():
    danger()
class Service:
    def run(self):
        handler()
""")
    handler, _ = select_entrypoints(graph, ["app.handler"])
    method, _ = select_entrypoints(graph, ["app.Service.run"])
    assert handler.path([TARGET]) == ["app.handler", TARGET]
    assert method.path([TARGET]) == ["app.Service.run", "app.handler", TARGET]


@pytest.mark.parametrize("body,expected,reason", [
    ("cb()", "invoked", None),
    ("pass", "unused", None),
    ("return [cb]", "escaped", "callback_escapes"),
    ("cb = other\n    cb()", "unresolved", "callback_argument"),
])
def test_callback_disposition_is_specific_to_selected_invocation(tmp_path, body, expected, reason):
    graph = _graph(tmp_path, """from lib import danger, consume
def route(): consume(danger)
def alternate(): danger()
""", "def consume(cb):\n    " + body + "\n")
    selected, _ = select_entrypoints(graph, ["app.route"])
    assert [m["disposition"] for m in selected.callback_models] == [expected]
    direct = selected.path([TARGET], include_speculative=False)
    if expected == "invoked":
        assert direct == ["app.route", TARGET]
        assert selected.evidence(direct)[0]["callback_evidence"]["consumer"] == "lib.consume"
    else:
        assert not direct
    if reason:
        assert reason in selected.gaps([TARGET])
    if expected == "unused":
        assert not selected.gaps([TARGET]) and not selected.path([TARGET])
    if expected == "unresolved":
        assert selected.path([TARGET]) == ["app.route", TARGET]


@pytest.mark.parametrize("local", [True, False])
def test_inactive_callback_argument_does_not_leak_into_selected_consumer(tmp_path, local):
    consumer = "def consume(cb):\n    cb()\n"
    graph = _graph(tmp_path, "from lib import safe, danger\n"
                   + (consumer if local else "from lib import consume\n")
                   + "def entry(): consume(safe)\ndef unused(): consume(danger)\n",
                   "" if local else consumer)
    original = copy.deepcopy(graph.diagnostics)
    # The traversal and callback model must use the same captured source.
    (tmp_path / "project" / "app.py").write_text("bad syntax!", encoding="utf-8")
    (tmp_path / "dependency" / "lib.py").write_text("bad syntax!", encoding="utf-8")
    selected, _ = select_entrypoints(graph, ["app.entry"])
    assert selected.path(["lib.safe"], include_speculative=False)
    assert not selected.path([TARGET]) and not selected.gaps([TARGET])
    diagnostic, = [d for d in selected.diagnostics if d["reason"] == "unresolved_call"]
    assert diagnostic["possible_targets"] == ["lib.safe"]
    assert diagnostic["binding_sites_total"] == 1
    assert diagnostic["binding_sites"][0]["caller"] == "app.entry"
    assert graph.diagnostics == original and len(graph.callback_models) == 2
    alternate, _ = select_entrypoints(graph, ["app.unused"])
    assert alternate.path([TARGET], include_speculative=False)
    assert not alternate.gaps(["lib.safe"]) and not selected.gaps([TARGET])
    if local:
        external, _ = select_entrypoints(graph, ["app.consume", "app.entry"])
        assert "unresolved_call" in external.gaps([TARGET])


def test_unknown_callback_argument_blocks_only_when_its_caller_is_selected(tmp_path):
    graph = _graph(tmp_path, """from lib import consume, safe
def serve(): consume(safe)
def other(fn): consume(fn)
""", "def consume(cb): cb()\n")
    assert "unresolved_call" in graph.gaps([TARGET])
    selected, _ = select_entrypoints(graph, ["app.serve"])
    assert not selected.gaps([TARGET])
    mixed, _ = select_entrypoints(graph, ["app.serve", "app.other"])
    assert "unresolved_call" in mixed.gaps([TARGET])


@pytest.mark.parametrize("names,reason", [
    ([], "entrypoint_missing"),
    (["app.not_defined"], "entrypoint_not_found"),
    (["lib.danger"], "entrypoint_unsupported"),
    (["app.DATA"], "entrypoint_unsupported"),
    (["app.Service"], "entrypoint_unsupported"),
    (["app.Service.name"], "entrypoint_unsupported"),
    (["app.outer.inner"], "entrypoint_unsupported"),
    (["app.<module>"], "entrypoint_unsupported"),
    (["app.forwarded"], "entrypoint_unsupported"),
    (["../app.py"], "entrypoint_unsupported"),
    (["app.duplicate"], "entrypoint_ambiguous"),
    (["app.Repeated.method"], "entrypoint_ambiguous"),
])
def test_missing_or_unsafe_root_always_prevents_false_negative(tmp_path, names, reason):
    graph = _graph(tmp_path, """from lib import danger as forwarded
DATA = 3
class Service:
    @property
    def name(self): return 'a'
def outer():
    def inner(): forwarded()
def duplicate(): pass
def duplicate(): forwarded()
class Repeated:
    def method(self): forwarded()
class Repeated: pass
""")
    original = copy.deepcopy(graph.diagnostics)
    selected, info = select_entrypoints(graph, names)
    assert info["reasons"] == [reason] and not info["resolved"]
    assert not selected.roots and not selected.path([TARGET])
    assert reason in selected.gaps() and reason in selected.gaps([TARGET])
    assert graph.diagnostics == original and reason not in graph.gaps()


def test_invalid_additional_request_cannot_erase_a_positive_or_allow_a_negative(tmp_path):
    graph = _graph(tmp_path, "from lib import danger\ndef main(): danger()\n")
    selected, info = select_entrypoints(graph, ["app.main", "app.absent"])
    assert info["resolved"] == ["app.main"]
    assert info["rejected"] == [{"symbol": "app.absent", "reason": "entrypoint_not_found"}]
    assert selected.path([TARGET], include_speculative=False) == ["app.main", TARGET]
    assert not selected.path(["lib.safe"]) and "entrypoint_not_found" in selected.gaps(["lib.safe"])


def test_unscoped_parse_errors_are_preserved(tmp_path):
    graph = _graph(tmp_path, "def handle(): pass\n", other="invalid syntax!")
    scoped, info = select_entrypoints(graph, ["app.handle"])
    assert info["resolved"] == ["app.handle"] and "parse_error" in scoped.gaps([TARGET])
