import json
from pathlib import Path

import pytest

from scripts import fastapi_entries
from scripts.python_graph import build_python_graph, select_entrypoints


APP = """from fastapi import FastAPI, APIRouter
app = FastAPI()
"""
ROUTE = """@app.get("/status")
def status(): pass
"""


def _scan(root, text, app="app", source="api.py"):
    (root / source).write_text(text, encoding="utf-8")
    return fastapi_entries.discover(root, source, app)


def test_cli_to_explicit_python_graph(tmp_path, capsys):
    root, dependency = tmp_path / "project", tmp_path / "dependency"
    (root / "src").mkdir(parents=True)
    dependency.mkdir()
    (dependency / "lib.py").write_text("def parse(value): pass\n", encoding="utf-8")
    source = root / "src/api.py"
    source.write_text('''from fastapi import FastAPI, APIRouter
from lib import parse
app = FastAPI()
router = APIRouter(prefix="/items")

@app.get("/status")
def status(): return "ok"

@router.post("/{key}")
async def submit(key: str): parse(key)

app.include_router(router, prefix="/v1")
''', encoding="utf-8")
    args = [str(root), "--source", "src/api.py", "--app", "app"]
    assert fastapi_entries.main(args) == 0
    raw = capsys.readouterr().out
    assert fastapi_entries.main(args) == 0
    assert capsys.readouterr().out == raw
    report = json.loads(raw)
    assert "path_review" not in report
    assert report["status"] == "candidates" and report["reasons"] == []
    assert report["limitations"] and str(root) not in raw
    assert report["entries"] == [
        dict(function="api.status", line=7, route="/status", verb="GET"),
        dict(function="api.submit", line=10, route="/v1/items/{key}", verb="POST"),
    ]
    graph = build_python_graph(root, dependency_sources=[dependency])
    for entry in report["entries"]:
        name = entry["function"]
        selected, info = select_entrypoints(graph, [name])
        assert info["resolved"] == [name] and not info["reasons"]
        assert Path(graph.symbols[name]["file"]) == source
        assert graph.symbols[name]["line"] == entry["line"]
        path = selected.path(["lib.parse"], include_speculative=False)
        if name == "api.submit":
            assert path == ["api.submit", "lib.parse"]
        else:
            assert not path
    assert {"api.submit", "api.status"} <= graph.roots


def test_select_only_the_named_app_and_static_mounts(tmp_path):
    result = _scan(tmp_path, '''import fastapi as fa
from fastapi import APIRouter as Router
selected: fa.FastAPI = fa.FastAPI(title="demo")
other = fa.FastAPI()
r = Router(prefix="/team")
@r.api_route(path="/items", methods=["post", "GET"])
def list_items(): pass
@other.get("/ignored")
def other_handler(): pass
selected.include_router(router=r, prefix="/a")
selected.include_router(r, prefix="/b")
''', app="selected")
    assert result["status"] == "partial"
    assert result["reasons"] == ["unsupported_decorator"]
    assert result["entries"] == [
        dict(function="api.list_items", line=7, route=prefix + "/team/items", verb=verb)
        for verb in ["GET", "POST"] for prefix in ["/a", "/b"]
    ]


def test_no_execution_or_import_and_only_explicit_source(tmp_path):
    marker = tmp_path / "executed"
    dangerous = f"open({str(marker)!r}, 'w').close()\n"
    (tmp_path / "other.py").write_text(dangerous + APP + ROUTE, encoding="utf-8")
    result = _scan(tmp_path, APP + ROUTE + dangerous)
    assert not marker.exists()
    assert [row["function"] for row in result["entries"]] == ["api.status"]
    assert result["status"] == "partial"


@pytest.mark.parametrize("text", [
    "app = FastAPI()\n" + ROUTE,
    "from unrelated import FastAPI\napp = FastAPI()\n" + ROUTE,
    "from .fastapi import FastAPI\napp = FastAPI()\n" + ROUTE,
    "from fastapi import FastAPI\nFastAPI = other\napp = FastAPI()\n" + ROUTE,
    "import fastapi as f\nf.FastAPI = other\napp = f.FastAPI()\n" + ROUTE,
    APP + "from other import *\n" + ROUTE,
    APP + ROUTE + "if flag: app = other\n",
    APP + ROUTE + "del app\n",
    APP + ROUTE + "def update():\n global app\n app = other\n",
    APP + ROUTE + "status, x = values\n",
    APP + ROUTE + "def status(): pass\n",
    APP + "r = APIRouter()\nr = other\n@r.get('/x')\ndef h(): pass\napp.include_router(r)\n",
    APP + "@foreign.get('/x')\ndef h(): pass\n",
    APP + "@app.get('/x')\ndef a(): pass\n@app.get('/x')\ndef b(): pass\n",
    APP + "if enabled:\n @app.get('/x')\n def nested(): pass\n",
    APP + "def register():\n @app.get('/x')\n def nested(): pass\n",
    APP + "@app.get(**options)\ndef h(): pass\n",
    APP + "@app.get(f'/{value}')\ndef h(): pass\n",
    APP + "@app.api_route('/x', methods=verbs)\ndef h(): pass\n",
    APP + "r = APIRouter(prefix=prefix)\n@r.get('/x')\ndef h(): pass\napp.include_router(r)\n",
    APP + "r = APIRouter()\n@r.get('/x')\ndef h(): pass\napp.include_router(r, prefix=prefix)\n",
    APP + "r = APIRouter()\n@r.get('/x')\ndef h(): pass\napp.include_router(factory())\n",
    APP + "r = APIRouter()\n@r.get('/x')\ndef h(): pass\nother.include_router(r)\n",
])
def test_unverified_candidates_are_not_selected(tmp_path, text):
    result = _scan(tmp_path, text)
    assert result["status"] == "unknown" and not result["entries"]
    assert result["reasons"] and result["limitations"]


def test_router_snapshot_and_dynamic_gaps_do_not_erase_valid_candidates(tmp_path):
    result = _scan(tmp_path, APP + """r = APIRouter()
@r.get("/early")
def early(): pass
app.include_router(r)
@r.get("/late")
def late(): pass
@app.get(path)
async def dynamic(): pass
""")
    assert result["entries"] == [dict(function="api.early", line=5, route="/early", verb="GET")]
    assert result["status"] == "partial"
    assert result["reasons"] == ["router_not_registered", "unsupported_route"]


@pytest.mark.parametrize("raw", [
    b"invalid syntax!",
    b"# coding: latin-1\n" + (APP + ROUTE).encode(),
    b"\xff",
    (APP + ROUTE).encode() + b"#" * (256 * 1024),
    (APP + ROUTE + "x=1\n" * 5500).encode(),
    (APP + "r=APIRouter()\n@r.get('/x')\ndef h(): pass\n" + "app.include_router(r)\n" * 513).encode(),
])
def test_bounded_input_returns_fixed_json(tmp_path, capsys, raw):
    (tmp_path / "api.py").write_bytes(raw)
    assert fastapi_entries.main([str(tmp_path), "--source", "api.py", "--app", "app"]) == 3
    output = capsys.readouterr()
    assert not output.err and str(tmp_path) not in output.out
    result = json.loads(output.out)
    assert not result["entries"] and result["reasons"] == ["invalid_or_limited_input"]


def test_root_boundary_and_qualified_names(tmp_path):
    project = tmp_path / "service"
    project.mkdir()
    (project / "__init__.py").write_bytes(b"")
    result = _scan(project, APP + ROUTE)
    assert result["entries"][0]["function"] == "service.api.status"
    for source in ("../service/api.py", str(project / "api.py"), "missing.py", "api.txt"):
        assert not fastapi_entries.discover(project, source, "app")["entries"]
    assert not fastapi_entries.discover(project, "api.py", "other")["entries"]


def test_reject_linked_source(tmp_path):
    _scan(tmp_path, APP + ROUTE)
    try:
        (tmp_path / "link.py").hardlink_to(tmp_path / "api.py")
    except OSError:
        pytest.skip("Filesystem hard link support required")
    assert not fastapi_entries.discover(tmp_path, "link.py", "app")["entries"]


def test_wrapper_can_replace_handler_but_stacked_routes_are_supported(tmp_path):
    result = _scan(tmp_path, APP + """@app.get("/unknown")
@wrapper
def wrapped(): pass
@app.get("/known")
@app.post("/known")
def known(): pass
""")
    assert result["reasons"] == ["unsupported_decorator"]
    assert result["entries"] == [
        dict(function="api.known", line=8, route="/known", verb=verb) for verb in ["GET", "POST"]
    ]


@pytest.mark.parametrize("flag", ["--app", "--source"])
def test_require_one_selection(tmp_path, flag):
    with pytest.raises(SystemExit) as exc:
        fastapi_entries.main([str(tmp_path), "--source", "api.py", "--app", "app", flag, "other"])
    assert exc.value.code == 2


REVIEW_APP = APP + """from helper import parse
router = APIRouter()
@router.post("/{key}")
async def submit(key): parse(key)
app.include_router(router, prefix="/items")
""" + ROUTE


def _review_cli(root, capsys, handler="api.submit", target="helper.parse", expected=3):
    args = [str(root), "--source", "api.py", "--app", "app", "--handler", handler, "--target", target]
    assert fastapi_entries.main(args) == expected
    output = capsys.readouterr()
    assert not output.err and str(root) not in output.out
    review = json.loads(output.out)["path_review"]
    assert review["runtime_proven"] is False
    if expected == 3:
        assert review["status"] in {"unknown", "unsupported"}
        assert review["reasons"] and not review["path"]
    return review


def test_cli_reviews_only_one_discovered_handler_against_a_local_function(tmp_path, capsys):
    (tmp_path / "api.py").write_text(REVIEW_APP, encoding="utf-8")
    (tmp_path / "helper.py").write_text("raise RuntimeError('never import')\ndef parse(value): pass\n")
    result = _review_cli(tmp_path, capsys, expected=0)
    assert result == dict(handler="api.submit", target="helper.parse", status="path_found",
                          path=["api.submit", "helper.parse"], runtime_proven=False, reasons=[])
    peer = _review_cli(tmp_path, capsys, handler="api.status", expected=0)
    assert peer["status"] == "no_path_found" and not peer["path"] and not peer["reasons"]


@pytest.mark.parametrize("handler,target,reason", [
    ("api.spare", "helper.parse", "handler_not_discovered"),
    ("api.status", "helper.missing", "target_not_found"),
    ("api.status", "helper.data", "target_unsupported"),
    ("api.status", "api.status", "invalid_selection"),
    ("api.status", "../helper.parse", "invalid_selection"),
])
def test_review_requires_discovery_and_a_supported_target(tmp_path, capsys, handler, target, reason):
    (tmp_path / "api.py").write_text(REVIEW_APP + "def spare(): pass\n")
    (tmp_path / "helper.py").write_text("data = 42\ndef parse(value): pass\n")
    review = _review_cli(tmp_path, capsys, handler, target)
    assert review["status"] == "unsupported" and review["reasons"] == [reason]


@pytest.mark.parametrize("body,reason", [
    ("getattr(obj, key)()", "dynamic_dispatch"),
    ("register(parse)", "speculative_path_only"),
])
def test_uncertain_calls_do_not_become_a_positive_or_negative_path(tmp_path, capsys, body, reason):
    (tmp_path / "api.py").write_text(REVIEW_APP.replace("parse(key)", body))
    (tmp_path / "helper.py").write_text("def parse(value): pass\n")
    review = _review_cli(tmp_path, capsys)
    assert review["status"] == "unknown" and reason in review["reasons"]


@pytest.mark.parametrize("name,reason", [("api", "entrypoint_ambiguous"), ("helper", "ambiguous_target")])
def test_duplicate_module_refuses_a_matching_name_and_line(tmp_path, capsys, name, reason):
    (tmp_path / "api.py").write_text(REVIEW_APP)
    (tmp_path / "helper.py").write_text("def parse(value): pass\n")
    (tmp_path / "src").mkdir()
    file = name + ".py"
    (tmp_path / "src" / file).write_bytes((tmp_path / file).read_bytes())
    review = _review_cli(tmp_path, capsys)
    assert review["status"] == "unknown" and review["reasons"] == [reason]


@pytest.mark.parametrize("change", ["line", "file", "content"])
def test_verify_selected_identity_before_exposing_a_path(tmp_path, capsys, monkeypatch, change):
    (tmp_path / "api.py").write_text(REVIEW_APP)
    (tmp_path / "helper.py").write_text("def parse(value): pass\n")
    capture = fastapi_entries._capture

    def change_file(root, exclude):
        (root / "api.py").write_text(REVIEW_APP.replace("parse(key)", "parse(1)"))
        return capture(root, exclude)

    def wrong_symbol(*args, **kwargs):
        graph = build_python_graph(*args, **kwargs)
        graph.symbols["api.submit"][change] = 100 if change == "line" else str(tmp_path / "other.py")
        return graph

    if change == "content":
        monkeypatch.setattr(fastapi_entries, "_capture", change_file)
    else:
        monkeypatch.setattr(fastapi_entries, "build_python_graph", wrong_symbol)
    assert _review_cli(tmp_path, capsys)["reasons"] == ["source_mismatch"]


def test_default_discovery_does_not_read_graph_sources(tmp_path, capsys):
    (tmp_path / "api.py").write_text(REVIEW_APP)
    (tmp_path / "helper.py").write_bytes(b"#" * (2 * 1024 * 1024 + 1))
    assert fastapi_entries.main([str(tmp_path), "--source", "api.py", "--app", "app"]) == 0
    assert "path_review" not in json.loads(capsys.readouterr().out)
    assert _review_cli(tmp_path, capsys)["reasons"] == ["graph_input_unavailable"]


@pytest.mark.parametrize("args", [
    ["--target", "helper.parse"],
    ["--handler", "api.status"],
    ["--handler", "api.status", "--target", "helper.parse", "--handler", "api.submit"],
    ["--target", "helper.parse", "--handler", "api.status", "--target", "helper.other"],
])
def test_cli_needs_exactly_one_pair_for_review(tmp_path, args):
    with pytest.raises(SystemExit) as exc:
        fastapi_entries.main([str(tmp_path), "--source", "api.py", "--app", "app", *args])
    assert exc.value.code == 2


@pytest.mark.parametrize("source,reason", [
    ("# coding: hex\ndef parse(value): pass\n", "graph_input_unavailable"),
    ("def parse(:\n", "parse_error"),
])
def test_unreadable_helper_cannot_support_a_negative_conclusion(tmp_path, capsys, source, reason):
    (tmp_path / "api.py").write_text(REVIEW_APP)
    (tmp_path / "helper.py").write_text(source)
    review = _review_cli(tmp_path, capsys)
    assert review["status"] == "unknown" and review["reasons"] == [reason]


@pytest.mark.parametrize("rebind_between", [True, False])
def test_rebound_handler_still_conflicts_with_another_registration(tmp_path, capsys, rebind_between):
    first = '@app.get("/items")\ndef first(): pass\n'
    submit = '@app.get("/items")\ndef submit(): parse()\n'
    rebind = "first = lambda: None\n"
    unique = '@app.post("/items")\nasync def create(): parse()\n'
    registrations = first + (rebind + submit if rebind_between else submit + rebind)
    (tmp_path / "helper.py").write_text("def parse(): pass\n")
    result = _scan(tmp_path, APP + "from helper import parse\n" + registrations + unique)

    rejected = _review_cli(tmp_path, capsys)
    assert rejected["reasons"] == ["handler_not_discovered"]
    assert result["reasons"] == ["ambiguous_handler", "ambiguous_route"]
    assert [(e["verb"], e["function"]) for e in result["entries"]] == [("POST", "api.create")]
    accepted = _review_cli(tmp_path, capsys, handler="api.create", expected=0)
    assert accepted["path"] == ["api.create", "helper.parse"]


@pytest.mark.parametrize("mounted", [True, False])
def test_rebound_router_handler_counts_only_when_mounted(tmp_path, mounted):
    source = APP + """router = APIRouter()
@router.get("/items")
def first(): pass
first = lambda: None
@app.get("/v1/items")
def submit(): pass
"""
    if mounted:
        source += 'app.include_router(router, prefix="/v1")\n'
    result = _scan(tmp_path, source)
    assert ("ambiguous_route" in result["reasons"]) == mounted
    assert [entry["function"] for entry in result["entries"]] == ([] if mounted else ["api.submit"])
