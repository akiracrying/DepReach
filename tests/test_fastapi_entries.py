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


INJECTED = APP + """from fastapi import Depends as D
import fastapi as fa
from typing import Annotated as A
def nested(): pass
def token(value=D(nested)): pass
async def session(): pass
def check(): pass
@app.get("/items", dependencies=[fa.Depends(check)])
async def items(user: A[str, D(token)], *, db=fa.Depends(dependency=session)): pass
@app.post("/items")
def create(db=D(session)): pass
""" + ROUTE


def _injection_cli(root, capsys, handler="api.items", expected=3):
    args = [str(root), "--source", "api.py", "--app", "app", "--handler", handler, "--depends"]
    assert fastapi_entries.main(args) == expected
    output = capsys.readouterr()
    assert not output.err and str(root) not in output.out
    report = json.loads(output.out)
    assert "path_review" not in report
    review = report.pop("injection_review")
    assert report == fastapi_entries.discover(root, "api.py", "app")
    assert review["runtime_proven"] is False and review["handler"] == handler
    return review


def test_injection_review_stops_at_immediate_providers(tmp_path, capsys):
    _scan(tmp_path, INJECTED + "raise AssertionError('never import')\n")
    review = _injection_cli(tmp_path, capsys, expected=0)
    assert review["status"] == "providers_found" and not review["reasons"]
    assert review["providers"] == [
        dict(function="api.token", line=7, depends_line=11, origin="annotation", parameter="user"),
        dict(function="api.session", line=8, depends_line=11, origin="parameter", parameter="db"),
        dict(function="api.check", line=9, depends_line=10, origin="decorator", parameter=None),
    ]
    sync = _injection_cli(tmp_path, capsys, "api.create", expected=0)
    assert sync["providers"] == [dict(function="api.session", line=8, depends_line=13, origin="parameter", parameter="db")]
    peer = _injection_cli(tmp_path, capsys, "api.status", expected=0)
    assert peer["status"] == "none_found" and not peer["providers"]
    assert _review_cli(tmp_path, capsys, "api.create", "api.session", expected=0)["status"] == "no_path_found"
    assert _injection_cli(tmp_path, capsys, "api.token")["status"] == "unsupported"


@pytest.mark.parametrize("imports,expression,extra,reason", [
    ("from foreign import Depends", "Depends(token)", "", "unverified_depends"),
    ("import foreign as f", "f.Depends(token)", "", "unverified_depends"),
    ("from fastapi import Depends as D", "D(token)", "D = other", "unverified_depends"),
    ("from fastapi import Depends", "Depends(token)", "token = other", "ambiguous_provider"),
    ("from fastapi import Depends", "Depends(factory())", "", "dynamic_provider"),
    ("from fastapi import Depends", "Depends(token, use_cache=flag)", "", "dynamic_provider"),
    ("from fastapi import Depends as D\nfrom other import f as D", "D(token)", "", "unverified_depends"),
    ("from fastapi import Depends", "Depends(**options)", "", "dynamic_provider"),
    ("from fastapi import Depends", "Depends(late)", "def late(): pass", "unsupported_provider"),
    ("from fastapi import Depends", "Depends(external)", "from other import external", "unsupported_provider"),
])
def test_unverified_injections_stay_unknown(tmp_path, capsys, imports, expression, extra, reason):
    _scan(tmp_path, APP + f"""{imports}
def token(): pass
@app.get("/items")
def items(user={expression}): pass
{extra}
""")
    review = _injection_cli(tmp_path, capsys)
    assert review["status"] == "unknown" and not review["providers"]
    assert reason in review["reasons"]


@pytest.mark.parametrize("field", ["file", "line"])
def test_provider_requires_matching_identity_and_retains_independent_evidence(tmp_path, capsys, monkeypatch, field):
    _scan(tmp_path, INJECTED)

    def wrong_provider(*args, **kwargs):
        graph = build_python_graph(*args, **kwargs)
        graph.symbols["api.token"][field] = 60 if field == "line" else str(tmp_path / "other.py")
        return graph

    monkeypatch.setattr(fastapi_entries, "build_python_graph", wrong_provider)
    review = _injection_cli(tmp_path, capsys)
    assert review["status"] == "partial" and review["reasons"] == ["provider_source_mismatch"]
    assert [row["function"] for row in review["providers"]] == ["api.session", "api.check"]


@pytest.mark.parametrize("flags", [[], ["--handler", "api.items", "--target", "api.token"],
                                   ["--handler", "api.items", "--depends"]])
def test_depends_requires_one_handler_and_no_target(tmp_path, flags):
    with pytest.raises(SystemExit) as exc:
        fastapi_entries.main([str(tmp_path), "--source", "api.py", "--app", "app", "--depends", *flags])
    assert exc.value.code == 2


@pytest.mark.parametrize("collision", [True, False])
def test_route_dependencies_are_never_combined_across_registrations(tmp_path, capsys, collision):
    other = "/items" if collision else "/other"
    _scan(tmp_path, APP + f"""from fastapi import Depends
def restricted(): pass
def current(): pass
@app.get("/items", dependencies=[Depends(restricted)])
@app.post("{other}")
def items(user=Depends(current, use_cache=False)): pass
""")
    review = _injection_cli(tmp_path, capsys)
    assert review["status"] == "partial" and review["reasons"] == ["ambiguous_registration"]
    assert [row["function"] for row in review["providers"]] == ["api.current"]


def test_conflicting_depends_for_one_parameter_are_ambiguous(tmp_path, capsys):
    _scan(tmp_path, APP + """from fastapi import Depends
from typing import Annotated
def current(): pass
def other(): pass
@app.get("/items")
def items(user: Annotated[str, Depends(current)] = Depends(other)): pass
""")
    review = _injection_cli(tmp_path, capsys)
    assert review["reasons"] == ["ambiguous_parameter"] and not review["providers"]


def test_dependencies_are_bounded_and_duplicate_modules_refused(tmp_path, capsys):
    source = APP + """from fastapi import Depends
def current(): pass
@app.get("/items", dependencies=[""" + "Depends(current)," * 129 + "])\ndef items(): pass\n"
    _scan(tmp_path, source)
    review = _injection_cli(tmp_path, capsys)
    assert review["reasons"] == ["dependency_limit"] and len(review["providers"]) == 128
    (tmp_path / "src").mkdir()
    (tmp_path / "src/api.py").write_text(source)
    duplicate = _injection_cli(tmp_path, capsys)
    assert duplicate["reasons"] == ["entrypoint_ambiguous"] and not duplicate["providers"]


@pytest.mark.parametrize("writer,change,reader,parameter,reason", [
    ("import fastapi", "fastapi.Depends = lambda fn: None", "from fastapi import Depends",
     "key=Depends(token)", "modified_depends"),
    ("import fastapi as a", "del a.Depends", "import fastapi as b",
     "key=b.Depends(token)", "modified_depends"),
    ("import fastapi as a\nb = a", "b.Depends = other", "from fastapi import Depends as D",
     "key=D(token)", "modified_depends"),
    ("import typing as t", "t.Annotated = other", "from typing import Annotated\nfrom fastapi import Depends",
     "key: Annotated[str, Depends(token)]", "modified_annotated"),
    ("import typing_extensions as t", "setattr(t, 'Annotated', other)",
     "import typing_extensions as u\nfrom fastapi import Depends", "key: u.Annotated[str, Depends(token)]",
     "modified_annotated"),
])
def test_shared_import_mutation_invalidates_other_aliases(tmp_path, capsys, writer, change, reader, parameter, reason):
    source = APP + f"""{writer}
{change}
{reader}
def token(): pass
@app.get("/items")
def items({parameter}): pass
"""
    _scan(tmp_path, source)
    review = _injection_cli(tmp_path, capsys)
    assert review["status"] == "unknown" and not review["providers"]
    assert review["reasons"] == [reason]

    _scan(tmp_path, source.replace(change, ""))
    control = _injection_cli(tmp_path, capsys, expected=0)
    assert control["status"] == "providers_found" and not control["reasons"]
    assert [row["function"] for row in control["providers"]] == ["api.token"]


def test_unrelated_writes_do_not_hide_provider(tmp_path, capsys):
    _scan(tmp_path, APP + """import foreign
import fastapi as fa
foreign.Depends = other
fa.unrelated = other
from fastapi import Depends
def token(): pass
@app.get("/items")
def items(key=Depends(token)): pass
""")
    review = _injection_cli(tmp_path, capsys, expected=0)
    assert review["status"] == "providers_found" and not review["reasons"]


PROVIDER_APP = APP + """from fastapi import Depends
from helper import parse
def nested(): parse()
async def validate(value=Depends(nested)): parse()
def unrelated(): parse()
def audit(): pass
@app.post("/submit", dependencies=[Depends(audit)])
def submit(key=Depends(validate)): pass
@app.get("/other")
def other(key=Depends(unrelated)): pass
"""


def _provider_cli(root, capsys, provider="api.validate", expected=3, source=PROVIDER_APP):
    (root / "api.py").write_text(source, encoding="utf-8")
    (root / "helper.py").write_text("def parse(): pass\nraise AssertionError('never import')\n")
    args = [str(root), "--source", "api.py", "--app", "app", "--handler", "api.submit",
            "--depends", "--provider", provider, "--target", "helper.parse"]
    assert fastapi_entries.main(args) == expected
    output = capsys.readouterr()
    assert not output.err and str(root) not in output.out
    report = json.loads(output.out)
    assert "path_review" not in report
    review = report["provider_path_review"]
    assert review["runtime_proven"] is False and review["provider"] == provider
    assert "handler" not in review and review["target"] == "helper.parse"
    return report["injection_review"], review


def test_provider_path_uses_one_snapshot_and_separates_registration(tmp_path, capsys, monkeypatch):
    capture = fastapi_entries._capture
    snapshots = []

    def record(*args):
        snapshots.append(capture(*args))
        return snapshots[-1]

    monkeypatch.setattr(fastapi_entries, "_capture", record)
    injection, review = _provider_cli(tmp_path, capsys, expected=0)
    assert len(snapshots) == 1
    assert injection["handler"] == "api.submit" and injection["status"] == "providers_found"
    assert injection["providers"][0] == dict(function="api.validate", line=6, depends_line=10,
                                             origin="parameter", parameter="key")
    assert review["status"] == "path_found" and review["path"] == ["api.validate", "helper.parse"]
    _, audit = _provider_cli(tmp_path, capsys, "api.audit", expected=0)
    assert audit["status"] == "no_path_found" and not audit["path"]


@pytest.mark.parametrize("provider", ["api.unrelated", "api.nested", "api.missing"])
def test_provider_path_requires_immediate_registration_on_this_handler(tmp_path, capsys, provider):
    _, review = _provider_cli(tmp_path, capsys, provider)
    assert review["status"] == "unsupported" and review["reasons"] == ["provider_not_registered"]
    assert not review["path"]


@pytest.mark.parametrize("field", ["file", "line"])
def test_provider_path_refuses_changed_identity(tmp_path, capsys, monkeypatch, field):
    def changed(*args, **kwargs):
        graph = build_python_graph(*args, **kwargs)
        graph.symbols["api.validate"][field] = 60 if field == "line" else str(tmp_path / "other.py")
        return graph

    monkeypatch.setattr(fastapi_entries, "build_python_graph", changed)
    injection, review = _provider_cli(tmp_path, capsys)
    assert injection["status"] == "partial" and review["reasons"] == ["provider_source_mismatch"]
    assert review["status"] == "unknown" and not review["path"]


@pytest.mark.parametrize("change,reason", [
    ("def validate(): pass\n", "ambiguous_provider"),
    ("", "speculative_path_only"),
])
def test_provider_path_refuses_ambiguous_or_speculative_evidence(tmp_path, capsys, change, reason):
    source = PROVIDER_APP + change if change else PROVIDER_APP.replace(")): parse()", ")): register(parse)")
    _, review = _provider_cli(tmp_path, capsys, source=source)
    assert review["status"] == "unknown" and reason in review["reasons"] and not review["path"]


@pytest.mark.parametrize("flags", [
    "--depends --provider api.validate",
    "--provider api.validate --target helper.parse",
    "--depends --provider api.validate --provider api.audit --target helper.parse",
    "--depends --provider api.validate --target helper.parse --target api.audit",
])
def test_provider_path_requires_exactly_one_selection(tmp_path, flags):
    with pytest.raises(SystemExit) as exc:
        fastapi_entries.main([str(tmp_path), "--source", "api.py", "--app", "app",
                              "--handler", "api.submit", *flags.split()])
    assert exc.value.code == 2


def _all_cli(root, capsys, source=REVIEW_APP, target="helper.parse", expected=3):
    (root / "api.py").write_text(source, encoding="utf-8")
    (root / "helper.py").write_text("raise AssertionError('never import')\ndef parse(value): pass\n")
    args = [str(root), "--source", "api.py", "--app", "app", "--all-handlers", "--target", target]
    assert fastapi_entries.main(args) == expected
    output = capsys.readouterr()
    assert not output.err and str(root) not in output.out
    report = json.loads(output.out)
    rows = report.pop("handler_reviews")
    assert report == fastapi_entries.discover(root, "api.py", "app")
    assert all(row["runtime_proven"] is False and row["target"] == target for row in rows)
    return report, rows


def test_all_handlers_share_graph_and_group_routes(tmp_path, capsys, monkeypatch):
    from unittest.mock import Mock

    for name in ("_capture", "build_python_graph", "select_entrypoints"):
        monkeypatch.setattr(fastapi_entries, name, Mock(wraps=getattr(fastapi_entries, name)))
    source = REVIEW_APP.replace("@router.post", '@app.get("/alternate")\n@router.post')
    _, rows = _all_cli(tmp_path, capsys, source, expected=0)
    fastapi_entries._capture.assert_called_once()
    fastapi_entries.build_python_graph.assert_called_once()
    selections = fastapi_entries.select_entrypoints.call_args_list
    assert [call.args[1] for call in selections] == [["api.status"], ["api.submit"]]
    assert selections[0].args[0] is selections[1].args[0]
    status, submit = rows
    assert status["handler"] == "api.status" and status["status"] == "no_path_found" and not status["path"]
    assert submit["handler"] == "api.submit" and submit["status"] == "path_found"
    assert submit["path"] == ["api.submit", "helper.parse"]
    assert submit["routes"] == [dict(verb="GET", route="/alternate", line=7),
                                dict(verb="POST", route="/items/{key}", line=7)]


def test_all_handlers_preserve_ambiguous_route_gap(tmp_path, capsys):
    source = REVIEW_APP + '@app.get("/status")\ndef other(): pass\n'
    report, rows = _all_cli(tmp_path, capsys, source)
    assert report["status"] == "partial" and report["reasons"] == ["ambiguous_route"]
    assert [row["handler"] for row in rows] == ["api.submit"]
    assert rows[0]["status"] == "path_found"
    report, rows = _all_cli(tmp_path, capsys, APP)
    assert report["status"] == "unknown" and not rows


@pytest.mark.parametrize("failure", ["source_mismatch", "graph_input_unavailable"])
def test_all_handlers_never_retry_failed_snapshot(tmp_path, capsys, monkeypatch, failure):
    capture = fastapi_entries._capture
    calls = []

    def changed(*args):
        calls.append(True)
        if failure == "graph_input_unavailable":
            raise OSError
        (tmp_path / "api.py").write_text(REVIEW_APP + "# changed\n")
        return capture(*args)

    monkeypatch.setattr(fastapi_entries, "_capture", changed)
    _, rows = _all_cli(tmp_path, capsys)
    assert len(calls) == 1 and len(rows) == 2
    assert all(row["status"] == "unknown" and row["reasons"] == [failure] and not row["path"] for row in rows)


def test_all_handlers_keep_individual_gaps_and_unsupported_targets(tmp_path, capsys):
    _, rows = _all_cli(tmp_path, capsys, REVIEW_APP.replace("parse(key)", "register(parse)"))
    assert [row["status"] for row in rows] == ["no_path_found", "unknown"]
    assert "speculative_path_only" in rows[1]["reasons"] and not rows[1]["path"]
    _, rows = _all_cli(tmp_path, capsys, target="helper.absent")
    assert len(rows) == 2 and all(row["status"] == "unsupported" and not row["path"] for row in rows)


def test_all_handlers_do_not_follow_injections(tmp_path, capsys):
    _, rows = _all_cli(tmp_path, capsys, PROVIDER_APP, expected=0)
    assert len(rows) == 2 and all(row["status"] == "no_path_found" and not row["path"] for row in rows)


@pytest.mark.parametrize("flags", ["", "--target helper.parse --all-handlers", "--target a.b --target c.d",
                                   "--handler api.submit --target helper.parse", "--depends --depends --target helper.parse",
                                   "--provider api.validate --target helper.parse"])
def test_all_handlers_requires_only_one_target(tmp_path, flags):
    with pytest.raises(SystemExit) as exc:
        fastapi_entries.main([str(tmp_path), "--source", "api.py", "--app", "app", "--all-handlers",
                              *flags.split()])
    assert exc.value.code == 2
