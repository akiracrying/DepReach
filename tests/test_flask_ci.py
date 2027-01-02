import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_python_review import _args, project


@pytest.mark.parametrize("case", ["match", "alias", "wrong", "ambiguous"])
def test_flask_ci(project, case, monkeypatch):
    (project / "web.py").write_text("""from flask import Flask
from app import main
app = Flask(__name__)
@app.route('/private')
def show():
    return main()
""")
    base = project.parent
    catalog = read(base / "catalog.json")
    if case != "alias":
        catalog["targets"][0]["advisory"] = "TEST-1"
    if case == "ambiguous":
        catalog["targets"].append(dict(catalog["targets"][0], qualified_name="inner.core.other", line=2))
    write(base / "catalog.json", catalog)
    if case == "wrong":
        from scripts import flask_review
        original = flask_review.ci_evidence

        def mismatch(path, summary, rows, *args):
            return original(path, summary, [dict(rows[0], component_refs=["python:inner@2"])], *args)

        monkeypatch.setattr(flask_review, "ci_evidence", mismatch)
    before, after = base / "before", base / "after"
    assert ci.main(_args(project, before, threshold="high")) == 1
    assert "flask_entries" not in read(before / "summary.json")["projects"][0]
    assert ci.main(_args(project, after, threshold="high") + ["--flask-entries", "web.py", "app"]) == 1
    assert (after / "findings.json").read_bytes() == (before / "findings.json").read_bytes()
    item = read(after / "summary.json")["projects"][0]["flask_entries"]
    if case == "match":
        assert item["status"] == "conditional", item
        assert item["entries"][0]["review"]["path"] == ["web.show", "app.main"]
        assert item["finding_fingerprint"] == read(after / "findings.json")[0]["fingerprint"]
        assert item["component_ref"] == "python:inner@1.0.0" and item["target"] == "inner.core.run"
    else:
        assert not item["entries"] and "target" not in item


_WEB = """from flask import Flask
from views import bp
def create_app():
    app = Flask(__name__)
    app.register_blueprint(bp)
    return app
"""
_VIEWS = """from flask import Blueprint
from app import main
bp = Blueprint("views", __name__)
@bp.get("/")
def show():
    return main()
"""


def _factory_ci(project, web=_WEB, views=_VIEWS):
    (project / "web.py").write_bytes(web.encode())
    (project / "views.py").write_bytes(views.encode())
    path = project.parent / "catalog.json"
    catalog = read(path)
    catalog["targets"][0]["advisory"] = "TEST-1"
    write(path, catalog)
    out = project.parent / "factory"
    args = _args(project, out, threshold="high") + ["--flask-entries", "web.py", "create_app"]
    assert ci.main(args) == 1
    return read(out / "summary.json")["projects"][0]["flask_entries"], read(out / "findings.json")[0]


@pytest.mark.parametrize("connected", [True, False])
def test_factory_wheel_join(project, connected):
    item, row = _factory_ci(project, views=_VIEWS if connected else _VIEWS.replace("return main()", "return 0"))
    witness, = row["reviewed_static_evidence"]["witnesses"]
    assert [step["target"]["symbol"] for step in witness["steps"]] == ["outer.api.forward", "inner.core.run"]
    assert row["reachability"]["is_reachable"] is None
    if not connected:
        assert not item["entries"] and "target" not in item
        assert item["reasons"] == ["no_static_handler_path"]
        return
    assert item["status"] == "conditional" and not item["runtime_proven"]
    assert item["entries"][0]["review"]["path"] == ["views.show", "app.main"]
    assert item["component_ref"] == witness["component_ref"] == "python:inner@1.0.0"
    assert item["wheel_sha256"] == witness["wheel_sha256"]
    assert item["finding_fingerprint"] == row["fingerprint"]


@pytest.mark.parametrize("old,new,gap", [
    ("Flask(__name__)", "make()", "unresolved_construction"),
    ("register_blueprint(bp)", "register_blueprint(resolve())", "unsupported_blueprint"),
])
def test_factory_gaps(project, old, new, gap):
    item, row = _factory_ci(project, web=_WEB.replace(old, new))
    assert item["status"] == "unknown" and gap in item["reasons"]
    assert item["is_reachable"] is None and not item["entries"] and "target" not in item
    assert row["reviewed_static_evidence"]["status"] == "reviewed_static_path"


def test_corpus_separate_installations(project):
    from pathlib import Path

    corpus = read(Path(__file__).parent / "python_web_entry_corpus/cases.json")
    case, = [c for c in corpus["cases"] if c["id"] == "flask-factory"]
    root = project.parent
    services = root / "services"
    services.mkdir()
    for name in ("billing", "other"):
        service = services / name
        service.mkdir()
        (service / "requirements.txt").write_bytes((project / "requirements.txt").read_bytes())
        for file, body in case["files"].items():
            if name == "other" and file == "app.py":
                body = case["other_entry"]
            (service / file).write_bytes(body.encode())
    catalog = read(root / "catalog.json")
    catalog["targets"][0]["advisory"] = "TEST-1"
    write(root / "catalog.json", catalog)
    out = root / "pair"
    assert ci.main(_args(services, out, threshold="high") + ["--flask-entries", "web.py", "create_app"]) == 1
    billing, other = read(out / "summary.json")["projects"]
    assert billing["manifest"] == "billing/requirements.txt" and other["manifest"] == "other/requirements.txt"
    row, copy = read(out / "findings.json")
    assert row["purl"] == copy["purl"] == "pkg:pypi/inner@1.0.0"
    assert row["fingerprint"] != copy["fingerprint"]
    assert billing["flask_entries"]["finding_fingerprint"] == row["fingerprint"]
    witness, = row["reviewed_static_evidence"]["witnesses"]
    assert [step["target"]["symbol"] for step in witness["steps"]] == case["wheel_path"]
    assert not other["flask_entries"]["entries"] and "target" not in other["flask_entries"]
    assert not copy["reviewed_static_evidence"]["witnesses"]


@pytest.mark.parametrize("mutation", [
    "alias = bp\nalias.get = inert", "setattr(bp, 'get', inert)", "class Patch:\n    bp.get = inert",
])
def test_mutated_factory_blueprint(project, mutation):
    views = _VIEWS.replace("@bp.get", mutation + "\n@bp.get")
    item, row = _factory_ci(project, views=views)
    assert item["status"] == "unknown" and not item["entries"] and "target" not in item
    assert row["reviewed_static_evidence"]["status"] == "reviewed_static_path"
