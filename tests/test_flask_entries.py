"""Only stable Flask constructor imports can provide a route receiver."""
import hashlib

import pytest

from scripts.flask_entries import discover
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")

_APP = "from flask import Flask\napp = Flask(__name__)\n"


def _scan(root, body, prefix=_APP):
    (root / "app.py").write_bytes((prefix + body).encode())
    return discover(root, "app.py", "app")


@pytest.mark.parametrize("prefix", [_APP, "from flask import Flask as F\napp = F(__name__)\n",
                                    "import flask as f\napp = f.Flask(__name__)\n"])
def test_direct_flask_route(tmp_path, prefix):
    body = "@app.route('/private')\ndef show():\n    raise RuntimeError('never run')\n"
    report = _scan(tmp_path, body, prefix)
    row, = report["entries"]
    assert row == dict(function="app.show", source="app.py", sha256=hashlib.sha256((prefix + body).encode()).hexdigest(),
                       line=4, registration_line=3, verb="GET", is_async=False)
    assert "private" not in repr(report) and report["registration_proven"] is False


@pytest.mark.parametrize("prefix", ["from other import Flask\napp = Flask(__name__)\n",
                                    _APP + "app = fake\n", _APP + "Flask = fake\n",
                                    "import flask as f\nf.Flask = fake\napp = f.Flask(__name__)\n",
                                    _APP + "from unknown import *\n", "app = factory()\n"])
def test_rebinding_and_lookalikes(tmp_path, prefix):
    assert not _scan(tmp_path, "@app.route('/')\ndef f(): pass\n", prefix)["entries"]


def test_local_shadow_and_bounds(tmp_path):
    assert not _scan(tmp_path, "x" * 262145)["entries"]
    (tmp_path / "flask.py").write_text("raise Exception()")
    assert not _scan(tmp_path, "@app.route('/')\ndef f(): pass\n")["entries"]


@pytest.mark.parametrize("verb", ["get", "post", "put", "patch", "delete"])
def test_shortcuts_and_literal_methods_preserve_identity(tmp_path, verb):
    result = _scan(tmp_path, f"@app.{verb}('/secret')\n@app.route('/two', methods=['POST', 'put'])\n"
                   "async def page(): pass\n@app.get('/')\ndef other(): pass\n")
    assert result["status"] == "candidates"
    assert [(r["function"], r["line"], r["registration_line"], r["verb"], r["is_async"])
            for r in result["entries"]] == [
        ("app.page", 5, 3, verb.upper(), True), ("app.page", 5, 4, "POST", True),
        ("app.page", 5, 4, "PUT", True), ("app.other", 7, 6, "GET", False)]
    assert "secret" not in repr(result)


@pytest.mark.parametrize("call", ["get(PATH)", "route('/', methods=METHODS)", "get('/', methods=['POST'])",
                                  "route('/', **opts)", "route('/', methods=[verb])"])
def test_dynamic_options_leave_gaps(tmp_path, call):
    result = _scan(tmp_path, f"@app.{call}\ndef page(): pass\n@app.get('/')\ndef other(): pass\n")
    assert result["status"] == "partial" and result["reasons"] == ["unsupported_registration"]
    assert [r["function"] for r in result["entries"]] == ["app.other"]


@pytest.mark.parametrize("args", ["'/private', 'endpoint', show", "rule='/private', view_func=show",
                                  "'/private', None, show"])
def test_named_url_rule(tmp_path, args):
    result = _scan(tmp_path, f"def show(): pass\napp.add_url_rule({args}, methods=['POST'])\n")
    row, = result["entries"]
    assert row["function"] == "app.show" and row["registration_line"] == 4 and row["verb"] == "POST"
    assert "private" not in repr(result)


@pytest.mark.parametrize("body", ["app.add_url_rule('/', view_func=lookup())", "fake.add_url_rule('/', view_func=show)",
                                  "app.add_url_rule('/', view_func=show)\nshow = other",
                                  "app.add_url_rule('/', view_func=lambda: show())",
                                  "app.add_url_rule('/', view_func=show, methods=methods)"])
def test_reject_lookalikes_and_dynamic_callbacks(tmp_path, body):
    assert not _scan(tmp_path, "def show(): pass\n" + body)["entries"]


_BP = "from flask import Blueprint as BP\nbp = BP('demo', __name__)\nsite = bp\n@site.get('/hidden')\ndef show(): pass\n"


def test_blueprint_alias_and_application_link(tmp_path):
    report = _scan(tmp_path, _BP + "app.register_blueprint(bp, url_prefix='/admin')")
    row, = report["entries"]
    assert row["blueprint"] == "bp" and row["blueprint_line"] == 8
    assert row["function"] == "app.show" and "admin" not in repr(report)


@pytest.mark.parametrize("link", ["", "other.register_blueprint(bp)", "if cond: app.register_blueprint(site)",
                                  "app.register_blueprint(bp)\nbp = other", "app.register_blueprint(site, url_prefix=p)"])
def test_conditional_and_unlinked_blueprints(tmp_path, link):
    report = _scan(tmp_path, _BP + link)
    assert not report["entries"] and report["status"] == "unknown"
    if link.startswith("if"):
        assert "conditional_blueprint" in report["reasons"]


def test_registration_before_handler_is_unknown(tmp_path):
    report = _scan(tmp_path, _BP.replace("@site", "app.register_blueprint(bp)\n@site"))
    assert not report["entries"] and "late_blueprint_handler" in report["reasons"]


_IMPORT = "from views import bp as site\napp.register_blueprint(site)\n"


def test_imported_blueprint_pins_both_files(tmp_path):
    (tmp_path / "views.py").write_bytes(_BP.encode())
    report = _scan(tmp_path, _IMPORT)
    row, = report["entries"]
    assert row["function"] == "views.show" and row["blueprint_line"] == 4
    assert row["sha256"] == report["sources"]["views.py"] == hashlib.sha256(_BP.encode()).hexdigest()
    assert report["sources"]["app.py"] == hashlib.sha256((_APP + _IMPORT).encode()).hexdigest()


@pytest.mark.parametrize("case", ["cycle", "factory", "shadow", "outside", "rebound", "app"])
def test_untrusted_or_unscoped_import(tmp_path, case):
    child = {"cycle": "import app\n" + _BP, "factory": "bp = build()\n"}.get(case, _BP)
    (tmp_path / "views.py").write_bytes(child.encode())
    if case == "shadow":
        (tmp_path / "views").mkdir()
    body = {"outside": _IMPORT.replace("views", "..views"), "rebound": _IMPORT + "site = other",
            "app": _IMPORT.replace("app.", "other.")}.get(case, _IMPORT)
    assert not _scan(tmp_path, body)["entries"]


def test_importing_submodule_does_not_import_blueprint_object(tmp_path):
    (tmp_path / "views.py").write_bytes(_BP.encode())
    body = "import views.bp as site\napp.register_blueprint(site)"
    assert not _scan(tmp_path, body)["entries"]


@pytest.mark.parametrize("method", ["get", "register_blueprint"])
@pytest.mark.parametrize("mutation", ["alias = app\nalias.{0} = other", "setattr(app, '{0}', other)",
                                      "class Patch:\n    app.{0} = other", "alias = app"])
def test_receiver_writes(tmp_path, method, mutation):
    body = mutation.format(method) + "\n"
    body += ("@app.get('/')\ndef show(): pass" if method == "get"
             else _BP + "app.register_blueprint(bp)")
    report = _scan(tmp_path, body)
    assert bool(report["entries"]) == (mutation == "alias = app")


_FACTORY = """from flask import Blueprint, Flask
bp = Blueprint("views", __name__)
@bp.get("/")
def show():
    raise RuntimeError("never run")
def create_app():
    app = Flask(__name__)
    app.register_blueprint(bp)
    return app
"""


def _factory_scan(root, text):
    (root / "web.py").write_bytes(text.encode())
    return discover(root, "web.py", "create_app")


def test_factory(tmp_path):
    result = _factory_scan(tmp_path, _FACTORY)
    entry, = result["entries"]
    assert entry["function"] == "web.show" and entry["blueprint_line"] == 8
    assert not result["runtime_proven"] and not result["registration_proven"]
    assert not discover(tmp_path, "web.py", "app")["entries"]


@pytest.mark.parametrize("old,new", [
    ("return app", "return other"), ("Flask(__name__)", "make()"),
    ("register_blueprint(bp)", "register_blueprint(resolve())"),
    ("create_app()", "create_app(Flask)"), ("def create_app", "@wrapper\ndef create_app"),
    ("app.register", "if enabled: app.register"), ("app.register", "app = other\n    app.register"),
])
def test_unresolved_factory(tmp_path, old, new):
    result = _factory_scan(tmp_path, _FACTORY.replace(old, new))
    assert result["status"] == "unknown" and not result["entries"] and result["reasons"]


@pytest.mark.parametrize("late", [True, False])
def test_factory_blueprint_sources(tmp_path, late):
    child = _FACTORY.split("def create_app")[0]
    (tmp_path / "views.py").write_bytes(child.encode())
    local, body = _FACTORY.split("def create_app")
    body = "def create_app" + body.replace("    return app", "    app.register_blueprint(remote)\n    return app")
    imports, handler = local.split("@bp")
    text = "from views import bp as remote\n" + imports
    text += body + "@bp" + handler if late else "@bp" + handler + body
    report = _factory_scan(tmp_path, text)
    assert report["status"] == "candidates"
    assert report["sources"] == {"web.py": hashlib.sha256(text.encode()).hexdigest(),
                                 "views.py": hashlib.sha256(child.encode()).hexdigest()}
    assert [row["function"] for row in report["entries"]] == ["web.show", "views.show"]
    for row in report["entries"]:
        assert row["sha256"] == report["sources"][row["source"]]
        assert "app.register_blueprint" in text.splitlines()[row["blueprint_line"] - 1]
    (tmp_path / "views.py").write_bytes(b"from web import bp\n")
    assert _factory_scan(tmp_path, text)["status"] == "unknown"
