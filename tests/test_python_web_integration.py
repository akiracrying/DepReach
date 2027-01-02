"""Run both framework reviews on one authored offline wheel scan."""
import hashlib
import json

import pytest

from scripts import ci, python_web_review as web
from tests.test_ci import read, write
from tests.test_ci_python_review import _args, project

FLAGS = ["--flask-entries", "web.py", "app", "--django-entries", "urls.py"]


def _prepare(project, flask="show", django="show", verb="get"):
    catalog = project.parent / "catalog.json"
    data = read(catalog)
    data["targets"][0]["advisory"] = "TEST-1"
    write(catalog, data)
    (project / "web.py").write_text(f"""from flask import Flask
from app import main
app = Flask(__name__)
@app.{verb}('/private')
def show(): return main()
""".replace("return main()", "return callback()" if flask == "unknown" else "return main()"))
    (project / "urls.py").write_text(f"""from django.urls import path
from app import main
def show(request): return main()
urlpatterns = [path('private', {django})]
""")


def _run(project, name, extra):
    out = project.parent / name
    argv = _args(project, out, threshold="high") + extra
    assert ci.main(argv) == 1
    assert read(out / "summary.json")["exit_code"] == 1
    return out


def _pin(out):
    return hashlib.sha256((out / "summary.json").read_bytes()).hexdigest()


@pytest.mark.parametrize("flask,django,abstentions", [
    ("show", "show", 0), ("unknown", "show", 1), ("show", "factory()", 1), ("unknown", "factory()", 2),
])
def test_both(project, flask, django, abstentions):
    _prepare(project, flask, django)
    before = _run(project, "ordinary", [])
    out = _run(project, "web", FLAGS)
    assert (out / "findings.json").read_bytes() == (before / "findings.json").read_bytes()
    default = read(before / "summary.json")["projects"][0]
    assert "flask_entries" not in default and "django_entries" not in default
    report = web.summarize(out, _pin(out))
    assert len(report["items"]) == 2 - abstentions
    assert sum(g["reason"] == "unverified_join" for g in report["gaps"]) == abstentions
    assert web.coverage(report)["findings"] == int(abstentions < 2)
    for row in report["items"]:
        assert row["path"] == [row["handler"], "app.main", "outer.api.forward", "inner.core.run"]
        assert row["handler"] == {"flask": "web.show", "django": "urls.show"}[row["framework"]]
    assert "private" not in json.dumps(report)


def test_walkthrough(project, capsys):
    from scripts import django_review, flask_review

    _prepare(project)
    assert flask_review.main([str(project), "--source", "web.py", "--app", "app", "--target", "app.main"]) == 0
    assert django_review.main([str(project), "--source", "urls.py", "--target", "app.main"]) == 0
    assert capsys.readouterr().out.count("path_found") == 2
    before = _run(project, "before", FLAGS)
    _prepare(project, verb="post")
    after = _run(project, "after", FLAGS)
    fingerprint = read(after / "findings.json")[0]["fingerprint"]
    argv = [str(after), "--summary-sha256", _pin(after)]
    capsys.readouterr()
    assert web.main(argv + ["--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["items"]) == 2
    assert web.main(argv + ["--coverage"]) == 0
    assert "Distinct findings: 1" in capsys.readouterr().out
    assert web.main(argv + ["--scope", "flask", "--explain", fingerprint, "--handler", "web.show"]) == 0
    assert "web.show -> app.main -> outer.api.forward -> inner.core.run" in capsys.readouterr().out
    assert web.main(argv + ["--scope", "django", "--explain", fingerprint, "--handler", "urls.show"]) == 0
    assert "urls.show -> app.main -> outer.api.forward -> inner.core.run" in capsys.readouterr().out
    assert web.main(argv + ["--compare", str(before), _pin(before), "--json"]) == 0
    changes = json.loads(capsys.readouterr().out)["changes"]
    assert {row["framework"] for row in changes if row["registration_changed"]} == {"flask"}
    for report in (before, after):
        assert read(report / "summary.json")["exit_code"] == 1


def test_urlconf_requires_captured_source(project):
    _prepare(project)
    out = _run(project, "report", FLAGS)
    assert len(web.summarize(out, _pin(out))["items"]) == 2
    data = read(out / "summary.json")
    data["projects"][0]["django_entries"]["entries"][0]["urlconf"] = "other.py"
    write(out / "summary.json", data)
    result = web.summarize(out, _pin(out))
    assert [r["framework"] for r in result["items"]] == ["flask"]
