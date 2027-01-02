import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_python_review import _args, project


@pytest.mark.parametrize("case", ["match", "alias", "wrong", "ambiguous"])
def test_django_ci(project, case, monkeypatch):
    (project / "web.py").write_text("""from django.urls import path
from app import main
def show(request):
    return main()
urlpatterns = [path('private', show)]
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
    assert "django_entries" not in read(before / "summary.json")["projects"][0]
    assert ci.main(_args(project, after, threshold="high") + ["--django-entries", "web.py"]) == 1
    assert (after / "findings.json").read_bytes() == (before / "findings.json").read_bytes()
    item = read(after / "summary.json")["projects"][0]["django_entries"]
    if case == "match":
        assert item["status"] == "conditional", item
        assert item["entries"][0]["review"]["path"] == ["web.show", "app.main"]
        assert item["finding_fingerprint"] == read(after / "findings.json")[0]["fingerprint"]
        assert item["component_ref"] == "python:inner@1.0.0" and item["target"] == "inner.core.run"
    else:
        assert not item["entries"] and "target" not in item


def _class_scan(project, *, output="report", page=None, advisory="TEST-1", urls=None):
    from tests.test_django_review import _URLS, _PAGE

    (project / "urls.py").write_bytes((_URLS if urls is None else urls).encode())
    (project / "views.py").write_bytes((_PAGE if page is None else page).encode())
    root = project.parent
    catalog = read(root / "catalog.json")
    catalog["targets"][0]["advisory"] = advisory
    write(root / "catalog.json", catalog)
    out = root / output
    assert ci.main(_args(project, out, threshold="high") + ["--django-entries", "urls.py"]) == 1
    return out, read(out / "summary.json")["projects"][0]["django_entries"]


def test_method_witness(project):
    out, web = _class_scan(project)
    assert web["status"] == "conditional" and web["excluded"] == 1
    get, = web["entries"]
    assert get["review"]["path"] == ["views.Page.get", "views.helper", "app.main"]
    assert web["target"] == "inner.core.run" and web["finding_fingerprint"] == read(out / "findings.json")[0]["fingerprint"]


@pytest.mark.parametrize("advisory", ["TEST-1", "CVE-2099-1111"])
def test_direct_method_installation(project, advisory):
    (project / "app.py").write_bytes("from inner.core import run\n\ndef main():\n    return run(1)\n".encode())
    out, web = _class_scan(project, advisory=advisory)
    assert web["is_reachable"] is None and not web["runtime_proven"] and not web["registration_proven"]
    if advisory != "TEST-1":
        assert web["status"] == "unknown" and not web["entries"]
        return
    row, = read(out / "findings.json")
    witness, = row["reviewed_static_evidence"]["witnesses"]
    step, = witness["steps"]
    assert step["target"]["symbol"] == web["target"] == "inner.core.run"
    assert web["advisory"] == advisory and web["excluded"] == 1
    assert web["component_ref"] == witness["component_ref"] == "python:inner@1.0.0"
    assert web["wheel_sha256"] == witness["wheel_sha256"]


@pytest.mark.parametrize("kind", ["direct", "transitive"])
def test_method_corpus(project, kind):
    from pathlib import Path

    corpus = read(Path(__file__).parent / "python_web_entry_corpus/cases.json")
    case, = [c for c in corpus["cases"] if c["id"] == "django-method-" + kind]
    (project / "app.py").write_bytes(case["entry_source"].encode())
    out, web = _class_scan(project, page=case["files"]["views.py"], urls=case["files"]["urls.py"])
    assert web["entries"][0]["function"] == "views.Page.get"
    witness, = read(out / "findings.json")[0]["reviewed_static_evidence"]["witnesses"]
    assert [s["target"]["symbol"] for s in witness["steps"]] == case["wheel_path"]


@pytest.mark.parametrize("case", ["qualified", "urlconf", "mixed", "base", "base_alias", "control", "lookup",
                                  "Page.mro()[1]", "type.mro(Page)[1]", "getattr(Page, '__base__')",
                                  "getattr(Page, 'mro')()[1]", "getattr(*(Page, '__base__'))"])
def test_dispatch_binding(project, case):
    from tests.test_django_review import _URLS, _PAGE

    urls, page = _URLS, _PAGE
    if case == "qualified":
        page = page.replace("from django.views import View", "import django.views as dv").replace(
            "Page(View)", "Page(dv.View)") + "dv.View.dispatch = other\n"
    if case == "urlconf":
        urls += "from django.views import View\nView.dispatch = other\n"
    if case == "base":
        urls += "Page.__base__.dispatch = lambda *a, **k: None\n"
    if case == "lookup":
        urls += "lookup = getattr\nlookup(Page, '__base__').dispatch = lambda *a, **k: None\n"
    if case == "base_alias":
        urls += "base = Page.__base__\nsetattr(base, 'dispatch', other)\n"
    if case.endswith("]") or case.startswith("getattr"):
        urls += f"{case}.dispatch = lambda *a, **k: None\n"
    if case == "mixed":
        page = page.replace("def post(self, request)", "async def post(self)")
    _, result = _class_scan(project, page=page, urls=urls)
    if case == "control":
        assert result["entries"][0]["function"] == "views.Page.get"
    else:
        assert result["status"] == "unknown" and not result["entries"] and "target" not in result
