import pytest

from scripts import django_review
from scripts.flask_review import trace
from tests.test_django_entries import _scan
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")

_DEMO = """from django.urls import path
def view(request):
    return helper()
def helper():
    return sink()
def sink():
    pass
def uncertain(request):
    return callback()
urlpatterns = [path('private', view), path('', uncertain)]
"""


def test_separate_paths(tmp_path):
    _scan(tmp_path, _DEMO, "")
    report = django_review.review(tmp_path, "urls.py", "urls.sink")
    first, second = report["entries"]
    assert first["review"]["path"] == ["urls.view", "urls.helper", "urls.sink"]
    assert first["review"]["definition"]["line"] == 6
    assert second["review"]["status"] == "unknown" and second["review"]["reasons"]
    assert not report["runtime_proven"]


def test_stale_sibling(tmp_path):
    view = tmp_path / "views.py"
    view.write_text("def view(request): return sink()\ndef sink(): pass")
    report = _scan(tmp_path, "import views\nurlpatterns = [path('', views.view)]")
    assert trace(tmp_path, report, "views.sink")["entries"][0]["review"]["status"] == "path_found"
    view.write_text("def view(request): return sink()\ndef sink(): return 1")
    assert trace(tmp_path, report, "views.sink")["entries"][0]["review"]["status"] == "unknown"


def test_cli(tmp_path, capsys):
    import json

    _scan(tmp_path, _DEMO, "")
    args = [str(tmp_path), "--source", "urls.py", "--target", "urls.sink"]
    assert django_review.main(args) == 0
    text = capsys.readouterr().out
    assert "conditional" in text and "path_found" in text and "private" not in text
    assert django_review.main(args + ["--json"]) == 0
    data = capsys.readouterr().out
    assert "private" not in data and json.loads(data)["schema_version"] == 1
    assert django_review.main(args + ["--json"]) == 0
    assert capsys.readouterr().out == data
    (tmp_path / "urls.py").unlink()
    assert django_review.main(args) == 2


_URLS = """from django.urls import path
from views import Page
urlpatterns = [path('private', Page.as_view())]
"""
_PAGE = """from django.views import View
from app import main
def helper():
    return main()
class Page(View):
    def get(self, request):
        return helper()
    def post(self, request):
        return 0
"""


def test_method_helper(tmp_path):
    (tmp_path / "views.py").write_bytes(_PAGE.encode())
    (tmp_path / "app.py").write_bytes(b"def main(): pass\n")
    _scan(tmp_path, _URLS, "")
    report = django_review.review(tmp_path, "urls.py", "app.main")
    get, post = report["entries"]
    assert get["review"]["path"] == ["views.Page.get", "views.helper", "app.main"], get["review"]
    assert post["review"]["status"] == "no_path_found"
    assert report["is_reachable"] is None


@pytest.mark.parametrize("old,new,gap", [
    ("def post", "def __new__", "custom_dispatch"),
    ("def post", "async def post", "mixed_view_dispatch"),
    ("def post", "def dispatch", "custom_dispatch"),
])
def test_unresolved_dispatch(tmp_path, capsys, old, new, gap):
    import json

    (tmp_path / "views.py").write_bytes(_PAGE.replace(old, new).encode())
    _scan(tmp_path, _URLS, "")
    assert django_review.main([str(tmp_path), "--source", "urls.py", "--target", "app.main", "--json"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "unknown" and report["is_reachable"] is None
    assert gap in report["reasons"] and not report["entries"]


@pytest.mark.parametrize("case", ["inherited", "mixin", "decorator", "reassigned", "arguments", "missing"])
def test_dispatch_negative_controls(tmp_path, case):
    page = _PAGE
    urls = _URLS
    if case == "inherited":
        page = page.replace("class Page(View):", "class Base(View):\n    def dispatch(self, request): pass\n"
                            "class Page(Base):")
    elif case == "mixin":
        page = page.replace("Page(View)", "Page(Mixin, View)")
    elif case == "decorator":
        page = page.replace("def get", "@wrapped\n    def get")
    elif case == "reassigned":
        page += "Page.get = other\n"
    elif case == "arguments":
        urls = urls.replace("as_view()", "as_view(mode='special')")
    if case != "missing":
        (tmp_path / "views.py").write_bytes(page.encode())
    (tmp_path / "app.py").write_bytes(b"def main(): pass\n")
    _scan(tmp_path, urls, "")
    report = django_review.review(tmp_path, "urls.py", "app.main")
    assert report["status"] == "unknown" and "unresolved_view" in report["reasons"]
    assert report["is_reachable"] is None and not report["entries"]
