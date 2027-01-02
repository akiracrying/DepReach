import json

import pytest

from scripts.django_entries import discover
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")

_PREFIX = "from django.urls import path, re_path\ndef show(request): pass\n"


def _scan(root, body, prefix=_PREFIX):
    (root / "urls.py").write_bytes((prefix + body).encode())
    return discover(root, "urls.py")


@pytest.mark.parametrize("name", ["path", "re_path"])
def test_function(tmp_path, name):
    report = _scan(tmp_path, f"urlpatterns = [{name}('secret', show, name='secret')]")
    item, = report["entries"]
    assert item["function"] == "urls.show" and item["line"] == 2 and item["registration_line"] == 3
    assert item["verb"] == "UNSPECIFIED" and not report["registration_proven"]
    assert "secret" not in json.dumps(report)


@pytest.mark.parametrize("body", [
    "urlpatterns = patterns()",
    "if debug: urlpatterns = [path('', show)]",
    "urlpatterns = [path(dynamic, show)]",
    "urlpatterns = [path('', show)]\nurlpatterns.clear()",
    "urlpatterns = [path('', show)]\nshow = other",
    "path = other\nurlpatterns = [path('', show)]",
    "urlpatterns = [path('', other)]",
])
def test_dynamic(tmp_path, body):
    result = _scan(tmp_path, body)
    assert result["status"] == "unknown" and result["reasons"] and not result["entries"]


@pytest.mark.parametrize("binding,ref", [("import views as v", "v.show"), ("from views import show as f", "f")])
def test_sibling(tmp_path, binding, ref):
    (tmp_path / "views.py").write_text("def show(request): pass")
    result = _scan(tmp_path, f"{binding}\nurlpatterns = [path('', show), path('', {ref})]")
    assert [r["function"] for r in result["entries"]] == ["urls.show", "views.show"]
    imported = result["entries"][1]
    assert imported["source"] == "views.py" and imported["sha256"] == result["sources"]["views.py"]


@pytest.mark.parametrize("binding", ["import views as v\nv = other", "from .. import views as v",
                                     "import views as v\nv.show = other"])
def test_changed_binding(tmp_path, binding):
    (tmp_path / "views.py").write_text("def show(request): pass")
    assert not _scan(tmp_path, binding + "\nurlpatterns = [path('', v.show)]")["entries"]


_INCLUDE = "from django.urls import include\nurlpatterns = [path('', include('child'))]"


@pytest.mark.parametrize("suffix", ["", ", path('', include('urls'))", ", path('', include('more'))"])
def test_one_include(tmp_path, suffix):
    (tmp_path / "child.py").write_text(_PREFIX + "from django.urls import include\n"
                                       + f"urlpatterns = [path('', show){suffix}]")
    result = _scan(tmp_path, _INCLUDE)
    item, = result["entries"]
    assert item["function"] == "child.show" and item["include_line"] == 4
    assert item["root_urlconf"] == "urls.py" and item["urlconf"] == "child.py"
    assert result["reasons"] == (["unresolved_include"] if suffix else [])


def test_conditional_child(tmp_path):
    (tmp_path / "child.py").write_text(_PREFIX + "if debug: urlpatterns = [path('', show)]")
    assert _scan(tmp_path, _INCLUDE)["reasons"] == ["unresolved_include"]


_CLASS = """from django.views import View
class Page(View):
    def get(self, request): pass
    def post(self, request): pass
urlpatterns = [path('', Page.as_view())]
"""


def test_explicit_verbs(tmp_path):
    result = _scan(tmp_path, _CLASS)
    assert [(r["function"], r["line"], r["verb"]) for r in result["entries"]] == [
        ("urls.Page.get", 5, "GET"), ("urls.Page.post", 6, "POST")]


@pytest.mark.parametrize("old,new,gap", [
    ("(View)", "(Mixin, View)", "unsupported_view_composition"),
    ("(View)", "(Other)", "unresolved_view_base"),
    ("def get", "def dispatch", "custom_dispatch"),
    ("def post", "def get", "unresolved_view"),
    ("def get", "def as_view", "custom_dispatch"),
])
def test_class_gaps(tmp_path, old, new, gap):
    result = _scan(tmp_path, _CLASS.replace(old, new))
    assert not result["entries"] and gap in result["reasons"]


@pytest.mark.parametrize("mutation", [
    "alias = v\nalias.page = lambda req: None",
    "setattr(v, 'page', other)",
    "class Patch:\n    alias = v\n    alias.page = other",
    "setattr(v, field, other)",
    "alias = v",
])
def test_sibling_mutation(tmp_path, mutation):
    from scripts.django_review import review

    (tmp_path / "views.py").write_text("def page(request): return sink()\ndef sink(): pass")
    _scan(tmp_path, f"import views as v\n{mutation}\nurlpatterns = [path('', v.page)]")
    report = review(tmp_path, "urls.py", "views.sink")
    if mutation == "alias = v":
        assert report["entries"][0]["review"]["path"] == ["views.page", "views.sink"]
    else:
        assert report["status"] == "unknown" and not report["entries"]


def test_direct_class_source(tmp_path):
    import hashlib

    result = _scan(tmp_path, _CLASS)
    row = result["entries"][0]
    assert row["source"] == row["urlconf"] == "urls.py"
    assert row["sha256"] == hashlib.sha256((tmp_path / "urls.py").read_bytes()).hexdigest()
    assert row["registration_line"] == 7 and row["line"] == 5
    changed = _scan(tmp_path, _CLASS + "alias = Page\nalias.as_view = other")
    assert changed["status"] == "unknown" and "modified_view" in changed["reasons"]


@pytest.mark.parametrize("extra", ["", "Base = Other", "setattr(Base, 'dispatch', other)", "del Base"])
def test_framework_alias(tmp_path, extra):
    body = _CLASS.replace("import View", "import View as Base\n" + extra).replace("(View)", "(Base)")
    result = _scan(tmp_path, body)
    assert result["status"] == ("unknown" if extra else "candidates")
    assert not _scan(tmp_path, body.replace("django.views", "custom.views"))["entries"]


_IMPORTED = "from views import Page as Home\nurlpatterns = [path('', Home.as_view())]\n"


@pytest.mark.parametrize("change", ["", "Home.get = other", "Home = other",
                                    "from views import Page\nPage.get = other", "import views\nviews.Page = other"])
def test_sibling_class(tmp_path, change):
    (tmp_path / "views.py").write_bytes(_CLASS.split("urlpatterns")[0].encode())
    result = _scan(tmp_path, _IMPORTED + change)
    if change:
        assert not result["entries"]
    else:
        row = result["entries"][0]
        assert row["function"] == "views.Page.get" and row["urlconf"] == "urls.py"
        assert row["sha256"] == result["sources"]["views.py"] != result["sources"]["urls.py"]


def test_separate_method_evidence(tmp_path):
    (tmp_path / "views.py").write_bytes(_CLASS.split("urlpatterns")[0].replace(
        "post(self, request)", "post(self)").encode())
    result = _scan(tmp_path, _IMPORTED)
    assert result["status"] == "partial" and result["reasons"] == ["unsupported_method_signature"]
    row, = result["entries"]
    assert (row["function"], row["line"], row["verb"]) == ("views.Page.get", 3, "GET")
    assert row["urlconf"] == "urls.py" and row["registration_line"] == 4
