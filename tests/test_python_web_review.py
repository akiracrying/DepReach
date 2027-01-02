import hashlib

import pytest

from scripts import ci, python_web_review as web
from tests.test_ci import read, write
from tests.test_ci_python_review import _args, project


def _digest(out):
    return hashlib.sha256((out / "summary.json").read_bytes()).hexdigest()


def _scan(project, name="report"):
    (project / "web.py").write_text("""from flask import Flask
from app import main
app = Flask(__name__)
@app.route('/private')
def show(): return main()
""")
    base = project.parent
    catalog = read(base / "catalog.json")
    catalog["targets"][0]["advisory"] = "TEST-1"
    write(base / "catalog.json", catalog)
    out = base / name
    assert ci.main(_args(project, out) + ["--flask-entries", "web.py", "app"]) == 0
    return out


def test_summary(project):
    out = _scan(project)
    result = web.summarize(out, _digest(out))
    item, = result["items"]
    assert item["handler"] == "web.show" and item["entry"] == "app.main"
    assert item["target"] == "inner.core.run" and item["limitations"]
    assert {g["reason"] for g in result["gaps"]} == {"partial_capture", "missing_report"}
    assert len({item[k + "_sha256"] for k in ("app", "inventory", "entry", "wheel")}) == 4


@pytest.mark.parametrize("file", ["summary.json", "findings.json", "project-0001/findings.json"])
def test_stale(project, file):
    out = _scan(project)
    digest = _digest(out)
    (out / file).write_bytes(b"[]")
    with pytest.raises(ValueError):
        web.summarize(out, digest)


def test_scope(project, capsys):
    import json

    out = _scan(project)
    argv = [str(out), "--summary-sha256", _digest(out)]
    capsys.readouterr()
    assert web.main(argv + ["--scope", "flask"]) == 0
    text = capsys.readouterr().out
    assert "web.show -> app.main" in text and "private" not in text
    assert web.main(argv + ["--scope", "django", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert not result["items"] and result["gaps"][0]["framework"] == "django"
    with pytest.raises(SystemExit):
        web.main(argv + ["--scope", "../flask"])
    assert web.main([str(out), "--summary-sha256", "0" * 64]) == 4


def test_wrong_wheel(project):
    out = _scan(project)
    data = read(out / "summary.json")
    data["projects"][0]["flask_entries"]["wheel_sha256"] = "0" * 64
    write(out / "summary.json", data)
    assert not web.summarize(out, _digest(out))["items"]


def test_explanation(project, capsys):
    out = _scan(project)
    result = web.summarize(out, _digest(out))
    item, = result["items"]
    argv = [str(out), "--summary-sha256", _digest(out), "--explain", item["fingerprint"]]
    capsys.readouterr()
    assert web.main(argv) == 0
    assert "web.show -> app.main -> outer.api.forward -> inner.core.run" in capsys.readouterr().out
    assert web.main(argv + ["--handler", "other.show"]) == 0
    assert "Unknown" in capsys.readouterr().out
    assert web.explain(result, "a" * 64)["status"] == "unknown"


def test_second_installation(project):
    out = _scan(project)
    data = read(out / "summary.json")
    rows = read(out / "findings.json")
    rows[0]["component_refs"].append("python:inner@2.0.0")
    for path in (out, out / "project-0001"):
        write(path / "findings.json", rows)
    data["findings_sha256"] = hashlib.sha256((out / "findings.json").read_bytes()).hexdigest()
    write(out / "summary.json", data)
    result = web.summarize(out, _digest(out))
    assert web.explain(result, rows[0]["fingerprint"])["status"] == "unknown"


@pytest.mark.parametrize("field,value,changed", [
    ("verb", "POST", "registration_changed"),
    ("line", 42, "handler_changed"),
    ("target_sha256", "b" * 64, "target_changed"),
    ("inventory_sha256", "e" * 64, "inventory_changed"),
])
def test_changes(project, field, value, changed):
    from copy import deepcopy

    out = _scan(project)
    a = web.summarize(out, _digest(out))
    b = deepcopy(a)
    b["items"][0][field] = value
    row, = web.compare(a, b)["changes"]
    assert row["status"] == "compared"
    assert [k for k in row if k.endswith("_changed") and row[k]] == [changed]
    b["items"].clear()
    missing, = web.compare(a, b)["changes"]
    assert missing["status"] == "unknown" and "handler_changed" not in missing


def test_comparison_cli(project, capsys):
    import json

    a, b = _scan(project, "a"), _scan(project, "b")
    argv = [str(b), "--summary-sha256", _digest(b), "--compare", str(a), _digest(a)]
    capsys.readouterr()
    assert web.main(argv) == 0
    assert "compared" in capsys.readouterr().out
    assert web.main(argv + ["--json"]) == 0
    change, = json.loads(capsys.readouterr().out)["changes"]
    assert change["status"] == "compared" and not change["handler_changed"]
    assert web.main(argv[:-1] + ["0" * 64]) == 4


def test_project_and_module_scope(project):
    out = _scan(project)
    a = web.summarize(out, _digest(out))
    first, = a["items"]
    second = dict(first, project="other/requirements.txt", handler="other.show", source="other.py",
                  inventory_sha256="b" * 64)
    left = dict(a, items=[first, second])
    right = dict(a, items=[dict(second, inventory_sha256="a" * 64), first])
    changes = {r["project"]: r for r in web.compare(left, right)["changes"]}
    assert len(changes) == 2 and changes[second["project"]]["inventory_changed"]
    assert not changes[first["project"]]["inventory_changed"]
    assert web.explain(right, first["fingerprint"], "web.show")["items"] == [first]


def test_coverage(project, capsys):
    import json

    out = _scan(project)
    data = read(out / "summary.json")
    data["projects"][0]["flask_entries"]["excluded"] = 1
    write(out / "summary.json", data)
    capsys.readouterr()
    assert web.main([str(out), "--summary-sha256", _digest(out), "--coverage", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    flask, django = (report["frameworks"][key] for key in web.FRAMEWORKS)
    assert flask["joined_entries"] == flask["application_entries"] == 1
    assert flask["projects_with_gaps"] == flask["exact_joins"] == 1
    assert flask["observed_registrations"] == 2
    assert django["missing_reports"] == 1 and not django["exact_joins"]
    assert report["findings"] == 1


def test_django_intermediary(project):
    from zipfile import ZipFile
    from tests.test_django_ci import _class_scan

    out, _ = _class_scan(project)
    with ZipFile(project.parent / "trusted-wheels/outer-1.0.0-py3-none-any.whl") as archive:
        assert b"Requires-Dist: inner==1.0.0" in archive.read("outer-1.0.0.dist-info/METADATA")
    item, = web.summarize(out, _digest(out))["items"]
    assert item["path"] == ["views.Page.get", "views.helper", "app.main", "outer.api.forward", "inner.core.run"]
    assert item["component_ref"] == "python:inner@1.0.0"
    summary = read(out / "summary.json")
    record = summary["projects"][0]
    record["packages"] = [p for p in record["packages"] if p != "pkg:pypi/outer@1.0.0"]
    write(out / "summary.json", summary)
    assert not web.summarize(out, _digest(out))["items"]


def test_django_method_explanation(project, capsys):
    from tests.test_django_ci import _class_scan

    out, evidence = _class_scan(project)
    args = [str(out), "--summary-sha256", _digest(out), "--scope", "django",
            "--explain", evidence["finding_fingerprint"], "--handler"]
    capsys.readouterr()
    assert web.main(args + ["views.Page.get"]) == 0
    text = capsys.readouterr().out
    assert "Conditional GET views.Page.get at views.py:6" in text
    assert "Registration urls.py:3. Dispatch unproven." in text and "private" not in text
    assert web.main(args + ["views.Page.post"]) == 0
    assert "Unknown" in capsys.readouterr().out
    data = read(out / "summary.json")
    data["projects"][0]["django_entries"]["entries"][0]["verb"] = "POST"
    write(out / "summary.json", data)
    assert not web.summarize(out, _digest(out))["items"]


@pytest.mark.parametrize("change", ["moved", "renamed", "missing"])
def test_django_method_comparison(project, change):
    from tests.test_django_ci import _class_scan
    from tests.test_django_review import _URLS, _PAGE

    a, _ = _class_scan(project)
    urls, page = _URLS, _PAGE
    if change == "renamed":
        urls, page = urls.replace("Page", "Other"), page.replace("Page", "Other")
    elif change == "missing":
        urls = "urlpatterns = []"
    else:
        page = "\n" + page
    b, _ = _class_scan(project, output="next", page=page, urls=urls)
    row, = web.compare(web.summarize(a, _digest(a)), web.summarize(b, _digest(b)))["changes"]
    if change == "moved":
        assert row["status"] == "compared" and row["handler_changed"]
    else:
        assert row["status"] == "unknown" and "target_changed" not in row


@pytest.mark.parametrize("dynamic", [True, False])
def test_django_dispatch_coverage(project, dynamic):
    from tests.test_django_ci import _class_scan
    from tests.test_django_review import _PAGE

    page = _PAGE.replace("def post", "def dispatch") if dynamic else _PAGE
    out, _ = _class_scan(project, page=page)
    counts = web.coverage(web.summarize(out, _digest(out)), "django")["frameworks"]["django"]
    assert counts["unresolved_dispatch_projects"] == int(dynamic)
    assert counts["recognized_handlers"] == counts["exact_joins"] == int(not dynamic)
    assert counts["observed_registrations"] == (0 if dynamic else 2)
    assert counts["projects"] == 1


def test_django_two_services(project):
    from tests.test_django_review import _URLS, _PAGE

    root = project.parent
    services = root / "services"
    for name in ("billing", "catalog"):
        folder = services / name
        folder.mkdir(parents=True)
        for file in ("requirements.txt", "app.py"):
            (folder / file).write_bytes((project / file).read_bytes())
        (folder / "urls.py").write_bytes(_URLS.encode())
        page = _PAGE if name == "billing" else _PAGE.replace("return helper()", "return 0")
        (folder / "views.py").write_bytes(page.encode())
    catalog = read(root / "catalog.json")
    catalog["targets"][0]["advisory"] = "TEST-1"
    write(root / "catalog.json", catalog)
    out = root / "report"
    assert ci.main(_args(services, out, threshold="high") + ["--django-entries", "urls.py"]) == 1
    a, b = read(out / "findings.json")
    assert a["purl"] == b["purl"] and a["fingerprint"] != b["fingerprint"]
    report = web.summarize(out, _digest(out))
    item, = report["items"]
    assert item["handler"] == "views.Page.get" and item["verb"] == "GET"
    assert item["project"] == "billing/requirements.txt" and item["fingerprint"] == a["fingerprint"]
    assert web.explain(report, b["fingerprint"], "views.Page.get")["status"] == "unknown"
    assert web.explain(report, a["fingerprint"], "views.Page.post")["status"] == "unknown"


def test_django_upgrade_journey(project, capsys):
    import json
    from tests.test_django_ci import _class_scan

    before, evidence = _class_scan(project)
    base = _digest(before)
    capsys.readouterr()
    assert web.main([str(before), "--summary-sha256", base, "--scope", "django",
                     "--explain", evidence["finding_fingerprint"], "--handler", "views.Page.get", "--json"]) == 0
    selected = json.loads(capsys.readouterr().out)
    assert selected["status"] == "conditional" and selected["items"][0]["target"] == "inner.core.run"
    after = project.parent / "upgraded"
    (project / "requirements.txt").write_bytes(b"outer==1.0.0\ninner==1.3.0\n")
    assert ci.main(_args(project, after, threshold="high") + ["--django-entries", "urls.py"]) == 0
    assert not read(after / "findings.json")
    capsys.readouterr()
    assert web.main([str(after), "--summary-sha256", _digest(after), "--scope", "django",
                     "--compare", str(before), base, "--json"]) == 0
    change, = json.loads(capsys.readouterr().out)["changes"]
    assert change["status"] == "unknown" and change["reasons"] == ["one_sided_evidence"]
    assert _digest(before) == base
