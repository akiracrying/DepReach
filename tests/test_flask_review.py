import pytest

from scripts import flask_review
from tests.test_fleet import offline
from tests.test_flask_entries import _scan

pytestmark = pytest.mark.usefixtures("offline")

_BODY = """@app.route('/private')
def show():
    return helper()
def helper():
    return sink()
def sink():
    pass
"""


def test_conditional_helper(tmp_path):
    report = _scan(tmp_path, _BODY)
    result = flask_review.review(tmp_path, "app.py", "app", "app.sink")
    path = result["entries"][0]["review"]
    assert path["path"] == ["app.show", "app.helper", "app.sink"]
    assert path["definition"] == dict(source="app.py", line=8, sha256=report["sources"]["app.py"])
    assert not path["runtime_proven"] and result["is_reachable"] is None


@pytest.mark.parametrize("change", ["line", "bytes", "duplicate", "missing"])
def test_unresolved(tmp_path, change):
    body = _BODY
    if change == "duplicate":
        body += "def helper(): pass\n"
    if change == "missing":
        body = body.replace("return helper()", "return missing()")
    report = _scan(tmp_path, body)
    if change == "line":
        report["entries"][0]["line"] += 1
    if change == "bytes":
        (tmp_path / "app.py").write_text(body)
    result = flask_review.trace(tmp_path, report, "app.sink")["entries"][0]["review"]
    assert result["status"] == "unknown" and not result["path"]


def test_cli(tmp_path, capsys):
    import json

    _scan(tmp_path, _BODY)
    args = [str(tmp_path), "--source", "app.py", "--app", "app", "--target", "app.sink"]
    assert flask_review.main(args) == 0
    text = capsys.readouterr().out
    assert "conditional" in text and "path_found" in text and "private" not in text
    assert flask_review.main(args + ["--json"]) == 0
    data = capsys.readouterr().out
    assert "private" not in data and json.loads(data)["schema_version"] == 1
    assert flask_review.main(args + ["--json"]) == 0
    assert capsys.readouterr().out == data
    (tmp_path / "app.py").unlink()
    assert flask_review.main(args) == 2


def test_optional_origin(tmp_path, capsys):
    import json
    from tests.test_flask_entries import _factory_scan, _FACTORY

    _factory_scan(tmp_path, _FACTORY + "def sink(): pass\n")
    args = [str(tmp_path), "--source", "web.py", "--app", "create_app", "--target", "web.sink"]
    assert flask_review.main(args + ["--json"]) == 0
    original = json.loads(capsys.readouterr().out)
    assert "factory" not in original
    assert flask_review.main(args + ["--json", "--explain-factory"]) == 0
    explained = json.loads(capsys.readouterr().out)
    origin = explained.pop("factory")
    assert original == explained
    assert origin["function"] == "web.create_app" and origin["sha256"] == original["sources"]["web.py"]
    assert (origin["line"], origin["construction_line"], origin["registration_lines"], origin["return_line"]) == (
        6, 7, [8], 9)
    assert flask_review.main(args + ["--explain-factory"]) == 0
    assert "web.py:6 registers at [8]. Invocation unproven." in capsys.readouterr().out


def test_documented_factory_example(tmp_path, monkeypatch, capsys):
    import json
    from pathlib import Path
    import shlex

    root = Path(__file__).resolve().parents[1]
    cases = json.loads((root / "tests/python_web_entry_corpus/cases.json").read_bytes())["cases"]
    case, = [c for c in cases if c["id"] == "flask-factory"]
    billing = tmp_path / "billing"
    billing.mkdir()
    for name, body in case["files"].items():
        (billing / name).write_bytes(body.encode())
    doc = (root / "docs/FLASK_ENTRIES.md").read_text(encoding="utf8")
    command, = [line for line in doc.splitlines() if line.startswith("python -m scripts.flask_review billing")]
    monkeypatch.chdir(tmp_path)
    assert flask_review.main(shlex.split(command)[3:]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["factory"]["registration_lines"] == [5]
    assert report["entries"][0]["review"]["path"] == ["views.show", "app.main"]
