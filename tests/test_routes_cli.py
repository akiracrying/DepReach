import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest

import depreach
from scripts import fastapi_entries


APP = """from fastapi import FastAPI
from lib import parse
app = FastAPI()
@app.post("/submit")
def submit(): parse()
@app.get("/status")
def status(): pass
"""


@pytest.fixture
def project(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "api.py").write_text(APP, encoding="utf-8")
    (src / "lib.py").write_text("raise AssertionError('never import')\ndef parse(): pass\n", encoding="utf-8")
    return tmp_path


def _args(root):
    return ["routes", str(root), "--source", "src/api.py", "--app", "app"]


def _cli(monkeypatch, capsys, root, *flags, code=0):
    monkeypatch.setattr(sys, "argv", ["depreach", *_args(root), *flags])
    assert depreach.main() == code
    result = capsys.readouterr()
    assert not result.err and str(root) not in result.out
    return result.out


@pytest.mark.parametrize("target", [None, "lib.parse"])
def test_module_cli_matches_exact_evidence(project, target):
    flags = ["--target", target] if target else []
    result = subprocess.run(
        [sys.executable, "-B", "-m", "depreach", *_args(project), *flags, "--json"],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    expected = fastapi_entries.discover(project, "src/api.py", "app", target=target, all_handlers=bool(target))
    assert json.loads(result.stdout) == expected
    assert len(expected["entries"]) == 2


def test_routes_single_graph_and_mixed_results(project, monkeypatch, capsys):
    build = Mock(wraps=fastapi_entries.build_python_graph)
    monkeypatch.setattr(fastapi_entries, "build_python_graph", build)
    discovery = _cli(monkeypatch, capsys, project)
    assert "GET /status | api.status (line 7)" in discovery and "path_found" not in discovery
    build.assert_not_called()
    report = _cli(monkeypatch, capsys, project, "--target", "lib.parse")
    build.assert_called_once()
    assert "GET /status | api.status (line 7)\n  no_path_found" in report
    assert "POST /submit | api.submit (line 5)\n  path_found | api.submit -> lib.parse" in report
    assert "Runtime dispatch and exploitability are unverified" in report


@pytest.mark.parametrize("flags", [[], ["--target", "lib.parse"]])
def test_partial_discovery_keeps_available_routes(project, monkeypatch, capsys, flags):
    (project / "src/api.py").write_text(APP + '@app.get("/status")\ndef other(): pass\n')
    text = _cli(monkeypatch, capsys, project, *flags, code=3)
    assert "partial" in text and "ambiguous_route" in text and "POST /submit" in text
    assert "GET /status" not in text
    result = json.loads(_cli(monkeypatch, capsys, project, *flags, "--json", code=3))
    assert result["status"] == "partial" and result["reasons"] == ["ambiguous_route"]


def test_inconclusive_and_missing_inputs(project, monkeypatch, capsys):
    api = project / "src/api.py"
    api.write_text(APP.replace("submit(): parse()", "submit(): register(parse)"))
    text = _cli(monkeypatch, capsys, project, "--target", "lib.parse", code=3)
    assert "unknown" in text and "speculative_path_only" in text
    assert "unsupported" in _cli(monkeypatch, capsys, project, "--target", "lib.absent", code=3)
    missing = json.loads(_cli(monkeypatch, capsys, project / "missing", "--json", code=3))
    assert missing["status"] == "unknown" and not missing["entries"] and missing["reasons"]


def test_text_escapes_untrusted_values_and_json_preserves_unicode(project, monkeypatch, capsys):
    path = "/[red]\u2603"
    (project / "src/api.py").write_text(APP.replace("/status", path), encoding="utf-8")
    text = _cli(monkeypatch, capsys, project, "--target", "lib.\x1b[31m\nforged", code=3)
    assert text.isascii() and "\x1b" not in text and "\nforged" not in text
    assert r"/[red]\u2603" in text
    assert json.loads(_cli(monkeypatch, capsys, project, "--json"))["entries"][0]["route"] == path


@pytest.mark.parametrize("flags", [[], ["--source", "api.py"], ["--app", "app"],
                                  ["--app", "app", "--source", "api.py", "--app", "other"],
                                  ["--app", "app", "--source", "api.py", "--target", "a.b", "--target", "a.c"]])
def test_required_and_repeated_flags(tmp_path, monkeypatch, flags):
    monkeypatch.setattr(sys, "argv", ["depreach", "routes", str(tmp_path), *flags])
    with pytest.raises(SystemExit) as exc:
        depreach.main()
    assert exc.value.code == 2


INJECTED = """from fastapi import Depends, FastAPI
from lib import parse
app = FastAPI()
async def validate(): parse()
def audit(): pass
def unrelated(): parse()
@app.post("/submit", dependencies=[Depends(audit)])
def submit(key=Depends(validate)): pass
"""
DEPENDS = ["--handler", "api.submit", "--depends"]
PROVIDER = ["--provider", "api.validate", "--target", "lib.parse"]


@pytest.mark.parametrize("flags,code", [
    ([], 0), (PROVIDER, 0), (["--provider", "api.unrelated", "--target", "lib.parse"], 3),
])
def test_injection_module_cli_matches_api(project, flags, code):
    (project / "src/api.py").write_text(INJECTED, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-B", "-m", "depreach", *_args(project), *DEPENDS, *flags, "--json"],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == code, result.stderr
    report = json.loads(result.stdout)
    assert report == fastapi_entries.discover(
        project, "src/api.py", "app", handler="api.submit", depends=True,
        provider=flags[1] if flags else None, target="lib.parse" if flags else None,
    )
    assert "handler_reviews" not in report and "path_review" not in report
    if not flags:
        assert "provider_path_review" not in report
    elif code == 0:
        assert report["provider_path_review"]["path"] == ["api.validate", "lib.parse"]
    else:
        assert report["provider_path_review"]["reasons"] == ["provider_not_registered"]
        assert not report["provider_path_review"]["path"]


def test_registration_and_static_path_are_separate(project, monkeypatch, capsys):
    (project / "src/api.py").write_text(INJECTED, encoding="utf-8")
    listing = _cli(monkeypatch, capsys, project, *DEPENDS)
    assert "1 route" in listing.splitlines()[0].split(" | ")
    assert "Immediate Depends | api.submit | providers_found" in listing
    assert "api.validate (line 4) | parameter key | Depends line 8" in listing
    assert "api.audit (line 5) | decorator | Depends line 7" in listing
    assert " -> " not in listing and "api.unrelated" not in listing
    text = _cli(monkeypatch, capsys, project, *DEPENDS, *PROVIDER)
    assert "Static provider path | api.validate | target lib.parse" in text
    assert "path_found | api.validate -> lib.parse" in text and "api.submit ->" not in text
    invalid = _cli(monkeypatch, capsys, project, *DEPENDS, "--provider", "api.\x1b[31m", "--target", "lib.parse", code=3)
    assert "invalid_selection" in invalid and "\x1b" not in invalid


def test_dynamic_registration_keeps_known_path_but_exits_incomplete(project, monkeypatch, capsys):
    source = INJECTED.replace("Depends(audit)", "Depends(factory())")
    (project / "src/api.py").write_text(source, encoding="utf-8")
    text = _cli(monkeypatch, capsys, project, *DEPENDS, *PROVIDER, code=3)
    assert "partial" in text and "dynamic_provider" in text
    assert "api.validate -> lib.parse" in text
    report = json.loads(_cli(monkeypatch, capsys, project, *DEPENDS, "--json", code=3))
    assert report["injection_review"]["status"] == "partial"


@pytest.mark.parametrize("flags", [
    ["--depends"], ["--handler", "api.submit"], PROVIDER, DEPENDS + ["--target", "lib.parse"],
    DEPENDS + ["--provider", "api.validate"], DEPENDS + ["--depends"],
    DEPENDS + ["--handler", "api.status"], DEPENDS + PROVIDER + ["--provider", "api.audit"],
    ["--handler", "api.submit", "--target", "lib.parse"],
])
def test_injection_selector_conflicts(project, monkeypatch, flags):
    monkeypatch.setattr(sys, "argv", ["depreach", *_args(project), *flags])
    with pytest.raises(SystemExit) as exc:
        depreach.main()
    assert exc.value.code == 2


OVERVIEW = ["--depends", "--target", "lib.parse"]
SHARED = INJECTED.replace(", dependencies=[Depends(audit)]", "") + """@app.get("/status", dependencies=[Depends(validate)])
def status(): parse()
"""


def test_overview_shares_one_call_and_separates_registration(project, monkeypatch, capsys):
    from scripts import routes

    (project / "src/api.py").write_text(SHARED, encoding="utf-8")
    overview = Mock(wraps=routes.discover)
    monkeypatch.setattr(routes, "discover", overview)
    text = _cli(monkeypatch, capsys, project, *OVERVIEW)
    overview.assert_called_once_with(project, "src/api.py", "app", target="lib.parse", all_handlers=True, depends=True)
    assert "Static handler path | api.submit\n  no_path_found\nImmediate Depends | api.submit" in text
    assert "Static handler path | api.status\n  path_found | api.status -> lib.parse" in text
    assert "parameter key | Depends line 8" in text and "decorator | Depends line 9" in text
    assert text.count("Static provider path | api.validate") == 1
    assert text.count("api.validate -> lib.parse") == 1
    assert "api.submit ->" not in text and "api.unrelated" not in text


def test_overview_module_json_preserves_unicode(project, capsys, monkeypatch):
    source = SHARED.replace("validate", "v\u00e9rifier")
    (project / "src/api.py").write_text(source, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-B", "-m", "depreach", *_args(project), *OVERVIEW, "--json"],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report == fastapi_entries.discover(
        project, "src/api.py", "app", target="lib.parse", all_handlers=True, depends=True,
    )
    assert report["provider_path_reviews"][0]["provider"] == "api.v\u00e9rifier"
    text = _cli(monkeypatch, capsys, project, *OVERVIEW)
    assert text.isascii() and r"api.v\u00e9rifier -> lib.parse" in text


@pytest.mark.parametrize("source,gap", [
    (SHARED.replace("key=Depends(validate)", "key=Depends(validate), extra=Depends(factory())"), "dynamic_provider"),
    (SHARED.replace("validate(): parse()", "validate(): register(parse)"), "speculative_path_only"),
    (SHARED + '@app.get("/status")\ndef other(): pass\n', "ambiguous_route"),
])
def test_overview_incomplete_evidence_exits_three(project, monkeypatch, capsys, source, gap):
    (project / "src/api.py").write_text(source, encoding="utf-8")
    text = _cli(monkeypatch, capsys, project, *OVERVIEW, code=3)
    assert gap in text and "Static handler path | api.submit" in text
    report = json.loads(_cli(monkeypatch, capsys, project, *OVERVIEW, "--json", code=3))
    assert report == fastapi_entries.discover(
        project, "src/api.py", "app", target="lib.parse", all_handlers=True, depends=True,
    )


@pytest.mark.parametrize("extra", [["--depends"], ["--provider", "api.validate"], ["--target", "lib.other"]])
def test_overview_rejects_duplicate_or_unbound_selectors(project, monkeypatch, extra):
    monkeypatch.setattr(sys, "argv", ["depreach", *_args(project), *OVERVIEW, *extra])
    with pytest.raises(SystemExit) as exc:
        depreach.main()
    assert exc.value.code == 2
