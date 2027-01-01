import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest

from scripts import fastapi_entries as api


APP = """from fastapi import Depends, FastAPI
from helpers import validate as check
app = FastAPI()
@app.post("/submit")
def submit(key=Depends(check)): pass
"""
HELPERS = """from lib import parse
async def validate(): parse()
"""
BASE = ["--source", "src/api.py", "--app", "app", "--depends"]
OVERVIEW = [*BASE, "--target", "lib.parse"]


def _project(root, app=APP, helpers=HELPERS):
    src = root / "src"
    src.mkdir()
    (src / "api.py").write_text(app, encoding="utf-8")
    (src / "helpers.py").write_text(helpers, encoding="utf-8")
    (src / "lib.py").write_text("def parse(): pass\n", encoding="utf-8")
    return src


def _cli(root, flags, code=0):
    result = subprocess.run(
        [sys.executable, "-B", "-m", "depreach", "routes", str(root), *flags, "--json"],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == code, (result.stderr, result.stdout)
    assert str(root) not in result.stdout
    return json.loads(result.stdout)


@pytest.mark.parametrize("alias", [True, False])
def test_selected_imported_provider_cli(tmp_path, alias):
    source = APP if alias else APP.replace(" as check", "").replace("(check)", "(validate)")
    _project(tmp_path, source)
    result = _cli(tmp_path, [*BASE, "--handler", "api.submit", "--provider", "helpers.validate",
                             "--target", "lib.parse"])
    assert result["injection_review"]["providers"] == [
        dict(function="helpers.validate", line=2, depends_line=5, origin="parameter", parameter="key")
    ]
    assert result["provider_path_review"]["path"] == ["helpers.validate", "lib.parse"]
    assert result["provider_path_review"]["runtime_proven"] is False
    assert "path_review" not in result


def test_overview_cli_does_not_execute_or_follow_nested_providers(tmp_path):
    sentinel = tmp_path / "imported"
    side_effect = f"\nfrom pathlib import Path\nPath({str(sentinel)!r}).touch()\n"
    helpers = """from fastapi import Depends
from lib import parse
def nested(): parse()
def validate(key=Depends(nested)): parse()
"""
    _project(tmp_path, APP, helpers + side_effect)
    result = _cli(tmp_path, OVERVIEW)
    assert not sentinel.exists()
    assert result["handler_reviews"][0]["status"] == "no_path_found"
    assert [row["provider"] for row in result["provider_path_reviews"]] == ["helpers.validate"]
    assert result["provider_path_reviews"][0]["path"] == ["helpers.validate", "lib.parse"]


def _review(root):
    return api.discover(root, "src/api.py", "app", depends=True, all_handlers=True, target="lib.parse")


def test_shared_alias_uses_only_captured_bytes(tmp_path, monkeypatch):
    src = _project(tmp_path, APP + """from helpers import validate as other
@app.get("/status", dependencies=[Depends(other)])
def status(): pass
""")
    capture = api._capture

    def change(*args):
        snapshot = capture(*args)
        (src / "helpers.py").write_text("def validate(): pass\n", encoding="utf-8")
        return snapshot

    monkeypatch.setattr(api, "_capture", Mock(side_effect=change))
    monkeypatch.setattr(api, "build_python_graph", Mock(wraps=api.build_python_graph))
    report = _review(tmp_path)
    api._capture.assert_called_once()
    api.build_python_graph.assert_called_once()
    assert [row["providers"][0]["function"] for row in report["injection_reviews"]] == ["helpers.validate"] * 2
    path, = report["provider_path_reviews"]
    assert path["path"] == ["helpers.validate", "lib.parse"]


@pytest.mark.parametrize("helper", [
    "from lib import parse as validate\n",
    "from lib import parse\nvalidate = parse\n",
    "@wrapper\ndef validate(): pass\n",
    "if enabled:\n    def validate(): pass\n",
    HELPERS + "validate = other\n",
    HELPERS + "def validate(): pass\n",
    HELPERS + "from other import *\n",
])
def test_indirect_and_ambiguous_definitions_are_uncertain(tmp_path, helper):
    _project(tmp_path, helpers=helper)
    _assert_unknown(tmp_path)


def _assert_unknown(root):
    report = _review(root)
    registration, = report["injection_reviews"]
    assert registration["status"] == "unknown" and registration["reasons"]
    assert not registration["providers"] and not report["provider_path_reviews"]


@pytest.mark.parametrize("binding", [
    "from external import validate as check",
    "from .helpers import validate as check",
    "check = __import__('helpers').validate",
    "from helpers import validate as check\ncheck = other",
    "import helpers as h\nh.validate = other\nfrom helpers import validate as check",
])
def test_unverified_bindings_are_uncertain(tmp_path, binding):
    _project(tmp_path, APP.replace("from helpers import validate as check", binding))
    _assert_unknown(tmp_path)


@pytest.mark.parametrize("duplicate", [None, HELPERS, "syntax error"])
def test_non_sibling_or_duplicate_module_is_uncertain(tmp_path, duplicate):
    src = _project(tmp_path)
    (tmp_path / "helpers.py").write_text(HELPERS, encoding="utf-8")
    if duplicate is None:
        (src / "helpers.py").unlink()
    else:
        (src / "helpers.py").write_text(duplicate, encoding="utf-8")
    _assert_unknown(tmp_path)


@pytest.mark.parametrize("field,value", [("line", 42), ("file", "other.py"), ("module", "lib")])
def test_imported_provider_must_match_graph(tmp_path, monkeypatch, field, value):
    _project(tmp_path)
    build = api.build_python_graph

    def mismatch(*args, **kwargs):
        graph = build(*args, **kwargs)
        graph.symbols["helpers.validate"][field] = value
        return graph

    monkeypatch.setattr(api, "build_python_graph", mismatch)
    _assert_unknown(tmp_path)


@pytest.mark.parametrize("writer,statement", [
    ("helpers", "import helpers\nhelpers.validate = replacement"),
    ("patch", "import helpers\nhelpers.validate = replacement"),
    ("patch", "import helpers as h\nalias = h\nalias.validate = replacement"),
    ("patch", "import helpers as h\nsetattr(h, 'validate', replacement)"),
    ("helpers", "import helpers as h\ndel h.validate"),
])
def test_captured_provider_write_withholds_only_affected_path(tmp_path, monkeypatch, writer, statement):
    app = APP.replace("from helpers", "from helpers import audit\nfrom helpers").replace(
        "key=Depends(check)", "key=Depends(check), log=Depends(audit)"
    )
    patch = "def replacement(): pass\n" + statement + "\n"
    helpers = HELPERS + "def audit(): parse()\n"
    if writer == "helpers":
        helpers += patch
    else:
        app = "import patch\n" + app
    src = _project(tmp_path, app, helpers)
    if writer == "patch":
        (src / "patch.py").write_text(patch, encoding="utf-8")

    monkeypatch.setattr(api, "_capture", Mock(wraps=api._capture))
    report = _review(tmp_path)
    api._capture.assert_called_once()
    registration, = report["injection_reviews"]
    assert registration["status"] == "partial" and registration["reasons"] == ["modified_provider"]
    assert [site["function"] for site in registration["providers"]] == ["helpers.audit"]
    path, = report["provider_path_reviews"]
    assert path["path"] == ["helpers.audit", "lib.parse"]

    selected = api.discover(tmp_path, "src/api.py", "app", handler="api.submit", depends=True,
                            provider="helpers.validate", target="lib.parse")
    review = selected["provider_path_review"]
    assert review["status"] == "unknown" and review["reasons"] == ["modified_provider"]
    assert not review["path"]


def test_unrelated_module_and_attribute_writes_leave_provider_available(tmp_path):
    src = _project(tmp_path, "import patch\n" + APP)
    (src / "patch.py").write_text("import helpers as h\nimport other as x\nh.audit = x\nx.validate = h\n")
    report = _review(tmp_path)
    assert report["injection_reviews"][0]["status"] == "providers_found"
    assert report["provider_path_reviews"][0]["path"] == ["helpers.validate", "lib.parse"]


def test_duplicate_patch_module_cannot_hide_a_write(tmp_path):
    src = _project(tmp_path, "import patch\n" + APP)
    (tmp_path / "patch.py").write_text("pass\n")
    (src / "patch.py").write_text("import helpers as h\nh.validate = other\n")
    report = _review(tmp_path)
    assert report["injection_reviews"][0]["reasons"] == ["modified_provider"]
    assert not report["provider_path_reviews"]


def test_write_budget_exhaustion_abstains_without_retry(tmp_path, monkeypatch):
    src = _project(tmp_path)
    (src / "patch.py").write_text("import helpers\n" + "pass\n" * 150)
    monkeypatch.setattr(api, "_MAX_WRITE_WORK", 100)
    report = _review(tmp_path)
    assert report["injection_reviews"][0]["reasons"] == ["provider_write_limit"]
    assert not report["provider_path_reviews"]


def test_modified_provider_cli_has_no_stale_path(tmp_path):
    src = _project(tmp_path, "import patch\n" + APP)
    (src / "patch.py").write_text("def replacement(): pass\nimport helpers\nhelpers.validate = replacement\n")
    report = _cli(tmp_path, OVERVIEW, code=3)
    assert report["injection_reviews"][0]["reasons"] == ["modified_provider"]
    assert not report["provider_path_reviews"]


def test_reexported_module_write_cli_preserves_unaffected_provider(tmp_path):
    app = "import patch\n" + APP.replace("from helpers", "from helpers import audit\nfrom helpers").replace(
        "key=Depends(check)", "key=Depends(check), log=Depends(audit)"
    )
    src = _project(tmp_path, app, HELPERS + "def audit(): parse()\n")
    (src / "bridge.py").write_text("import helpers\n")
    (src / "patch.py").write_text("""from bridge import helpers as h
def replacement(): pass
h.validate = replacement
""")
    selected = _cli(tmp_path, [*OVERVIEW, "--handler", "api.submit", "--provider", "helpers.validate"], code=3)
    review = selected["provider_path_review"]
    assert review["status"] == "unknown" and review["reasons"] == ["modified_provider"]
    assert not review["path"]

    report = _cli(tmp_path, OVERVIEW, code=3)
    registration, = report["injection_reviews"]
    assert registration["status"] == "partial" and registration["reasons"] == ["modified_provider"]
    path, = report["provider_path_reviews"]
    assert path["path"] == ["helpers.audit", "lib.parse"]


def test_reexport_chain_only_tracks_captured_aliases(tmp_path):
    src = _project(tmp_path, "import patch\n" + APP)
    (src / "bridge.py").write_text("import helpers as origin\nshared = origin\n")
    (src / "relay.py").write_text("from bridge import shared as alias\n")
    patch = src / "patch.py"
    patch.write_text("from relay import alias\nalias.audit = other\n")
    assert _review(tmp_path)["provider_path_reviews"][0]["path"] == ["helpers.validate", "lib.parse"]
    patch.write_text("from relay import alias\nsetattr(alias, field, other)\n")
    _assert_unknown(tmp_path)
