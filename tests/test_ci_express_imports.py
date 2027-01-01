"""Run offline CI with an independently pinned Express import review."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from tests.test_ci import repo, run
from tests.test_express_imports import LIB, TYPED, VIA_JS, VIA_TS, _files, api


ROUTES = ["--routes", "express", "api.js", "app"]
TARGET = ["--route-target", "parse"]


def group(selection):
    return ["--route-import", selection["handler"], selection["target_source"],
            selection["source_sha256"], selection["target_sha256"], str(selection["target_start_byte"])]


@pytest.mark.parametrize("drift", [None, "source", "target_source", "offset"])
def test_offline_import_summary_preserves_gate_and_findings(repo, drift):
    selection = _files(repo)
    _check_review(repo, selection, drift)


@pytest.mark.parametrize("caller,library,ext,drift", [
    (VIA_JS, LIB, "js", None), (VIA_TS, TYPED, "ts", None),
    (VIA_JS, LIB, "js", "source"), (VIA_TS, TYPED, "ts", "target_source"),
    (VIA_JS.replace("submit(req)", "submit(prepare)"), LIB, "js", "shadow"),
    (VIA_TS.replace("parse(req);", "const parse = other; parse(req);"), TYPED, "ts", "shadow"),
])
def test_offline_helper_summary(repo, caller, library, ext, drift):
    selection = _files(repo, caller, library, ext)
    _check_review(repo, selection, drift, helper="prepare")


def _check_review(repo, selection, drift, helper=None):
    if drift == "offset":
        selection["target_start_byte"] += 1
    elif drift in ("source", "target_source"):
        path = repo / selection[drift]
        path.write_bytes(path.read_bytes() + b"\n")
    options = ["--fail-on", "high", "--routes", "express", selection["source"], "app"]
    via = ["--route-via", helper] if helper else []
    code, original, baseline = run(repo, *options)
    assert code == 1 and "express_import_review" not in baseline
    out = repo.parent / "review"
    result = subprocess.run(
        [sys.executable, "-B", "-m", "depreach", "ci", str(repo), "--offline",
         "--advisories", str(repo.parent / "db.json"), "--output", str(out),
         *options, *TARGET, *group(selection), *via],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=60)
    assert result.returncode == code, result.stderr
    summary = json.loads((out / "summary.json").read_bytes())
    review = summary.pop("express_import_review")
    assert review == api.review(repo, **selection, helper=helper)
    assert review["runtime_proven"] is False
    assert review["status"] == ("unknown" if drift else "path_found")
    if helper and not drift:
        assert [node["name"] for node in review["path"]] == ["submit", helper, "parse"]
        assert [call["caller"] for call in review["calls"]] == ["submit", helper]
        for field in ("source_sha256", "target_sha256"):
            assert review[field] == selection[field]
    assert summary == baseline
    assert (out / "findings.json").read_bytes() == (original / "findings.json").read_bytes()


@pytest.mark.parametrize("options", [[], ROUTES, [*ROUTES, *TARGET],
                                     ["--routes", "fastapi", "api.py", "app", "--route-target", "lib.parse"]])
def test_existing_modes_omit_import_field(repo, options):
    _files(repo)
    code, _, summary = run(repo, *options)
    assert code == 0 and "express_import_review" not in summary


@pytest.mark.parametrize("case", ["missing", "fastapi", "partial", "duplicate", "hash", "offset", "same"])
def test_bad_import_selection_fails_before_output(repo, case):
    pins = group(_files(repo))
    options = ROUTES + TARGET
    if case == "missing":
        options = ROUTES
    elif case == "fastapi":
        options = ["--routes", "fastapi", "api.py", "app", "--route-target", "lib.parse"]
    elif case == "partial":
        pins.pop()
    elif case == "duplicate":
        pins *= 2
    else:
        index, value = {"hash": (3, "A" * 64), "offset": (5, "-1"), "same": (2, "api.js")}[case]
        pins[index] = value
    with pytest.raises(SystemExit) as exc:
        run(repo, *options, *pins)
    assert exc.value.code == 2 and not (repo.parent / "out").exists()


@pytest.mark.parametrize("case", ["alone", "same_file", "fastapi", "duplicate", "invalid"])
def test_route_via_only_with_pinned_express(repo, case):
    pins = group(_files(repo, VIA_JS))
    via = ["--route-via", "prepare"]
    options = {
        "alone": via,
        "same_file": ROUTES + TARGET + via,
        "fastapi": ["--routes", "fastapi", "api.py", "app", "--route-target", "lib.parse"] + pins + via,
        "duplicate": ROUTES + TARGET + pins + via * 2,
        "invalid": ROUTES + TARGET + pins + ["--route-via", "obj.prepare"],
    }
    with pytest.raises(SystemExit) as exc:
        run(repo, *options[case])
    assert exc.value.code == 2 and not (repo.parent / "out").exists()
