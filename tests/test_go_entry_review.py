"""Exercise conditional entries without a checkout, Go toolchain or network."""
from copy import deepcopy

import hashlib
import json

import pytest

from scripts import ci
from scripts.go_entry_review import main, review
from tests.test_ci import read
from tests.test_ci_go_calls import _save
from tests.test_ci_go_list import _APP, _CODEC, _HELPER, offline
from tests.test_go_capture import _fixture

pytestmark = pytest.mark.usefixtures("offline")


def _case(root, *, connected=True, gaps=(), ambiguous=False, peers=False):
    records, calls, catalog = _fixture()
    main, _, _, codec = calls["functions"]
    source = next(item for item in calls["files"] if item["package"] == _APP)
    handler = dict(main, symbol="Handle", line=10, gaps=list(gaps),
                   calls=[dict(main["calls"][0], line=11)] if connected else [])
    main["calls"] = []
    calls["functions"].append(handler)
    if peers:
        calls["functions"].extend([dict(main, symbol="Idle", line=20),
                                   dict(main, symbol="Dynamic", line=30, gaps=["reflection"])])
    if ambiguous:
        calls["functions"].append(dict(codec, symbol="Other", line=20))
        catalog["targets"].append(dict(catalog["targets"][0], symbol="Other", line=20))
    assert ci.main(_save(root, records, calls, catalog)) == 0
    out = root / "report"
    project, = read(out / "summary.json")["projects"]
    finding, = read(out / "findings.json")
    return dict(path=root / "inventory/go-deps.json", calls=root / "calls.json",
                catalog=root / "review.json", output=out, project=project, finding=finding,
                symbol="Handle", line=10, **source)


@pytest.mark.parametrize("connected,gaps,status", [
    (True, [], "path_found"), (True, ["reflection"], "path_found"),
    (False, [], "no_path_found"), (False, ["interface_dispatch"], "unknown"),
])
def test_conditional_entry_is_separate_from_main(tmp_path, connected, gaps, status):
    args = _case(tmp_path, connected=connected, gaps=gaps)
    original = deepcopy(args)
    result = review(**args)
    assert args == original
    assert args["finding"]["go_call_evidence"]["status"] == "no_path_found"
    assert result["status"] == status and result["reasons"] == gaps
    assert result["registration_proven"] is result["runtime_proven"] is False
    assert result["is_reachable"] is None
    assert result["target"]["package"] == _CODEC
    assert result["fingerprint"] == args["finding"]["fingerprint"]
    if connected:
        witness, = result["witnesses"]
        assert witness["component_ref"] == "go-import:" + _CODEC
        assert [s["symbol"] for s in witness["steps"]] == ["Handle", "Run", "Forward", "Writer.Encode"]
        assert witness["steps"][0]["call_line"] == 11
    else:
        assert not result["witnesses"]


@pytest.mark.parametrize("case", [
    "dependency", "helper", "file", "line", "float", "sha256", "ambiguous", "catalog",
    "component_refs", "dependency_paths", "installed_version", "cve", "fingerprint", "main",
])
def test_reject_mismatched_entry_target_or_finding(tmp_path, case):
    args = _case(tmp_path, ambiguous=case == "ambiguous")
    if case in {"dependency", "helper", "main"}:
        package, symbol = {"dependency": (_CODEC, "Writer.Encode"), "helper": (_HELPER, "Run"),
                           "main": (_APP, "main")}[case]
        args.update(next(f for f in read(args["calls"])["files"] if f["package"] == package),
                    symbol=symbol, line=3)
    elif case in {"line", "float"}:
        args["line"] = 10.0 if case == "float" else 11
    elif case in {"file", "sha256"}:
        args[case] = "0" * 64
    elif case == "catalog":
        args["catalog"].write_bytes(args["catalog"].read_bytes() + b" ")
    elif case == "dependency_paths":
        args["finding"][case][0]["steps"][0]["from"] = "other"
    elif case != "ambiguous":
        args["finding"][case] = [] if case == "component_refs" else "other"
    with pytest.raises(ValueError, match="Invalid Go entry review"):
        review(**args)


def _argv(args):
    return [str(args["path"]), "--report", str(args["output"]), "--go-calls", str(args["calls"]),
            "--go-reviewed-targets", str(args["catalog"]), "--fingerprint", args["finding"]["fingerprint"],
            "--package", args["package"], "--symbol", args["symbol"], "--file", args["file"],
            "--line", str(args["line"]), "--sha256", args["sha256"]]


def test_local_cli_keeps_main_report_intact(tmp_path, capsys):
    args = _case(tmp_path)
    files = [args["output"] / name for name in ("summary.json", "findings.json")]
    before = [path.read_bytes() for path in files]
    capsys.readouterr()
    assert main(_argv(args)) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == review(**args)
    assert result["status"] == "path_found" and result["registration_proven"] is False
    assert [path.read_bytes() for path in files] == before


@pytest.mark.parametrize("case", [
    "provider", "input_sha256", "entry", "goarch", "tags", "cgo", "wrong_target",
    "wrong_fingerprint", "duplicate_finding", "duplicate_project", "missing_binding",
])
def test_local_cli_rejects_unbound_evidence(tmp_path, case, capsys):
    args = _case(tmp_path)
    argv = _argv(args)
    report = args["output"]
    summary = read(report / "summary.json")
    project, = summary["projects"]
    if case in {"provider", "input_sha256"}:
        project[case] = "unrelated"
    elif case == "missing_binding":
        del project["input_sha256"]
    elif case == "entry":
        project["go_calls"]["entry"] = _HELPER
    elif case in {"goarch", "tags", "cgo"}:
        project["go_calls"]["build"][case] = {"goarch": "arm64", "tags": [], "cgo": 0}[case]
    elif case == "wrong_target":
        catalog = read(args["catalog"])
        catalog["targets"][0]["advisory"] = "OTHER"
        args["catalog"].write_text(json.dumps(catalog), encoding="utf-8")
        project["go_calls"]["review_sha256"] = hashlib.sha256(args["catalog"].read_bytes()).hexdigest()
    elif case == "wrong_fingerprint":
        argv[argv.index("--fingerprint") + 1] = "a" * 64
    elif case == "duplicate_finding":
        (report / "findings.json").write_text(json.dumps([args["finding"]] * 2), encoding="utf-8")
        summary["findings_sha256"] = hashlib.sha256((report / "findings.json").read_bytes()).hexdigest()
    elif case == "duplicate_project":
        summary["projects"].append(project)
    (report / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    capsys.readouterr()
    assert main(argv) == 4
    out, err = capsys.readouterr()
    assert not out and err.strip() == "Invalid Go entry review"


@pytest.mark.parametrize("case", ["missing", "stale", "whitespace", "substitution"])
def test_verify_original_findings_bytes_before_selection(tmp_path, capsys, case):
    args = _case(tmp_path)
    summary_path = args["output"] / "summary.json"
    findings = args["output"] / "findings.json"
    summary = read(summary_path)
    assert summary["findings_sha256"] == hashlib.sha256(findings.read_bytes()).hexdigest()
    if case == "missing":
        del summary["findings_sha256"]
    elif case == "stale":
        summary["findings_sha256"] = "0" * 64
    elif case == "whitespace":
        findings.write_bytes(findings.read_bytes() + b" ")
    else:
        row = args["finding"]
        row["description"] = "Substituted"
        findings.write_text(json.dumps([row]), encoding="utf-8")
    summary_path.write_text(json.dumps(summary), encoding="utf-8")
    capsys.readouterr()
    assert main(_argv(args)) == 4
    assert capsys.readouterr().out == ""
