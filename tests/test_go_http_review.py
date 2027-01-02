"""Exercise trusted HTTP artifact binding without invoking Go."""
from argparse import Namespace
import hashlib
import json

import pytest

from scripts import go_http_review
from tests.test_ci_go_list import offline
from tests.test_go_entry_review import _case

pytestmark = pytest.mark.usefixtures("offline")


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _case_args(root):
    case = _case(root, peers=True)
    source = {key: case[key] for key in ("package", "file", "sha256")}
    app = root / "application"
    app.mkdir()
    (app / source["file"]).write_bytes(source["package"].encode())
    data = dict(schema_version=1, calls_sha256=_digest(case["calls"]), source=source,
                entries=[dict(source, symbol="Handle", line=10, registration_line=5, mux="default")],
                reasons=[], registration_proven=False)
    artifact = root / "http.json"
    artifact.write_text(json.dumps(data))
    return Namespace(inventory=case["path"], report=case["output"], go_calls=case["calls"],
                     go_reviewed_targets=case["catalog"], application=app, discovery=artifact,
                     fingerprint=case["finding"]["fingerprint"], discovery_sha256=_digest(artifact),
                     summary_sha256=_digest(case["output"] / "summary.json"))


def test_binding(tmp_path):
    args = _case_args(tmp_path)
    _, capture, row, target, data = go_http_review.bind(args)
    assert capture.calls_sha256 == data["calls_sha256"]
    assert target["symbol"] == "Writer.Encode" and target["purl"] == row["purl"]
    assert "go-import:" + target["package"] in row["component_refs"]


@pytest.mark.parametrize("case", ["signature", "source", "calls", "summary", "finding", "line", "inventory"])
def test_substitution(tmp_path, case):
    args = _case_args(tmp_path)
    if case == "signature":
        args.discovery_sha256 = "0" * 64
    elif case == "line":
        artifact = json.loads(args.discovery.read_bytes())
        artifact["entries"][0]["line"] = 20
        args.discovery.write_text(json.dumps(artifact))
        args.discovery_sha256 = _digest(args.discovery)
    else:
        path = {"calls": args.go_calls, "summary": args.report / "summary.json",
                "finding": args.report / "findings.json", "inventory": args.inventory,
                "source": next(args.application.iterdir())}[case]
        path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(ValueError):
        go_http_review.bind(args)


def _replace(args, data):
    args.discovery.write_text(json.dumps(data))
    args.discovery_sha256 = _digest(args.discovery)


def test_separate_http_paths(tmp_path):
    args = _case_args(tmp_path)
    before = (args.report / "findings.json").read_bytes()
    data = json.loads(args.discovery.read_bytes())
    pin, = data["entries"]
    data["entries"].extend([dict(pin, symbol="Idle", line=20), dict(pin, symbol="Dynamic", line=30),
                            dict(pin, registration_line=6)])
    data["reasons"] = ["unresolved_registration"]
    _replace(args, data)
    report = go_http_review.evaluate(args)
    found, idle, dynamic = report["results"]
    assert [r["status"] for r in report["results"]] == ["path_found", "no_path_found", "unknown"]
    assert [s["symbol"] for s in found["witnesses"][0]["steps"]] == ["Handle", "Run", "Forward", "Writer.Encode"]
    assert len(found["registrations"]) == 2 and dynamic["reasons"] == ["reflection"]
    assert report["reasons"] == ["unresolved_registration"] and not report["runtime_proven"]
    assert (args.report / "findings.json").read_bytes() == before


def test_bounded(tmp_path, monkeypatch):
    args = _case_args(tmp_path)
    data = json.loads(args.discovery.read_bytes())
    data["entries"].append(dict(data["entries"][0], symbol="Idle", line=20))
    _replace(args, data)
    monkeypatch.setattr(go_http_review.go_entry_review, "MAX_ENTRIES", 1)
    report = go_http_review.evaluate(args)
    assert report["omitted"] == 1 and report["reasons"] == ["handler_limit"]
    data["entries"] = []
    _replace(args, data)
    assert go_http_review.evaluate(args)["reasons"] == ["no_supported_candidates"]


def _argv(args):
    result = [str(args.inventory)]
    for name, value in vars(args).items():
        if name != "inventory":
            result.extend(["--" + name.replace("_", "-"), str(value)])
    return result


def test_cli(tmp_path, capsys):
    args = _case_args(tmp_path)
    capsys.readouterr()
    argv = _argv(args)
    assert go_http_review.main(argv) == 0
    text = capsys.readouterr().out
    assert "path_found" in text and "unproven" in text and len(text) < 400
    assert go_http_review.main(argv + ["--json"]) == 0
    assert json.loads(capsys.readouterr().out) == go_http_review.evaluate(args)
    args.discovery.unlink()
    assert go_http_review.main(argv + ["--json"]) == 4
    captured = capsys.readouterr()
    assert not captured.out and captured.err.strip() == "Invalid or unavailable Go HTTP evidence"
    with pytest.raises(SystemExit):
        go_http_review.main(argv + ["--summary-sha256", args.summary_sha256])


def test_compare(tmp_path):
    from copy import copy

    args = _case_args(tmp_path)
    other = copy(args)
    other.discovery = tmp_path / "second.json"
    data = json.loads(args.discovery.read_bytes())
    _replace(other, data)
    assert not go_http_review.compare(args, other)["selection_changed"]
    data["entries"][0]["mux"] = "custom"
    _replace(other, data)
    assert go_http_review.compare(args, other)["selection_changed"]
    data["entries"] = []
    _replace(other, data)
    report = go_http_review.compare(args, other)
    assert report["coverage_incomplete"] and not report["evidence_changes"]
    other.discovery.write_bytes(b"{}")
    with pytest.raises(ValueError):
        go_http_review.compare(args, other)


def test_compare_target_and_path(tmp_path, monkeypatch):
    from copy import deepcopy

    report = go_http_review.evaluate(_case_args(tmp_path))
    monkeypatch.setattr(go_http_review, "evaluate", lambda r: r)
    other = deepcopy(report)
    other["results"][0].update(status="no_path_found", witnesses=[])
    assert go_http_review.compare(report, other)["evidence_changes"][0]["symbol"] == "Handle"
    other["target"]["symbol"] = "Different"
    with pytest.raises(ValueError):
        go_http_review.compare(report, other)


def test_one_sided_dynamic_coverage(tmp_path):
    from copy import copy

    args = _case_args(tmp_path)
    other = copy(args)
    other.discovery = tmp_path / "extended.json"
    data = json.loads(args.discovery.read_bytes())
    data["entries"].append(dict(data["entries"][0], symbol="Idle", line=20))
    _replace(other, data)
    assert not go_http_review.compare(args, other)["coverage_incomplete"]
    data["entries"].append(dict(data["entries"][0], symbol="Dynamic", line=30))
    _replace(other, data)
    for pair in ((args, other), (other, args)):
        result = go_http_review.compare(*pair)
        assert result["selection_changed"] and result["coverage_incomplete"]
        assert not result["evidence_changes"]
