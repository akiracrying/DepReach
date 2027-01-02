from copy import deepcopy
import json

import pytest

from scripts import go_http_batch as batch
from scripts.go_entry_review import Review
from tests.test_ci_go_list import offline
from tests.test_go_http_review import _case_args

pytestmark = pytest.mark.usefixtures("offline")


def _inputs(root):
    args = _case_args(root)
    capture = Review(args.inventory, args.go_calls, args.go_reviewed_targets, args.report)
    project, = json.loads((args.report / "summary.json").read_bytes())["projects"]
    row, = json.loads((args.report / "findings.json").read_bytes())
    return args.inventory, capture, project, row


@pytest.mark.parametrize("kind", ["match", "alias", "duplicate", "other", "replacement", "version"])
def test_selection(tmp_path, kind):
    path, capture, project, row = _inputs(tmp_path)
    rows = [row]
    if kind == "alias":
        row["source_records"][0]["matched"] = False
    if kind == "duplicate":
        rows.append(deepcopy(row))
    if kind == "other":
        row["purl"] += "0"
    if kind == "replacement":
        project["completeness"] = "partial"
        project["inventory_reasons"] = ["go_list_replacement"]
    if kind == "version":
        row["installed_version"] = "v9.0.0"
    before = deepcopy(rows)
    results = list(batch.select(path, capture, project, rows))
    assert rows == before and len(results) == len(rows)
    for _, target, gap in results:
        assert bool(target) == (kind == "match")
        assert bool(gap) == (kind != "match")


def test_mixed_and_bounded(tmp_path, monkeypatch):
    from scripts.build_calls import Inputs
    from tests.test_go_http_review import _replace

    args = _case_args(tmp_path)
    data = json.loads(args.discovery.read_bytes())
    data["entries"].append(dict(data["entries"][0], symbol="Dynamic", line=30))
    _replace(args, data)
    project, = json.loads((args.report / "summary.json").read_bytes())["projects"]
    row, = json.loads((args.report / "findings.json").read_bytes())
    rows = [row, dict(row, fingerprint="a" * 64, purl="pkg:golang/example.org/absent@v1.0.0")]
    monkeypatch.setattr(batch, "MAX_PAIRS", 1)
    result = batch.review(args, Inputs(args.inventory.parent, args.report), project, rows)
    first, missing = result["findings"]
    assert result["eligible"] == result["pairs"] == result["omitted_pairs"] == 1
    assert first["results"][0]["status"] == "path_found" and first["reasons"] == ["handler_limit"]
    assert missing["reasons"] == ["no_unique_review"] and not missing["results"]
    assert result["application"][data["source"]["file"]] == data["source"]["sha256"]


def test_batch_cli(tmp_path, capsys):
    from scripts.go_http_review import main
    from tests.test_go_http_review import _argv

    args = _case_args(tmp_path)
    fingerprint = args.fingerprint
    del args.fingerprint
    argv = _argv(args) + ["--batch"]
    capsys.readouterr()
    assert main(argv) == 0
    assert "Reviewed pairs: 1" in capsys.readouterr().out
    assert main(argv + ["--json"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"][0]["fingerprint"] == fingerprint
    with pytest.raises(SystemExit):
        main(argv + ["--fingerprint", fingerprint])
    (args.report / "findings.json").write_bytes(b"[]")
    assert main(argv) == 4


@pytest.mark.parametrize("stale", [False, True])
def test_ci(tmp_path, stale):
    from scripts import ci
    from tests.test_go_entry_ci import _scan

    args = _case_args(tmp_path)
    case = dict(path=args.inventory, calls=args.go_calls, catalog=args.go_reviewed_targets)
    base, out = tmp_path / "before", tmp_path / "after"
    assert ci.main(_scan(case, base)) == 1
    if stale:
        next(args.application.iterdir()).write_bytes(b"changed")
    flags = ["--go-http", str(args.application), str(args.discovery), args.discovery_sha256]
    assert ci.main(_scan(case, out) + flags) == 1
    assert (base / "findings.json").read_bytes() == (out / "findings.json").read_bytes()
    before = json.loads((base / "summary.json").read_bytes())
    after = json.loads((out / "summary.json").read_bytes())
    assert "go_http_review" not in before
    for key in ("projects", "policy", "exit_code"):
        assert before[key] == after[key]
    item = after["go_http_review"]
    if stale:
        assert item["status"] == "unknown" and not item["findings"]
    else:
        assert item["findings"][0]["results"][0]["status"] == "path_found"
