"""An explicitly pinned optional Go review cannot change the CI decision."""
import hashlib
import json

import pytest

from scripts import ci
from tests.test_ci import read
from tests.test_ci_go_list import offline
from tests.test_go_entry_compare import _batch, _selection

pytestmark = pytest.mark.usefixtures("offline")


def _scan(args, out):
    return [str(args["path"].parent), "--offline", "--advisories", str(out.parent / "osv.json"),
            "--go-calls", str(args["calls"]), "--go-reviewed-targets", str(args["catalog"]),
            "--fail-on", "any", "--require-complete", "-o", str(out)]


@pytest.mark.parametrize("case", ["valid", "build", "digest", "finding", "multiple", "missing", "unknown"])
def test_optional_entry_never_changes_main_or_policy(tmp_path, case):
    args = _batch(tmp_path)
    base = tmp_path / "baseline"
    assert ci.main(_scan(args, base)) == 1
    original = read(base / "summary.json")
    assert "go_entry_review" not in original
    data = _selection(args)
    if case != "multiple":
        data["entries"] = [data["entries"][-1 if case == "unknown" else 0]]
    if case == "build":
        data["calls_sha256"] = "0" * 64
    if case == "finding":
        data["fingerprint"] = "1" * 64
    selection = tmp_path / "entry.json"
    raw = json.dumps(data).encode()
    if case != "missing":
        selection.write_bytes(raw)
    digest = "f" * 64 if case == "digest" else hashlib.sha256(raw).hexdigest()
    out = tmp_path / "selected"
    assert ci.main([*_scan(args, out), "--go-entry", str(selection), digest]) == 1
    summary = read(out / "summary.json")
    result = summary["go_entry_review"]
    for field in ("policy", "exit_code", "findings_sha256", "errors"):
        assert summary[field] == original[field]
    assert (out / "findings.json").read_bytes() == (base / "findings.json").read_bytes()
    assert summary["projects"][0]["go_calls"] == original["projects"][0]["go_calls"]
    assert result["runtime_proven"] is result["registration_proven"] is False
    assert result["is_reachable"] is None
    if case in {"valid", "unknown"}:
        assert result["entry"] == data["entries"][0]
        assert result["selection_sha256"] == digest
        assert result["status"] == ("path_found" if case == "valid" else "unknown")
        assert result["reasons"] == ([] if case == "valid" else ["reflection"])
    else:
        assert result["status"] == "unknown" and not result["witnesses"]
        assert result["reasons"] == ["go_entry_review_unavailable"]


@pytest.mark.parametrize("case", ["online", "repeat", "no_capture"])
def test_entry_requires_one_dedicated_offline_review(tmp_path, case):
    argv = _scan(_batch(tmp_path), tmp_path / "invalid")
    option = ["--go-entry", "entry.json", "a" * 64]
    if case == "online":
        argv.remove("--offline")
    elif case == "no_capture":
        del argv[argv.index("--go-calls"):argv.index("--fail-on")]
    else:
        argv.extend(option)
    with pytest.raises(SystemExit) as exc:
        ci.main(argv + option)
    assert exc.value.code == 2
