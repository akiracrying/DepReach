"""A conditional .NET review never changes the executable entry or policy."""
import pytest

from scripts import ci
from tests.test_ci import read
from tests.test_dotnet_entry_review import _inputs, _scan, _selection
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("case", ["valid", "stale", "overload", "missing", "digest", "gap", "observe"])
def test_optional_review_is_independent(tmp_path, case):
    args, argv = _scan(tmp_path, "virtual_dispatch" if case == "gap" else "copies")
    policy = [] if case == "observe" else ["--fail-on", "any", "--require-complete"]
    baseline, out = tmp_path / "baseline", tmp_path / "selected"
    expected = 0 if case == "observe" else 1
    assert ci.main([*argv[:-1], str(baseline), *policy]) == expected
    original = read(baseline / "summary.json")
    assert "dotnet_entry_review" not in original
    if case == "stale":
        args["pin"]["il_sha256"] = "0" * 64
    elif case == "overload":
        args["pin"]["signature"] = "instance Void(String)"
    file, digest = _selection(tmp_path, args)
    if case == "missing":
        file = tmp_path / "absent.json"
    elif case == "digest":
        digest = "f" * 64
    assert ci.main([*argv[:-1], str(out), *policy, "--dotnet-entry", str(file), digest]) == expected
    summary = read(out / "summary.json")
    result = summary["dotnet_entry_review"]
    for field in ("policy", "errors", "exit_code", "coverage", "findings_sha256"):
        assert summary[field] == original[field]
    assert summary["projects"][0]["dotnet_calls"] == original["projects"][0]["dotnet_calls"]
    for name in ("findings.json", "project-0001/findings.json", "results.sarif", "summary.md"):
        assert (baseline / name).read_bytes() == (out / name).read_bytes()
    assert result["runtime_proven"] is result["registration_proven"] is False
    assert result["is_reachable"] is None
    if case in {"valid", "observe"}:
        assert result["status"] == "path_found" and result["selection_sha256"] == digest
        assert result["witnesses"][0]["component_ref"] == args["component_ref"]
    elif case == "gap":
        assert result["status"] == "unknown" and result["reasons"] == ["virtual_dispatch"]
    else:
        assert result["status"] == "unknown" and result["witnesses"] == []
        assert result["reasons"] == ["dotnet_entry_review_unavailable"]


@pytest.mark.parametrize("case", ["repeat", "online", "no_capture"])
def test_only_dedicated_offline_scans(tmp_path, case):
    _, argv = _inputs(tmp_path)
    option = ["--dotnet-entry", "entry.json", "a" * 64]
    if case == "repeat":
        argv.extend(option)
    elif case == "online":
        argv.remove("--offline")
    else:
        del argv[argv.index("--dotnet-il"):argv.index("-o")]
    with pytest.raises(SystemExit) as exc:
        ci.main(argv + option)
    assert exc.value.code == 2
