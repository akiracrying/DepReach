"""An optional application method cannot affect CI policy or main evidence."""
import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_fleet import offline
from tests.test_jvm_entry_review import _fixture, _digest

pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("gradle", [False, True])
@pytest.mark.parametrize("case", ["valid", "class", "overload", "fingerprint", "stale", "gap"])
def test_conditional_entry_preserves_policy_and_main(tmp_path, gradle, case):
    args, argv = _fixture(tmp_path, gradle=gradle, mode="gap" if case == "gap" else "path")
    baseline = args["output"]
    original = read(baseline / "summary.json")
    assert "jvm_entry_review" not in original
    pin = args["pin"]
    if case == "class":
        pin["class_sha256"] = "0" * 64
    elif case == "overload":
        pin["descriptor"] = "(J)V"
    elif case == "fingerprint":
        pin["fingerprint"] = "0" * 64
    file = write(tmp_path / "entry.json", {"schema_version": 1, "entry": pin})
    digest = "0" * 64 if case == "stale" else _digest(file)
    out = tmp_path / "selected"
    assert ci.main([*argv[:-1], str(out), "--jvm-entry", str(file), digest]) == original["exit_code"] == 1
    summary = read(out / "summary.json")
    result = summary["jvm_entry_review"]
    for field in ("policy", "errors", "findings_sha256", "coverage", "exit_code"):
        assert summary[field] == original[field]
    assert summary["projects"][0]["jvm_calls"] == original["projects"][0]["jvm_calls"]
    assert (out / "findings.json").read_bytes() == (baseline / "findings.json").read_bytes()
    assert result["runtime_proven"] is result["registration_proven"] is False
    assert result["is_reachable"] is None
    if case == "valid":
        assert result["status"] == "path_found" and result["selection_sha256"] == digest
        assert result["witnesses"][0]["steps"][0]["name"] == "handle"
        if gradle:
            assert result["configuration"] == "runtimeClasspath"
    elif case == "gap":
        assert result["status"] == "unknown" and result["reasons"] == ["unresolved_call"]
    else:
        assert result["status"] == "unknown" and not result["witnesses"]
        assert result["reasons"] == ["jvm_entry_review_unavailable"]


@pytest.mark.parametrize("case", ["repeat", "online", "no_jars"])
def test_dedicated_offline_options_only(tmp_path, case):
    _, argv = _fixture(tmp_path)
    option = ["--jvm-entry", str(tmp_path / "entry.json"), "a" * 64]
    if case == "repeat":
        argv.extend(option)
    elif case == "online":
        argv.remove("--offline")
    else:
        del argv[argv.index("--jvm-jars"):argv.index("--fail-on")]
    with pytest.raises(SystemExit) as exc:
        ci.main(argv + option)
    assert exc.value.code == 2
