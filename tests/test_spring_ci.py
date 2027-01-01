"""An explicit Spring finding selection cannot alter the original CI decision."""
import pytest

from scripts import ci
from tests.test_ci import read
from tests.test_fleet import offline
from tests.test_spring_annotations import _bytes, GET
from tests.test_spring_review import _scan

pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("gradle", [False, True])
@pytest.mark.parametrize("case", ["valid", "other", "empty", "conflict", "observe", "gap"])
def test_spring_ci_is_conditional_and_independent(tmp_path, gradle, case):
    options = dict(literal=True, mode="gap" if case == "gap" else "path")
    if case == "conflict":
        options["mappings"] = (GET, GET.replace("Get", "Post"))
    classes = {} if case == "empty" else {"client/Handler": _bytes(**options)}
    args, argv = _scan(tmp_path, classes, gradle=gradle)
    base = args["output"]
    if case == "observe":
        argv[argv.index("any")] = "never"
        base = tmp_path / "observed"
        assert ci.main([*argv[:-1], str(base)]) == 0
    original = read(base / "summary.json")
    assert "spring_entry_review" not in original
    selected = "0" * 64 if case == "other" else args["finding_id"]
    out = tmp_path / "selected"
    assert ci.main([*argv[:-1], str(out), "--spring-entry", selected]) == original["exit_code"]
    summary = read(out / "summary.json")
    for field in ("policy", "errors", "exit_code", "coverage", "findings_sha256"):
        assert summary[field] == original[field]
    assert summary["projects"][0]["jvm_calls"] == original["projects"][0]["jvm_calls"]
    for name in ("findings.json", "project-0001/findings.json", "results.sarif", "summary.md"):
        assert (base / name).read_bytes() == (out / name).read_bytes()
    result = summary["spring_entry_review"]
    assert result["runtime_proven"] is result["registration_proven"] is False
    assert result["is_reachable"] is None and "private-route" not in repr(result)
    if case in {"other", "conflict"}:
        assert result["status"] == "unknown" and not result["handlers"]
        assert result["reasons"] == ["spring_entry_review_unavailable"]
    elif case == "empty":
        assert result["status"] == "incomplete" and "no_supported_mapping" in result["reasons"]
    else:
        handler, = result["handlers"]
        assert result["fingerprint"] == selected and handler["name"] == "handle"
        assert handler["status"] == ("unknown" if case == "gap" else "path_found")
        if gradle:
            assert result["configuration"] == "runtimeClasspath"


@pytest.mark.parametrize("case", ["online", "repeat", "no_capture"])
def test_one_offline_selection(tmp_path, case):
    args, argv = _scan(tmp_path)
    option = ["--spring-entry", args["finding_id"]]
    if case == "repeat":
        argv.extend(option)
    elif case == "online":
        argv.remove("--offline")
    else:
        del argv[argv.index("--jvm-jars"):argv.index("--fail-on")]
    with pytest.raises(SystemExit) as exc:
        ci.main(argv + option)
    assert exc.value.code == 2
