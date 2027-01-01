"""Automatic Spring review is opt-in and separate from CI policy."""
import pytest

from scripts import ci
from tests.test_ci import read
from tests.test_fleet import offline
from tests.test_spring_annotations import _bytes, GET
from tests.test_spring_auto import _mixed

pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("gradle,case", [(g, c) for g in (False, True) for c in ("valid", "observe", "conflict")]
                         + [(False, "ambiguous"), (True, "empty")])
def test_auto_ci_does_not_change_default_reports(tmp_path, gradle, case):
    classes = {} if case == "empty" else None
    if case == "conflict":
        classes = {"client/Handler": _bytes(mappings=(GET, GET.replace("Get", "Patch")))}
    args, argv = _mixed(tmp_path, gradle=gradle, ambiguous=case == "ambiguous", classes=classes)
    base = args["output"]
    if case == "observe":
        argv[argv.index("any")] = "never"
        base = tmp_path / "observe"
        assert ci.main([*argv[:-1], str(base)]) == 0
    original = read(base / "summary.json")
    assert "spring_auto_review" not in original
    out = tmp_path / "auto"
    assert ci.main([*argv[:-1], str(out), "--spring-auto"]) == original["exit_code"]
    summary = read(out / "summary.json")
    assert "spring_entry_review" not in summary
    for field in ("policy", "errors", "exit_code", "coverage", "findings_sha256"):
        assert summary[field] == original[field]
    assert summary["projects"][0]["jvm_calls"] == original["projects"][0]["jvm_calls"]
    for name in ("findings.json", "project-0001/findings.json", "results.sarif", "summary.md"):
        assert (base / name).read_bytes() == (out / name).read_bytes()
    result = summary["spring_auto_review"]
    assert result["runtime_proven"] is result["registration_proven"] is False
    if case == "conflict":
        assert result["status"] == "unknown" and not result["findings"]
        assert result["reasons"] == ["spring_auto_review_unavailable"]
    elif case == "empty":
        assert "no_supported_mapping" in result["reasons"]
    else:
        assert result["totals"]["total"] == 3 and result["totals"]["unavailable"] == 1
        assert result["totals"]["eligible"] == (1 if case == "ambiguous" else 2)
        assert result["findings"][0]["handlers"][0]["status"] == "path_found"


@pytest.mark.parametrize("case", ["manual", "repeat", "no_capture", "online", "jvm"])
def test_auto_requires_dedicated_offline_scan(tmp_path, case):
    _, argv = _mixed(tmp_path)
    if case == "manual":
        argv.extend(["--spring-entry", "0" * 64])
    elif case == "jvm":
        argv.extend(["--jvm-entry", "unused.json", "0" * 64])
    elif case == "repeat":
        argv.append("--spring-auto")
    elif case == "online":
        argv.remove("--offline")
    else:
        del argv[argv.index("--jvm-jars"):argv.index("--fail-on")]
    with pytest.raises(SystemExit) as exc:
        ci.main([*argv, "--spring-auto"])
    assert exc.value.code == 2
