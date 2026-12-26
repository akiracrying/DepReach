"""The capability query is independent of scanning and installed optional extras."""
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from scripts import capabilities
from scripts.capability_data import CAPABILITIES
from tests.adapter_cases import CASES
from tests.adapter_matrix import Controls


def test_installed_route_is_offline_and_does_not_inspect_the_current_project(tmp_path, monkeypatch, capsys):
    import depreach

    def unexpected(*args, **kwargs):
        pytest.fail("No network, source inspection or external tools")

    (tmp_path / "Cargo.lock").write_text("private-input", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("socket.socket.connect", unexpected)
    monkeypatch.setattr("subprocess.Popen", unexpected)
    monkeypatch.setattr("scripts.ci.discover", unexpected)
    monkeypatch.setattr(sys, "argv", ["depreach", "capabilities", "--calls", "--format", "json"])
    assert depreach.main() == 0
    captured = capsys.readouterr()
    assert not captured.err and "private-input" not in captured.out
    report = json.loads(captured.out)
    assert report["schema"] == 1
    assert {row["id"] for row in report["adapters"]} == set(CASES)
    assert all(row["calls"] and row["review_flags"] for row in report["adapters"])


def test_plain_output_distinguishes_selected_builds_from_repair_inputs(capsys):
    assert capabilities.main([]) == 0
    output = capsys.readouterr().out
    assert "Gemfile.lock" in output and "gradle.lockfile" in output
    assert capabilities.main(["go"]) == 0
    selected = capsys.readouterr().out
    assert "--go-calls" in selected and "No supported automatic repair" in selected
    assert capabilities.main(["gomod"]) == 0
    plain = capsys.readouterr().out
    assert "go.sum" in plain and "--go-calls" not in plain
    assert capabilities.main(["ruby", "--calls"]) == 0
    assert "depreach[ruby]" in capsys.readouterr().out


@pytest.mark.parametrize("argv", [["gradle", "--calls"], ["absent"], ["--format", "xml"]])
def test_bad_filter_does_not_emit_a_successful_empty_report(argv, capsys):
    with pytest.raises(SystemExit) as exc:
        capabilities.main(argv)
    assert exc.value.code == 2 and not capsys.readouterr().out


@pytest.mark.parametrize("format,needle", [
    ("text", "Gemfile.lock"), ("json", '"schema": 1'), ("markdown", "# DepReach capabilities"),
    ("html", "Gemfile.lock"),
])
def test_export_requires_a_fresh_file(tmp_path, format, needle, capsys):
    path = tmp_path / "capabilities"
    argv = ["ruby", "--format", format, "-o", str(path)]
    assert capabilities.main(argv) == 0 and not capsys.readouterr().out
    value = path.read_text(encoding="utf-8")
    assert needle in value and "Cargo.lock" not in value
    with pytest.raises(SystemExit) as exc:
        capabilities.main(["go", "-o", str(path)])
    assert exc.value.code == 2 and path.read_text(encoding="utf-8") == value


def test_documented_matrix_is_generated_from_the_installed_catalog():
    path = Path(__file__).resolve().parents[1] / "docs/CAPABILITIES.md"
    assert path.read_text(encoding="utf-8") == capabilities.markdown(CAPABILITIES, local=True) + "\n"


@pytest.mark.parametrize("format", ["text", "markdown", "html"])
def test_redirected_bytes_remain_utf8_with_a_legacy_code_page(monkeypatch, format):
    stream = io.TextIOWrapper(io.BytesIO(), encoding="cp437")
    monkeypatch.setattr(sys, "stdout", stream)
    assert capabilities.main(["jvm", "--format", format]) == 0
    stream.flush()
    assert "maven-deps.json" in stream.buffer.getvalue().decode("utf-8")


def _simulate(*, missing=(), changed=None, code=0):
    controls = Controls(CASES)
    for node in controls.cases:
        if node in missing:
            continue
        for phase in ("setup", "call", "teardown"):
            outcome = (changed or {}).get((node, phase), "passed")
            controls.pytest_runtest_logreport(SimpleNamespace(nodeid=node, when=phase, outcome=outcome))
    return controls.report(code)


def test_authored_controls_distinguish_abstentions_and_unexecuted_cases():
    assert set(CASES) == {row["id"] for row in CAPABILITIES if row["calls"]}
    report = _simulate()
    assert report["passed"] and report["totals"]["denominator"] == 4 * len(CASES)
    assert report["adapters"]["python"]["abstentions"] == 2
    assert report["adapters"]["python"]["excluded"] == 1
    assert report["adapters"]["ruby"]["decisions"] == 2
    node, missing, skipped, broken = [case[0] for case in CASES["ruby"].values()]
    partial = _simulate(missing=[missing], changed={(node, "call"): "failed", (skipped, "call"): "skipped",
                                                   (broken, "teardown"): "failed"})
    assert not partial["passed"]
    assert partial["adapters"]["ruby"] == {
        "denominator": 4, "decisions": 0, "abstentions": 0, "excluded": 0, "errors": 1, "failed": 1, "skipped": 2,
    }
    assert not _simulate(code=3)["passed"]
    with pytest.raises(ValueError):
        Controls({"ruby": CASES["ruby"], "duplicate": CASES["ruby"]})


def test_missing_adapter_and_relabelled_abstention_are_rejected():
    with pytest.raises(ValueError):
        Controls({key: value for key, value in CASES.items() if key != "ruby"})
    node, _, description = CASES["python"]["negative"]
    changes = {"negative": (node, "no_path_found", description)}
    with pytest.raises(ValueError):
        Controls({**CASES, "python": {**CASES["python"], **changes}})
