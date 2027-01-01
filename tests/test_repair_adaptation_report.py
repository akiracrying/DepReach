"""Compare the selection and rescan using independently simulated host inputs."""
import pytest

from scripts import repair_adaptation_report as api
from tests.test_ci import repo
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_adaptation import SOURCE, failed
from tests.test_repair_adaptation_checks import results
from tests.test_repair_adaptation_preview import command
from tests.test_repair_adaptation_rescan import fresh
from tests.test_repair_adaptation_selection import approved, selection_command


pytestmark = pytest.mark.usefixtures("offline")


def options(argv):
    return {flag[2:].replace("-", "_"): value for flag, value in zip(argv[::2], argv[1::2])}


def operator(tmp_path, approved):
    args = selection_command(tmp_path, approved)
    selected = options(args)
    selected["recipe"] = [selected["recipe"]]
    return selected, args + ["--destination", str(tmp_path / "attempt-trial-1")]


@pytest.fixture
def comparison(tmp_path, approved, command):
    selected, args = operator(tmp_path, approved)
    assert api.selection.main(args) == 0
    return dict(selected=selected, verification=dict(options(command), destination=args[-1]))


def test_distinguish_states(tmp_path, approved, command):
    selected, args = operator(tmp_path, approved)
    assert api.compare(selected=selected)["state"] == "no_change"
    assert api.selection.main(args) == 0
    assert api.compare(selected=selected)["state"] == "pending_verification"
    before = snapshot(tmp_path)
    verified = api.compare(selected=selected, verification=dict(options(command), destination=args[-1]))
    assert verified["state"] == "comparison_passed" and verified["operator_approval"] == "pending"
    assert verified["transitive_closure"] == "unproven" and verified["original_risk"] == "open"
    assert snapshot(tmp_path) == before


def test_mixed_attempts_and_missing_pins(comparison, tmp_path):
    for changes in (dict(destination=str(tmp_path / "output")), dict(manifest_sha256="b" * 64)):
        with pytest.raises(ValueError, match="^Comparison withheld$"):
            api.compare(selected=comparison["selected"], verification=comparison["verification"] | changes)
    (tmp_path / "approved.json").write_bytes(b"{}")
    with pytest.raises(ValueError):
        api.compare(**comparison)


@pytest.mark.parametrize("failed", [(SOURCE, "builtin")], indirect=True)
def test_independent_suite_cannot_replace_recorded_baseline(comparison):
    with pytest.raises(ValueError):
        api.compare(**comparison)


def test_minimal_markdown(comparison, tmp_path):
    before = snapshot(tmp_path)
    report = api.markdown(**comparison)
    assert report.startswith("# Python upgrade review\n")
    assert "`demo` from `1.2.0` to `1.3.0`" in report and "one Python call" in report
    assert "2 tests per build" in report and "1 per build" in report
    assert "Transitive coverage remains unproven" in report and "Operator approval is pending" in report
    assert len(report) < 700 and all(k not in report for k in (
        str(tmp_path), "app.py", "private comment", "demo.old", "trial-1", "requirements.txt"))
    assert snapshot(tmp_path) == before


def test_withhold_stale_output_or_missing_run(comparison):
    from pathlib import Path

    options = comparison["verification"]
    for change in (dict(run=None), dict(report=None)):
        with pytest.raises(ValueError, match="^Comparison withheld$"):
            api.markdown(selected=comparison["selected"], verification=options | change)
    with pytest.raises(ValueError, match="^Comparison withheld$"):
        api.markdown(selected=comparison["selected"], verification=None)
    path = Path(options["destination"]) / "review.json"
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(ValueError, match="^Comparison withheld$"):
        api.markdown(**comparison)


def refused_everywhere(comparison):
    import contextlib
    import io

    argv = [arg for k, v in comparison["verification"].items() for arg in ("--" + k.replace("_", "-"), str(v))]
    for extra in ([], ["--show-diff"]):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            assert api.preview.main(argv + extra) == 1
        assert out.getvalue() == "" and err.getvalue() == "Adaptation review withheld.\n"
    for reader in (api.compare, api.markdown):
        with pytest.raises(ValueError, match="^Comparison withheld$"):
            reader(**comparison)


def test_reauthenticated_contradictions(comparison):
    from pathlib import Path
    from tests.test_ci import read, write
    from tests.test_repair_adaptation import digest

    args = comparison["verification"]
    summary = Path(args["report"]) / "summary.json"
    receipt, manifest = (Path(args[k]) for k in ("receipt", "manifest"))
    original = read(summary)
    for changes in (dict(verification="failed"), dict(verification="blocked"), dict(migration="blocked"),
                    dict(supply_chain={"triggered": True}), dict(exit_code=False), dict(projects_scanned=True),
                    dict(projects=[dict(original["projects"][0], pin_graph={"status": "resolved"})])):
        write(summary, original | changes)
        write(receipt, dict(read(receipt), summary_sha256=digest(summary)))
        host = read(manifest)
        host["pins"]["receipt"] = digest(receipt)
        write(manifest, host)
        args["manifest_sha256"] = digest(manifest)
        refused_everywhere(comparison)


@pytest.mark.parametrize("name", ["proposal.json", "plan.json"])
def test_missing_or_substituted_no_change_record(comparison, name):
    from pathlib import Path
    from tests.test_ci import read, write

    options = comparison["verification"]
    path = Path(options["report"]) / "project-0001" / name
    original = path.read_bytes()
    record = read(path)
    path.unlink()
    refused_everywhere(comparison)
    path.write_bytes(original + b" ")
    refused_everywhere(comparison)
    path.write_bytes((Path(options["run"]) / "project-0001" / name).read_bytes())
    refused_everywhere(comparison)
    write(path, dict(record, actions=[{"status": "proposed"}]))
    refused_everywhere(comparison)
    path.write_bytes(original)
    assert api.compare(**comparison)["state"] == "comparison_passed"


@pytest.mark.parametrize("kind", ["candidate", "review", "summary", "catalog"])
def test_drift_at_handoff(comparison, monkeypatch, kind):
    from pathlib import Path

    options = comparison["verification"]
    folder = Path(options["destination"])
    path = dict(candidate=folder / "candidate/app.py", review=folder / "review.json",
                summary=Path(options["report"]) / "summary.json",
                catalog=Path(comparison["selected"]["catalog"]))[kind]
    original = api.preview.review.handoff

    def change(**inputs):
        result = original(**inputs)
        path.write_bytes(path.read_bytes() + b" ")
        return result

    monkeypatch.setattr(api.preview.review, "handoff", change)
    with pytest.raises(ValueError, match="^Comparison withheld$"):
        api.markdown(**comparison)
