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
