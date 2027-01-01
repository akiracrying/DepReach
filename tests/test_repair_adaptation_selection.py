"""Preview a failed authored upgrade without staging or running a candidate."""
import pytest

from scripts import repair_adaptation_selection as api
from tests.test_ci import repo
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_adaptation import SOURCE, failed


pytestmark = pytest.mark.usefixtures("offline")


def test_read_only_preview(failed, tmp_path):
    before = snapshot(tmp_path)
    assert api.preview(**failed) == dict(diagnosis="after_failed", eligible=True,
                                        adaptation="single_python_call_rename",
                                        next_action="stage_for_isolated_checks", risk="open")
    for change in (dict(rule_sha256="0" * 64), dict(failure=b"private-sentinel"), dict(revision="b" * 40)):
        assert api.preview(**dict(failed, **change)) == dict(
            diagnosis="unconfirmed", eligible=False, adaptation="withheld", next_action="review_evidence", risk="open")
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("failed", [(SOURCE, [0, 125]), (SOURCE.replace(b"demo.old", b"demo.other"), [0, 1])],
                         indirect=True)
def test_no_eligible_rename(failed):
    assert api.preview(**failed)["eligible"] is False
