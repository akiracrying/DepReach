"""Replay only simulated isolated checks and authored offline inventories."""
import pytest

from scripts import repair_upgrade_review as api
from tests.test_fleet import offline
from tests.test_repair_adaptation_checks import results
from tests.test_repair_keyword_checks import staged, selected, checks
from tests.test_repair_upgrade_planner import authorize, case, failed, owner, repo, upgrade

pytestmark = pytest.mark.usefixtures("offline")


def bind(tmp_path, records, original, family):
    job, option = case(tmp_path, original, family)
    if family == "keyword":
        source = records["inputs"]
        option.update(catalog=source["catalog"], catalog_sha256=source["catalog_sha256"])
    else:
        option = authorize(job, option)
    return dict(job=job, options=[option], selection=owner(job, option),
                checks={k: v for k, v in records.items() if k != "inputs"})


@pytest.fixture(params=["call", "keyword"])
def comparison(tmp_path, request):
    call = request.param == "call"
    return bind(tmp_path, request.getfixturevalue("results" if call else "checks"),
                request.getfixturevalue("failed" if call else "upgrade"), request.param)


def test_compare(comparison):
    result = api.compare(**comparison)
    assert result["suite"] == result["regression"] == "passed"
    assert result["rescan"] == result["approval"] == "pending"
    for change in (dict(tests=True), dict(adapted_regression=None), dict(attempt_id="wrong")):
        with pytest.raises(ValueError):
            api.compare(**dict(comparison, checks=comparison["checks"] | change))


from tests.test_repair_adaptation_rescan import fresh
from tests.test_repair_keyword_checks import scan


@pytest.fixture
def reviewed(comparison, request):
    receipt = request.getfixturevalue("fresh" if comparison["options"][0]["family"] == "call" else "scan")
    return dict(comparison, rescan={k: v for k, v in receipt.items() if k != "checks"})


def test_handoff(reviewed):
    import json
    from tests.test_repair_adaptation_checks import pair

    view = api.handoff(**reviewed)
    assert view["rescan"] == "verified" and view["approval"] == "pending"
    assert view["transitive"] == "unverified" and view["risk"] == "open"
    receipt = json.loads(reviewed["rescan"]["receipt"])
    other = "adaptation" if view["family"] == "keyword" else "keyword"
    for change in (dict(schema=f"depreach.{other}-rescan.v1"), dict(scanned_on="2001-01-01")):
        raw, pin = pair(receipt | change)
        with pytest.raises(ValueError):
            api.handoff(**dict(reviewed, rescan=dict(reviewed["rescan"], receipt=raw, receipt_sha256=pin)))


def test_draft(reviewed):
    text = api.draft(**reviewed)
    assert len(text) <= 1200 and reviewed["job"]["revision"] in text
    assert "1.2.0" in text and "1.3.0" in text and "Risk remains open" in text
    assert "trial-1" not in text and "Transitive coverage remains unverified" in text
    with pytest.raises(ValueError):
        api.draft(**dict(reviewed, selection=(b"{}", "0" * 64)))


def test_changes(reviewed):
    for denied in (False, 1):
        with pytest.raises(ValueError):
            api.changes(**reviewed, allow_local=denied)
    summary = api.changes(**reviewed, allow_local=True)
    assert summary["roles"] == ["dependency_manifest", "python_wrapper"]
    assert summary["tests_retained"] and summary["approval"] == "pending"
    (reviewed["checks"]["destination"] / "candidate/test_app.py").write_bytes(b"changed")
    with pytest.raises(ValueError):
        api.changes(**reviewed, allow_local=True)
