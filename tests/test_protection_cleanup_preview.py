"""Review the exact authored inverse after a real offline scan of both services."""
from difflib import unified_diff

import pytest

from scripts import protection_cleanup_preview as api
from tests.test_protection_advice import snapshot
from tests.test_protection_checks import measured, rehearsal
from tests.test_protection_cleanup_review import linked
from tests.test_protection_evidence import _read
from tests.test_protection_rescan import _attest, _scan, rescan
from tests.test_temporary_protection import PROTECTED, SOURCE


@pytest.fixture
def clean(rescan):
    _scan(rescan["candidate_root"], rescan["advisories"], rescan["report"])
    return _attest(rescan)


def refused(args):
    with pytest.raises(ValueError, match="^Cleanup preview withheld$") as exc:
        api.preview(**args)
    assert exc.value.__context__ is None


def test_local_review_only(clean, tmp_path):
    before = snapshot(tmp_path)
    diff = "".join(unified_diff(PROTECTED.decode().splitlines(True), SOURCE.decode().splitlines(True),
                                "a/web/audio.py", "b/web/audio.py"))
    assert api.preview(**clean) == dict(recommendation="recommend_owner_review", approval="outstanding", diff=diff)
    assert _read(clean["report"] / "summary.json")["projects_scanned"] == 2
    refused(dict(clean, patch=diff))
    assert snapshot(tmp_path) == before


def test_failed_rescan_withholds_diff(clean):
    refused(dict(clean, run_id="different"))
    (clean["report"] / "summary.json").write_bytes(b"{}")
    refused(clean)


def test_drift_after_rescan_withholds_diff(clean, monkeypatch):
    assert api.rescan.eligible(**clean)
    monkeypatch.setattr(api.rescan, "eligible", lambda **kwargs: True)
    inputs = clean["review_inputs"]
    for path in (inputs["root"] / inputs["source"], clean["candidate_root"] / inputs["source"],
                 inputs["candidate_dir"] / "review.json", inputs["candidate_dir"] / "candidate.py",
                 inputs["scope"], inputs["rule_path"], clean["candidate_root"] / "worker/uv.lock"):
        raw = path.read_bytes()
        path.write_bytes(raw + b" ")
        refused(clean)
        path.write_bytes(raw)
