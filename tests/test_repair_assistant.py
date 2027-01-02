"""Offline authored cases for both local assistant workflows."""
import json

import pytest

from scripts import repair_assistant as api
from tests.test_fleet import offline
from tests.test_protection_rescan import rescan, linked, _attest
from tests.test_protection_followup import _linked_inputs, _scan
from tests.test_protection_proposal import verified, measured, rehearsal, pair
from tests.test_repair_adaptation_checks import results
from tests.test_repair_adaptation_rescan import fresh
from tests.test_protection_proposal import selected
from tests.test_repair_adaptation_suggestion import failed, permitted, repo


pytestmark = pytest.mark.usefixtures("offline")


@pytest.fixture
def protection(selected):
    scope = json.loads(selected["risk_scope"].read_bytes())
    return dict(protection=selected, project=scope["project"], finding=scope["advisory"],
                report_sha256=scope["summary_sha256"])


@pytest.fixture
def upgrade(permitted):
    grant = json.loads(permitted["permission"])
    return dict(upgrade=permitted, project=grant["project_id"], finding="CVE-2000-0001",
                report_sha256=grant["summary_sha256"])


def test_no_fix(protection):
    selected = protection["protection"]
    view = api.assistant(**protection)
    assert view["operation"] == "limit_bytes" and view["reason"] == "no_fix_available"
    assert api.assistant(**dict(protection, protection=dict(selected, advisory="other")))["operation"] == "withheld"


def test_failed(upgrade):
    permitted = upgrade["upgrade"]
    view = api.assistant(**upgrade)
    assert view["operation"] == "rename_call" and view["reason"] == "after_failed"
    assert api.assistant(**dict(upgrade, upgrade=dict(permitted, opt_in=False)))["operation"] == "withheld"
    for key in ("project", "finding", "report_sha256"):
        assert api.assistant(**dict(upgrade, **{key: "other"}))["reason"] == "stale_or_unverified"


@pytest.fixture
def approval(failed, upgrade):
    from tests.test_repair_adaptation_selection import selection
    from tests.test_repair_adaptation_checks import pair

    args = selection(failed)
    args["project_id"] = upgrade["project"]
    data = json.loads(args["catalog"])
    data["rules"][0]["project_id"] = args["project_id"]
    args["catalog"], args["catalog_sha256"] = pair(data)
    return args


def test_route(upgrade, approval):
    assert api.assistant(**upgrade, approval=approval)["reason"] == "approved_rename"
    for extra in (dict(language="javascript"), dict(protection={}), dict(approval={}),
                  dict(approval=dict(approval, recipes=approval["recipes"] * 2))):
        assert api.assistant(**upgrade, **extra)["operation"] == "withheld"
    assert api.assistant()["operation"] == "withheld"


def test_metadata(protection):
    raw = api.request(**protection)
    assert b"thumbnail" not in raw and b"owner" not in raw
    assert b"thumbnail" in api.request(**protection, include_source=True)
    with pytest.raises(ValueError):
        api.request(**protection, include_source=1)


def test_symbols(upgrade):
    raw = api.request(**upgrade)
    assert raw == api.rename.encode_request(api.rename.request(**upgrade["upgrade"]))
    assert b"private-project" not in raw and b"return demo" not in raw
    with pytest.raises(ValueError):
        api.request(**upgrade, include_source=True)


def test_dispatch(protection, tmp_path):
    from tests.test_protection_advice import snapshot
    from unittest.mock import Mock

    initial = snapshot(tmp_path)
    raw = api.request(**protection)
    callback = Mock(return_value=b'{"choice":"abstain"}')
    args = dict(protection, approved_sha256=api.limit._digest(raw), provider=callback)
    for change in (dict(timeout_ms=True), dict(approved_sha256="b" * 64), dict(include_source=True)):
        with pytest.raises(ValueError):
            api.dispatch(**dict(args, **change))
    callback.assert_not_called()
    assert api.dispatch(**args) == callback.return_value
    callback.assert_called_once_with(raw, 1000)
    callback.return_value = b"x" * 65
    with pytest.raises(ValueError):
        api.dispatch(**args)
    assert snapshot(tmp_path) == initial


LIMIT = b'{"choice":"limit_bytes"}'


def test_parse_limit(protection):
    assert api.parse(**protection, response=LIMIT)["choice"] == "limit_bytes"
    for extra in (b',"command":"run"}', b',"risk":"closed"}'):
        with pytest.raises(ValueError):
            api.parse(**protection, response=LIMIT[:-1] + extra)


def response(case, new="new"):
    return json.dumps(dict(schema="depreach.rename-suggestion.v1",
                           request_sha256=api.limit._digest(api.request(**case)), new=new)).encode()


def test_parse_rename(upgrade):
    assert api.parse(**upgrade, response=response(upgrade))["choice"] == "rename_call"
    for raw in (response(upgrade, "new()"), response(upgrade)[:-1] + b',"approved":true}'):
        with pytest.raises(ValueError):
            api.parse(**upgrade, response=raw)


def test_limit_preview(protection):
    view = api.preview(**protection, response=LIMIT)
    assert "diff" not in view["change"] and view["regression"]["affected"]["length"] == 4097
    with pytest.raises(ValueError):
        api.preview(**protection, response=b'{"choice":"abstain"}')


def test_rename_preview(upgrade):
    args = dict(upgrade, response=response(upgrade))
    view = api.preview(**args, include_diff=True)
    assert "+    return demo.new(text)" in view["change"].pop("diff")
    assert view == api.preview(**args) and "source" in view["omitted_from_default"]


def test_stage_limit(protection, tmp_path):
    from tests.test_protection_proposal import decisions

    owner, reviewer = decisions(protection["protection"])
    from tests.test_protection_advice import snapshot

    before = snapshot(tmp_path)
    target = tmp_path / "output"
    args = dict(protection, response=LIMIT, destination=target, approval=dict(owner=owner, reviewer=reviewer))
    with pytest.raises(ValueError):
        api.stage(**args)
    assert not target.exists()
    assert not api.stage(**args, confirm=True)["applied"]
    assert {p: b for p, b in snapshot(tmp_path).items() if target not in p.parents} == before


def test_stage_rename(upgrade, approval, tmp_path):
    from tests.test_protection_advice import snapshot

    before = snapshot(tmp_path)
    target = tmp_path / "copy"
    args = dict(upgrade, approval=approval, destination=target, confirm=True)
    with pytest.raises(ValueError):
        api.stage(**args, response=response(upgrade, "other"))
    assert not target.exists()
    assert api.stage(**args, response=response(upgrade))["staged"]
    assert {p: b for p, b in snapshot(tmp_path).items() if target not in p.parents} == before
    with pytest.raises(ValueError):
        api.stage(**args, response=response(upgrade))


@pytest.fixture
def checked_limit(verified):
    inputs = {k: v for k, v in verified.items() if k not in ("results", "recorded")}
    scope = json.loads(inputs["risk_scope"].read_bytes())
    return dict(protection=inputs, project=scope["project"], finding=scope["advisory"],
                report_sha256=scope["summary_sha256"], response=LIMIT, results=verified["results"])


def test_checks_limit(checked_limit):
    assert api.checks(**checked_limit)["checks"] == "passed"
    checked_limit["results"]["before_suite"] = None
    assert api.checks(**checked_limit)["condition"] == "before_suite"


def test_checks_upgrade(upgrade, approval, results):
    args = dict(upgrade, response=response(upgrade), approval=approval, results=results)
    assert api.checks(**args)["checks"] == "passed"
    results["adapted_suite"] = pair(dict(json.loads(results["adapted_suite"][0]), skipped=1))
    assert api.checks(**args)["next_step"] == "verify_adapted_suite"


def test_status_limit(checked_limit):
    view = api.status(**checked_limit)
    assert view["outcome"] == "temporary_only" and view["review_by"] == "2099-01-31"
    assert view["risk"] == "open"


def test_status_upgrade(upgrade, approval, fresh):
    args = dict(upgrade, response=response(upgrade), approval=approval, results=fresh["checks"])
    assert api.status(**args)["next_step"] == "fresh_candidate_rescan"
    view = api.status(**args, rescan=fresh)
    assert view["installation"] == "unverified" and view["coverage"] == "declared_pins_only"
    with pytest.raises(ValueError):
        api.status(**args, rescan=dict(fresh, receipt_sha256="b" * 64))


@pytest.fixture
def removal(rescan):
    from scripts import ci

    assert ci.main([str(rescan["candidate_root"]), "--offline", "--advisories", str(rescan["advisories"]),
                    "--require-complete", "--fail-on", "any", "-o", str(rescan["report"])]) == 0
    follow = _linked_inputs(rescan["review_inputs"])
    scope = json.loads(follow["scope"])
    return dict(project=scope["project"], finding=scope["advisory"], report_sha256=scope["summary_sha256"],
                packet=follow["evidence"]["packet"], follow=follow, rescan=_attest(rescan))


def test_rollback(removal, tmp_path):
    assert api.rollback(**removal)["next_check"] == "request_removal_approval"
    assert "diff" not in api.rollback(**dict(removal, project="project-0002"), include_diff=True)
    mixed = _scan(tmp_path / "mixed", "mixed")
    mixed.pop("evaluated_at")
    follow = dict(removal["follow"], latest=mixed.pop("latest"), scan=mixed)
    view = api.rollback(**dict(removal, follow=follow), include_diff=True)
    assert view["guard"] == "retain" and "diff" not in view and view["copies"][1]["upgrade"] == "needed"
    scan = removal["rescan"]
    (scan["candidate_root"] / scan["review_inputs"]["source"]).write_bytes(b"changed")
    assert api.rollback(**removal)["next_check"] == "verify_cleanup_evidence"


def test_summary(checked_limit):
    view = api.summary(**checked_limit)
    assert view["model"] == "duplicates_rule" and view["staging"] == "verified"
    assert view["checks"] == "passed" and view["missing"] == "owner_review"
    rejected = api.summary(**dict(checked_limit, response=b'{"choice":"private"}'))
    assert rejected["model"] == "rejected" and rejected["staging"] == "unverified"
    assert not any(word in json.dumps([view, rejected]) for word in ("private", "thumbnail", "audio.py"))


def test_command(protection, tmp_path, capsys):
    from threading import Event
    from tests.test_protection_advice import snapshot

    initial = snapshot(tmp_path)
    capsys.readouterr()
    args = dict(case=protection, approved_sha256=api.limit._digest(api.request(**protection)))
    for provider, expected, code in ((None, "provider_unavailable", 1), (lambda *_: b"private", "valid_response", 1),
                                     (lambda *_: b'{"choice":"abstain"}', "response", 1),
                                     (lambda *_: LIMIT, "check_receipts", 0)):
        assert api.command(**args, provider=provider) == code
        out = capsys.readouterr().out
        assert json.loads(out)["missing"] == expected and "private" not in out
    release = Event()
    try:
        assert api.command(**args, provider=lambda *_: release.wait(5), timeout_ms=10) == 1
        assert json.loads(capsys.readouterr().out)["missing"] == "provider_timeout"
    finally:
        release.set()
    assert api.command(case={}) == 1
    assert json.loads(capsys.readouterr().out)["missing"] == "selection"
    assert snapshot(tmp_path) == initial


def test_protection_journey(checked_limit, removal):
    from tests.test_protection_advice import snapshot

    case = {k: v for k, v in checked_limit.items() if k not in ("response", "results")}
    before = snapshot(case["protection"]["risk_report"])
    declined = api.decline(**case, response=LIMIT)
    assert not declined["authorized"]
    # A separate historical application owns the inverse, never the decline.
    assert case["report_sha256"] == removal["report_sha256"]
    forward = json.loads(removal["packet"][0])
    assert forward["candidate_sha256"] == api.preview(**case, response=LIMIT)["change"]["candidate_sha256"]
    steps = [api.assistant(**case)["operation"], api.summary(**case, response=LIMIT)["model"],
             declined["decision"], api.status(**checked_limit)["outcome"], api.rollback(**removal)["next_check"]]
    assert steps == ["limit_bytes", "duplicates_rule", "declined", "temporary_only", "request_removal_approval"]
    assert snapshot(case["protection"]["risk_report"]) == before
    print(json.dumps(steps))


def test_upgrade_journey(upgrade, approval, fresh):
    from tests.test_protection_advice import snapshot

    original = upgrade["upgrade"]
    before = snapshot(original["root"]), snapshot(original["run"])
    args = dict(upgrade, response=response(upgrade))
    declined = api.decline(**args)
    assert not declined["authorized"]
    checked = dict(args, results=fresh["checks"], approval=approval)
    steps = [api.assistant(**upgrade)["reason"], api.summary(**args)["model"], declined["decision"],
             api.summary(**checked)["checks"], api.status(**checked, rescan=fresh)["next_step"]]
    assert steps == ["after_failed", "suggested_identifier", "declined", "passed", "review_then_verify_installation"]
    assert before == (snapshot(original["root"]), snapshot(original["run"]))
    print(json.dumps(steps))
