"""Recorded host permissions over an authored offline failing upgrade."""
import json

import pytest

from scripts import repair_adaptation_suggestion as api
from tests.test_ci import repo
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_adaptation import SOURCE, failed
from tests.test_repair_adaptation_checks import pair


pytestmark = pytest.mark.usefixtures("offline")


def authorize(inputs, **changes):
    raw, pin = pair(json.loads(inputs["permission"]) | changes)
    return dict(inputs, permission=raw, permission_sha256=pin)


@pytest.fixture
def permitted(failed):
    # Simulate the independent host grant before any replacement is approved.
    facts = json.loads(failed["failure"])
    del facts["rule_sha256"], facts["diagnosis"]
    facts.update(schema="depreach.rename-permission.v1", project_id="private-project", attempt_id="trial-1",
                 approved_rule_available=False, share_symbols=True, file="app.py", module="demo",
                 wrapper="convert", old="old")
    raw, pin = pair(facts)
    return dict(root=failed["root"], run=failed["run"], upgraded=failed["upgraded"], revision=failed["revision"],
                project_id=facts["project_id"], attempt_id=facts["attempt_id"], permission=raw,
                permission_sha256=pin, opt_in=True)


def test_opt_in_only(permitted, tmp_path):
    before = snapshot(tmp_path)
    assert api.request(**permitted) == dict(
        schema="depreach.rename-request.v1", problem="after_failed", change="python_call_rename",
        binding_sha256=permitted["permission_sha256"], purl="pkg:pypi/demo@1.2.0",
        target_purl="pkg:pypi/demo@1.3.0", wrapper="convert", old="old")
    assert snapshot(tmp_path) == before
    for value in (False, None, 1, "yes"):
        assert api.request(**dict(permitted, opt_in=value)) is None
    assert api.request(**{k: v for k, v in permitted.items() if k != "opt_in"}) is None
    for changes in (dict(share_symbols=False), dict(approved_rule_available=True), dict(wrapper="other"),
                    dict(old="other"), dict(file="../app.py"), dict(log="private-sentinel")):
        assert api.request(**authorize(permitted, **changes)) is None
    (permitted["root"] / "app.py").write_bytes(SOURCE + b" ")
    assert api.request(**permitted) is None


@pytest.mark.parametrize("failed", [(SOURCE, [0, 125]), (SOURCE, [0, 0])], indirect=True)
def test_no_request_without_verified_failure(permitted):
    assert api.request(**permitted) is None


def recorded(inputs, new="new"):
    request_pin = api._digest(api.encode_request(api.request(**inputs)))
    raw, pin = pair(dict(schema="depreach.rename-suggestion.v1", request_sha256=request_pin, new=new))
    return dict(inputs=inputs, request_sha256=request_pin, suggestion=raw, suggestion_sha256=pin)


def refuse(evidence):
    with pytest.raises(ValueError, match="^Suggestion withheld$") as exc:
        api.review(**evidence)
    assert exc.value.__context__ is None


def test_recorded_identifier_only(permitted, tmp_path):
    before = snapshot(tmp_path)
    evidence = recorded(permitted)
    assert api.review(**evidence) == dict(old="old", new="new", status="pending_independent_review",
                                          request_sha256=evidence["request_sha256"],
                                          suggestion_sha256=evidence["suggestion_sha256"])
    row = json.loads(evidence["suggestion"])
    for new in ("old", "new()", "x.y", "class", "__init__", "x" * 97, "x\ny", None, ["x"]):
        raw, pin = pair(dict(row, new=new))
        refuse(dict(evidence, suggestion=raw, suggestion_sha256=pin))
    for changes in (dict(command="private-sentinel"), dict(approved=True), dict(request_sha256="b" * 64)):
        raw, pin = pair(row | changes)
        refuse(dict(evidence, suggestion=raw, suggestion_sha256=pin))
    raw = evidence["suggestion"][:-1] + b', "new":"other"}'
    refuse(dict(evidence, suggestion=raw, suggestion_sha256=api._digest(raw)))
    refuse(dict(evidence, request_sha256="c" * 64))
    refuse(dict(evidence, suggestion_sha256="d" * 64))
    refuse(dict(evidence, inputs=dict(permitted, opt_in=False)))
    assert snapshot(tmp_path) == before
    (permitted["root"] / "app.py").write_bytes(SOURCE + b"\n")
    refuse(evidence)


def test_local_diff_only(permitted, tmp_path):
    from scripts import repair_diagnosis

    before = snapshot(tmp_path)
    diagnosis = repair_diagnosis.diagnose(permitted["run"])
    evidence = recorded(permitted)
    for permission in (False, 1, None):
        with pytest.raises(ValueError):
            api.local_diff(allow_local_diff=permission, **evidence)
    expected = ("--- a/app.py\n+++ b/app.py\n@@ -1,4 +1,4 @@\n import demo\n \n def convert(text):\n"
                "-    return demo.old(text)\n+    return demo.new(text)\n")
    for _ in range(2):
        assert api.local_diff(allow_local_diff=True, **evidence) == expected
    for invalid in (recorded(permitted, "old"), dict(evidence, inputs=authorize(permitted, wrapper="other"))):
        with pytest.raises(ValueError):
            api.local_diff(allow_local_diff=True, **invalid)
    assert snapshot(tmp_path) == before
    assert repair_diagnosis.diagnose(permitted["run"]) == diagnosis


@pytest.mark.parametrize("failed", [(SOURCE.replace(b"convert(text)", b"convert(demo)"), [0, 1])], indirect=True)
def test_wrong_receiver_binding(permitted):
    assert api.request(**permitted) is None
    with pytest.raises(ValueError):
        api.local_diff(allow_local_diff=True, **recorded(permitted))


def test_separate_approval(permitted, failed, tmp_path):
    from tests.test_ci import read, write
    from tests.test_repair_adaptation import attest, digest
    from tests.test_repair_adaptation_selection import selection

    evidence = recorded(permitted)
    approved = dict(selection(failed), project_id=permitted["project_id"])
    row = json.loads(approved["catalog"])["rules"][0]
    row["project_id"] = approved["project_id"]

    def bind(args, row):
        raw, pin = pair(dict(schema="depreach.rename-approvals.v1", rules=[row]))
        return dict(args, catalog=raw, catalog_sha256=pin)

    approved = bind(approved, row)
    before = snapshot(tmp_path)
    assert api.compare_approval(approval=approved, **evidence) == dict(
        status="matches_independent_rule", rule_sha256=failed["rule_sha256"], next_action="revalidate_selection")
    for bad in (None, dict(approved, attempt_id="trial-2"), bind(approved, dict(row, approved=False)),
                dict(approved, catalog_sha256="a" * 64)):
        with pytest.raises(ValueError):
            api.compare_approval(approval=bad, **evidence)
    assert snapshot(tmp_path) == before
    path = failed["recipe"]
    write(path, dict(read(path), new="different"))
    changed = attest(dict(failed, rule_sha256=digest(path)), rule_sha256=digest(path))
    other = bind(dict(selection(changed), project_id=approved["project_id"]),
                 dict(row, rule_sha256=digest(path), failure_sha256=changed["failure_sha256"]))
    from scripts.repair_adaptation_selection import select
    assert select(**other)["eligible"]
    with pytest.raises(ValueError, match="^Approval match withheld$"):
        api.compare_approval(approval=other, **evidence)
