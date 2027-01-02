"""Offline proposal tests with two authored installations."""
import json

import pytest

from scripts import protection_proposal as api
from tests.test_protection_advice import selection, snapshot
from tests.test_protection_checks import measured, rehearsal  # noqa: F401
from tests.test_protection_evidence import _digest, _read


@pytest.fixture
def selected(tmp_path):
    args = selection(tmp_path)
    scope = _read(args["risk_scope"])
    return dict(**args, scope_sha256=_digest(args["risk_scope"]),
                original_sha256=_digest(args["root"] / args["source"]),
                advisory=scope["advisory"], component_ref=scope["component_ref"])


def test_preview(selected, tmp_path):
    before = snapshot(tmp_path)
    result = api.preview(**selected)
    assert result["risk"] == "open" and not result["write_authorized"]
    assert result["fix_status"] == "no_fix_available"
    assert "thumbnail" not in json.dumps(result) and str(tmp_path) not in json.dumps(result)
    for field in ("component_ref", "advisory", "original_sha256", "scope_sha256"):
        with pytest.raises(ValueError, match="^Proposal withheld$"):
            api.preview(**dict(selected, **{field: "other"}))
    assert snapshot(tmp_path) == before


def test_unknown(tmp_path):
    args = selection(tmp_path, "unknown")
    scope = _read(args["risk_scope"])
    with pytest.raises(ValueError, match="Proposal withheld"):
        api.preview(**args, scope_sha256=_digest(args["risk_scope"]),
                    original_sha256=_digest(args["root"] / args["source"]),
                    advisory=scope["advisory"], component_ref=scope["component_ref"])


def test_excerpt(selected):
    path = selected["root"] / selected["source"]
    (path.parent / "other.py").write_text("private")
    assert "wrapper" not in api.preview(**selected)
    assert api.preview(**selected, include_source=True)["wrapper"] == path.read_bytes().decode()
    with pytest.raises(ValueError):
        api.preview(**selected, include_source=1)
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ValueError):
        api.preview(**selected, include_source=True)


def test_prompt(selected):
    default = api.prompt(**selected)
    assert default["data"] == {"fix_status": "no_fix_available"}
    shared = api.prompt(**selected, include_source=True)
    assert "thumbnail" in shared["data"].pop("wrapper") and default == shared
    assert selected["advisory"] not in json.dumps(default)
    with pytest.raises(ValueError):
        api.prompt(**selected, max_bytes=1)


LIMIT = b'{"choice":"limit_bytes"}'
ABSTAIN = b'{"choice":"abstain"}'


def test_suggest(selected):
    assert api.suggest(**selected, recorded=LIMIT)["proposed"]
    assert not api.suggest(**selected, recorded=ABSTAIN)["proposed"]
    for raw in (b'{"choice":"other"}', LIMIT.ljust(65), b'{"choice":"limit_bytes","tests":"run"}',
                b'{"choice":"limit_bytes","diff":"patch"}', b'{"choice":"abstain","choice":"limit_bytes"}'):
        with pytest.raises(ValueError, match="Proposal withheld"):
            api.suggest(**selected, recorded=raw)


def test_diff(selected, tmp_path):
    from tests.test_temporary_protection import PROTECTED

    before = snapshot(tmp_path)
    view = api.candidate(**selected, recorded=LIMIT)
    assert set(view) == {"original_sha256", "candidate_sha256"}
    assert view["candidate_sha256"] == api._digest(PROTECTED)
    shown = api.candidate(**selected, recorded=LIMIT, include_diff=True)
    assert "+    if len(clip) > 4096:" in shown.pop("diff") and view == shown
    with pytest.raises(ValueError):
        api.candidate(**selected, recorded=ABSTAIN)
    assert snapshot(tmp_path) == before


def test_regression(selected):
    from tests.test_temporary_protection import RULE

    spec = api.regression(**selected, recorded=LIMIT)
    assert spec["normal"] == dict(length=RULE["max_bytes"], calls=1, result="forwarded")
    assert spec["affected"] == dict(length=4097, calls=0, result=None)
    with pytest.raises(ValueError):
        api.regression(**selected, recorded=b'{"choice":"limit_bytes","length":1}')


def test_approval_request(selected):
    req = api.approval_request(**selected, recorded=LIMIT)
    assert req["required"] == ["wrapper_owner", "regression_reviewer"] and not req["approved"]
    assert req["regression_sha256"] == api._pin(api.regression(**selected, recorded=LIMIT))
    assert req["original_sha256"] != req["candidate_sha256"]
    assert req != api.approval_request(**selected, recorded=LIMIT + b" ")
    with pytest.raises(ValueError):
        api.approval_request(**selected, recorded=ABSTAIN)


def pair(data):
    raw = json.dumps(data).encode()
    return raw, api._digest(raw)


def decisions(selected):
    req = api.approval_request(**selected, recorded=LIMIT)
    return [pair(dict(actor=actor, role=role, request_sha256=api._pin(req), decision="approve_stage"))
            for actor, role in zip(("alice", "bob"), req["required"], strict=True)]


def test_stage(selected, tmp_path):
    owner, reviewer = decisions(selected)
    output = tmp_path / "disposable"
    before = snapshot(tmp_path)
    args = dict(**selected, recorded=LIMIT, owner=owner, reviewer=reviewer, destination=output)
    for change in (dict(reviewer=owner), dict(recorded=LIMIT + b" "),
                   dict(reviewer=pair(dict(json.loads(reviewer[0]), actor="alice"))),
                   dict(destination=selected["risk_report"] / "copy")):
        with pytest.raises(ValueError):
            api.stage(**{**args, **change})
        assert snapshot(tmp_path) == before
    assert not api.stage(**args)["applied"]
    assert {p.name for p in output.iterdir()} == {"candidate.py", "review.json"}
    assert all(p.read_bytes() == data for p, data in before.items())
    with pytest.raises(ValueError):
        api.stage(**args)


@pytest.fixture
def verified(measured):
    args, pairs = measured
    fields = ("root", "source", "rule_path", "risk_report", "risk_scope")
    inputs = {k: args[k] for k in fields}
    scope = _read(args["risk_scope"])
    inputs.update(scope_sha256=_digest(args["risk_scope"]), advisory=scope["advisory"],
                  component_ref=scope["component_ref"], original_sha256=_digest(args["root"] / args["source"]))
    results = {k: v for k, v in args.items() if k not in fields}
    # The authored runner measured both lengths. Bind its simulated receipts to that contract.
    spec = api.regression(**inputs, recorded=LIMIT)
    assert (spec["normal"]["length"], spec["affected"]["length"]) == (4096, 4097)
    results["regression_sha256"] = api._pin(spec)
    for name, (raw, digest) in pairs.items():
        assert api._digest(raw) == digest
        row = json.loads(raw)
        if name.endswith("_regression"):
            row["regression_sha256"] = results["regression_sha256"]
        results[name] = pair(row)
    return dict(**inputs, recorded=LIMIT, results=results)


def test_checked(verified):
    view = api.checked(**verified)
    assert (view["normal"], view["affected_before"], view["affected_after"]) == (
        "passed_both", "oversize_forwarded", "blocked")
    results = verified["results"]
    bad = dict(json.loads(results["before_suite"][0]), status="failed", exit_code=1)
    results["before_suite"] = pair(bad)
    with pytest.raises(ValueError):
        api.checked(**verified)


def test_follow_up(verified):
    from datetime import datetime, timezone

    packet = api.checked(**verified)["packet"]
    evidence = dict(evaluated_at=datetime.now(timezone.utc), packet=pair(packet))
    view = api.follow_up(**verified, evidence=evidence)
    assert (view["next_check"], view["risk"], view["removal"]) == ("request_approval", "open", "unapproved")
    evidence["packet"] = pair(dict(packet, owner="other"))
    with pytest.raises(ValueError):
        api.follow_up(**verified, evidence=evidence)


def test_command(selected, tmp_path):
    import subprocess
    import sys

    before = snapshot(tmp_path)
    args = [sys.executable, "-B", "-m", "scripts.protection_proposal", str(tmp_path),
            selected["scope_sha256"], selected["original_sha256"], selected["advisory"]]
    for component, code in ((selected["component_ref"], 0), ("private", 1)):
        run = subprocess.run([*args, component], capture_output=True, timeout=30)
        assert run.returncode == code and not run.stderr
        assert not json.loads(run.stdout)["write_authorized"] and b"private" not in run.stdout
    assert snapshot(tmp_path) == before


def test_release(verified, tmp_path):
    from datetime import datetime, timezone
    from tests.test_protection_cleanup import _reports

    packet = api.checked(**verified)["packet"]
    evidence = dict(evaluated_at=datetime.now(timezone.utc), packet=pair(packet))
    base = tmp_path / "release"
    base.mkdir()
    latest = pair(_read(_reports(base)["snapshot"]))
    view = api.follow_up(**verified, evidence=evidence, latest=latest)
    assert view["upstream"] == "candidate" and view["next_check"] == "request_approval"
    assert view["retain_regression"] and not view["removal_authorized"]
    assert view["regression_sha256"] == verified["results"]["regression_sha256"]
    with pytest.raises(ValueError):
        api.follow_up(**verified, evidence=evidence, latest=latest, inverse={})


def test_no_staging_on_conflict(selected, tmp_path):
    owner, reviewer = decisions(selected)
    output = tmp_path / "withheld"
    args = dict(**selected, recorded=LIMIT, owner=owner, reviewer=reviewer, destination=output)
    summary = selected["risk_report"] / "summary.json"
    initial = snapshot(selected["risk_report"])
    for change, path in (
        (dict(advisory="other"), None),
        (dict(recorded=b'{"choice":"limit_bytes","tests":"run"}'), None),
        ({}, selected["root"] / selected["source"]),
        ({}, selected["root"] / "web/uv.lock"),
    ):
        if path:
            raw = path.read_bytes()
            path.write_bytes(b"")
        with pytest.raises(ValueError):
            api.stage(**{**args, **change})
        assert not output.exists() and snapshot(selected["risk_report"]) == initial
        assert _read(summary)["exit_code"] == 1
        if path:
            path.write_bytes(raw)


def replay(verified, destination):
    from scripts import temporary_protection

    inputs = {k: v for k, v in verified.items() if k not in ("results", "recorded")}
    selection = {k: inputs[k] for k in ("root", "source", "rule_path", "risk_report", "risk_scope")}
    direct = temporary_protection.preview(**selection, choice="limit_bytes")
    assert api.prompt(**inputs)["data"] == {"fix_status": "no_fix_available"}
    assert api.suggest(**inputs, recorded=LIMIT)["proposed"]
    assert direct == api.candidate(**inputs, recorded=LIMIT, include_diff=True)
    owner, reviewer = decisions(inputs)
    api.stage(**inputs, recorded=LIMIT, destination=destination, owner=owner, reviewer=reviewer)
    results = dict(verified["results"], candidate_dir=destination)
    outcome = api.checked(**dict(verified, results=results))
    assert outcome["packet"]["approval"] == "outstanding" and outcome["risk"] == "open"
    return inputs, outcome


def test_replay(verified, tmp_path):
    inputs, outcome = replay(verified, tmp_path / "proposal")
    assert outcome["packet"]["recommendation"] == "recommend_owner_review"
    proposals = [api.suggest(**inputs, recorded=raw) for raw in (LIMIT, ABSTAIN)]
    args = [str(tmp_path), inputs["scope_sha256"], inputs["original_sha256"], inputs["advisory"]]
    exits = [api.main(args + [ref]) for ref in (inputs["component_ref"], "unrelated")]
    counts = dict(supported=sum(p["proposed"] for p in proposals),
                  abstained=sum(not p["proposed"] for p in proposals),
                  staging_reviews=len(api.approval_request(**inputs, recorded=LIMIT)["required"]),
                  pending_owner_reviews=int(outcome["packet"]["approval"] == "outstanding"),
                  preview_exits=exits, scanner_exit=_read(inputs["risk_report"] / "summary.json")["exit_code"])
    assert counts == dict(supported=1, abstained=1, staging_reviews=2, pending_owner_reviews=1,
                          preview_exits=[0, 1], scanner_exit=1)
    print(json.dumps(counts))
