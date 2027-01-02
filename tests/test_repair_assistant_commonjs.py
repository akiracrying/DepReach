"""Synthetic evidence only. No package installation or target execution."""
import pytest

from scripts import repair_assistant_commonjs as api
from tests.test_repair_assistant_compare import DIRECT, NESTED, case, installed, receipts, repo, rescan, saved
from tests.test_repair_assistant_journey import pair, update


SOURCE = b'const lib = require("@example/lib");\nmodule.exports = function wrap(value) {\n  return lib.old(value);\n};\n'


@pytest.fixture
def failed(repo, case):
    return failure_inputs(repo, case)


def failure_inputs(repo, case, version="1.1.0"):
    args = dict(before=dict(case, component="npm-instance:" + DIRECT),
                after=rescan(repo, **{DIRECT: installed(version)}))
    source = "wrapper.cjs"
    (repo / source).write_bytes(SOURCE)
    evidence = receipts(args, 1)
    view = api.journey.comparison.compare(**args)
    failure = dict(schema="depreach.npm-method-failure.v1", binding=api.journey._binding(view),
                   result=evidence["candidate"][1], component=view["component"],
                   original=view["original_purl"], candidate=view["candidate_purl"],
                   source=source, source_sha256=api._digest(SOURCE), method="old", reason="missing_method")
    return dict(**args, update=update(args), evidence=evidence, failure=pair(failure), root=repo, source=source)


def test_failed_upgrade(failed):
    assert api.review(**failed) == dict(status="review_mapping", risk="open", change_authorized=False)
    record = api._authenticated(failed["failure"])
    for change in (dict(result="a" * 64), dict(reason="timeout"), dict(component="npm-instance:" + NESTED)):
        assert api.review(**dict(failed, failure=pair(record | change)))["status"] == "verify_failure"
    assert api.review(**dict(failed, evidence=None))["status"] == "verify_failure"


def approved(inputs, **changes):
    failure = api._authenticated(inputs["failure"])
    rule = {k: failure[k] for k in ("component", "original", "candidate", "source", "source_sha256")}
    rule.update(schema="depreach.npm-method-rule.v1", failure=inputs["failure"][1],
                old=failure["method"], new="modern", decision="approve_mapping")
    return dict(inputs, approval=pair(rule | changes))


def test_mapping(failed):
    assert api._mapping(**approved(failed))[0]["new"] == "modern"
    for change in (dict(component="npm-instance:" + NESTED), dict(new="old"), dict(old="other"),
                   dict(new="call()"), dict(source="other.cjs"), dict(candidate="other"), dict(failure="f" * 64)):
        with pytest.raises(ValueError):
            api._mapping(**approved(failed, **change))
    (failed["root"] / failed["source"]).write_bytes(SOURCE + b" ")
    with pytest.raises(ValueError):
        api._mapping(**approved(failed))


def test_site():
    start, end = api._site(SOURCE, "@example/lib", "old")
    assert SOURCE[start:end] == b"old"
    for other in (SOURCE + SOURCE, SOURCE.replace(b"return", b"lib.old = another; return"),
                  SOURCE.replace(b"wrap(value)", b"wrap(lib)"), SOURCE.replace(b".old", b"['old']"),
                  SOURCE.replace(b"@example/lib", b"other"), SOURCE.replace(b"return", b"lib.old(); return")):
        with pytest.raises(ValueError):
            api._site(other, "@example/lib", "old")


def rewrite(inputs, data):
    (inputs["root"] / inputs["source"]).write_bytes(data)
    updated = dict(api._authenticated(inputs["failure"]), source_sha256=api._digest(data))
    return approved(dict(inputs, failure=pair(updated)))


def test_preview(failed):
    args = approved(failed)
    result = api.preview(**args)
    assert result == api.preview(**args) and not result["change_authorized"]
    assert (result["before"], result["after"]) == ("lib.old(value)", "lib.modern(value)")
    assert result["candidate_sha256"] == api._digest(SOURCE.replace(b".old", b".modern"))
    assert (args["root"] / args["source"]).read_bytes() == SOURCE
    assert api.preview(**failed)["status"] == "verify_failure_and_mapping"
    assert api.preview(**rewrite(failed, SOURCE * 2))["status"] == "require_single_static_wrapper"


def selected(failed):
    args = approved(failed)
    response = pair(dict(schema="depreach.npm-method-choice.v1", choice="rename_method",
                         mapping_sha256=args["approval"][1]))[0]
    return dict(**args, response=response)


def test_selection(failed):
    args = selected(failed)
    view = api.select(**args)
    assert view == dict(status="preview", risk="open", change_authorized=False,
                        mapping_sha256=args["approval"][1], original_sha256=api._digest(SOURCE),
                        candidate_sha256=api._digest(SOURCE.replace(b".old", b".modern")))
    raw = args["response"]
    for response in (raw[:-1] + b',"code":"other()"}', raw[:-1] + b',"choice":"rename_method"}',
                     b" " * 8192 + raw, raw.replace(b"rename_method", b"other"), b"\xff", None):
        assert api.select(**dict(args, response=response))["status"] == "withheld"
    assert api.select(**dict(failed, response=raw))["status"] == "withheld"
    assert api.select(**dict(approved(failed, new="other"), response=raw))["status"] == "withheld"


def test_downgrade(repo, case):
    args = failure_inputs(repo, case, "0.9.0")
    assert api.preview(**approved(args))["status"] == "verify_failure_and_mapping"
    assert api.select(**selected(args))["status"] == "withheld"


def authorized(failed):
    args = selected(failed)
    digest = api._pin(api.approval_request(**args))

    def decision(role, actor):
        return pair(dict(role=role, actor=actor, request_sha256=digest, decision="approve_stage"))

    return dict(**args, owner=decision("wrapper_owner", "alice"),
                reviewer=decision("regression_reviewer", "bob"), confirm=True)


def test_stage(failed, tmp_path):
    args = authorized(failed)
    dest = tmp_path / "export"
    for change in (dict(confirm=1), dict(confirm=False), dict(owner=None), dict(reviewer=None)):
        assert api.stage(destination=dest, **dict(args, **change))["status"] == "preview"
        assert not dest.exists()
    same = dict(api._authenticated(args["reviewer"]), actor="alice")
    for change in (dict(reviewer=pair(same)), dict(response=args["response"] + b" ")):
        with pytest.raises(ValueError):
            api.stage(destination=dest, **dict(args, **change))
        assert not dest.exists()
    for parent in (failed["root"], failed["before"]["report"], failed["after"]["report"]):
        with pytest.raises(ValueError):
            api.stage(destination=parent / "export", **args)
    assert api.stage(destination=dest, **args)["status"] == "staged"
    assert (dest / "candidate.cjs").read_bytes() == SOURCE.replace(b".old", b".modern")
    assert (failed["root"] / failed["source"]).read_bytes() == SOURCE
    with pytest.raises(ValueError):
        api.stage(destination=dest, **args)


def checked(failed, dest):
    args = authorized(failed)
    assert api.stage(destination=dest, **args)["status"] == "staged"
    del args["confirm"]
    request = api.approval_request(**selected(failed))
    scope = api._authenticated(args["evidence"]["scope"])
    results = dict(destination=dest, observed=(scope["original_source"], "d" * 64), regression_sha256="f" * 64)
    for i, side in enumerate(("original", "adapted")):
        version = "candidate" if i else "original"
        results[side] = pair(dict(schema="depreach.npm-method-regression.v1", side=side,
                                  request_sha256=api._pin(request), regression_sha256=results["regression_sha256"],
                                  environment=scope["environment"], snapshot_sha256=results["observed"][i],
                                  wrapper_sha256=request[version + "_sha256"], input_sha256=scope[version + "_input"],
                                  status="passed", exit_code=0, skipped=0))
    return dict(**args, **results)


def test_checks(failed, tmp_path):
    args = checked(failed, tmp_path / "export")
    assert api.checks(**args) == dict(risk="open", change_authorized=False, finding_retained=True,
                                      regression="passed", next_step="require_suite_and_rescan")
    record = api._authenticated(args["adapted"])
    for change in (dict(snapshot_sha256="1" * 64), dict(wrapper_sha256="2" * 64),
                   dict(input_sha256="3" * 64), dict(skipped=1), dict(exit_code=False),
                   dict(status="failed"), dict(request_sha256="4" * 64), dict(side="original")):
        assert api.checks(**dict(args, adapted=pair(record | change)))["regression"] == "withheld"
    for change in (dict(original=args["adapted"]), dict(observed=("a" * 64, "b" * 64)),
                   dict(regression_sha256="3" * 64)):
        assert api.checks(**dict(args, **change))["regression"] == "withheld"
    (args["destination"] / "candidate.cjs").write_bytes(SOURCE)
    assert api.checks(**args)["regression"] == "withheld"


def test_authored_npm_journey(failed, tmp_path):
    from tests.test_ci_npm import read
    from tests.test_protection_advice import snapshot

    before, after = failed["before"], failed["after"]
    baseline = snapshot(before["report"])
    original, = read(before["report"] / "findings.json")
    remaining, = read(after["report"] / "findings.json")
    assert set(original["component_refs"]) == {"npm-instance:" + slot for slot in (DIRECT, NESTED)}
    assert remaining["component_refs"] == ["npm-instance:" + NESTED]
    args = checked(failed, tmp_path / "export")
    view = api.checks(**args)
    assert view["regression"] == "passed" and view["finding_retained"] and view["risk"] == "open"
    assert api.select(**dict(selected(failed), before=dict(before, component="npm-instance:" + NESTED)))[
        "status"] == "withheld"
    incompatible = SOURCE.replace(b"lib.old(value)", b"lib.old(value, true)")
    assert api.preview(**rewrite(failed, incompatible))["status"] == "require_single_static_wrapper"
    assert api.checks(**args)["regression"] == "withheld"
    assert snapshot(before["report"]) == baseline


def test_reject_alias_and_different_import(failed):
    for replacement in (b"alias", b"parent/node_modules/@example/lib"):
        renamed = rewrite(failed, SOURCE.replace(b"@example/lib", replacement))
        assert api.preview(**renamed)["status"] == "require_single_static_wrapper"
