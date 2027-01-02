import json

import pytest

from scripts import repair_keyword_suggestion as api
from tests.test_fleet import offline
from tests.test_repair_adaptation_checks import pair
from tests.test_repair_keyword_rule import RULE, upgrade


pytestmark = pytest.mark.usefixtures("offline")


@pytest.fixture
def permitted(upgrade):
    grant = json.loads(upgrade["failure"])
    del grant["rule_sha256"], grant["diagnosis"]
    grant.update(schema="depreach.keyword-permission.v1", share_symbols=True, approved_rule_available=False,
                 **{k: RULE[k] for k in ("module", "file", "wrapper", "function", "old", "sites")})
    raw, pin = pair(grant)
    return dict(permission=raw, permission_sha256=pin, opt_in=True,
                **{k: upgrade[k] for k in ("root", "run", "revision", "upgraded", "attempt_id", "project_id")})


def recommendation(inputs, **changes):
    pin = api._digest(api.recorded.encode_request(api.request(**inputs)))
    raw, digest = pair(dict(schema="depreach.keyword-suggestion.v1", new="size", request_sha256=pin) | changes)
    return dict(inputs=inputs, request_sha256=pin, suggestion=raw, suggestion_sha256=digest)


def test_scoped_recording(permitted):
    assert api.request(**dict(permitted, opt_in=False)) is None
    assert api.recorded.request(**permitted) is None
    assert set(api.request(**permitted)) == {"schema", "binding_sha256", "problem", "purl", "target_purl",
                                            "function", "wrapper", "old"}
    evidence = recommendation(permitted)
    assert api.review(**evidence)["status"] == "pending_independent_review"
    for change in (dict(new="test()"), dict(new="width"), dict(command="run"), dict(request_sha256="b" * 64)):
        with pytest.raises(ValueError):
            api.review(**recommendation(permitted, **change))
    raw, pin = pair(dict(json.loads(permitted["permission"]), share_symbols=False))
    assert api.request(**dict(permitted, permission=raw, permission_sha256=pin)) is None


def test_catalog_required(permitted, tmp_path, upgrade):
    from tests.test_repair_keyword_selection import authorize
    from scripts import repair_keyword_preview as preview

    args = dict(upgrade)
    recipe = args.pop("recipe")
    row = dict(project_id=args["project_id"], attempt_id=args["attempt_id"], failure_sha256=args["failure_sha256"],
               rule_sha256=args.pop("rule_sha256"), approved=True)
    path = tmp_path / "receipt.json"
    path.write_bytes(args.pop("failure"))
    selected = authorize(dict(args, failure=path, recipes=[recipe], catalog=tmp_path / "approved.json"), row)
    evidence = recommendation(permitted)
    with pytest.raises(ValueError):
        api.approved_preview(approval=None, allow_local_diff=True, **evidence)
    with pytest.raises(ValueError):
        api.approved_preview(approval=selected, **evidence)
    with pytest.raises(ValueError):
        api.approved_preview(approval=selected, allow_local_diff=True, **recommendation(permitted, new="other"))
    with pytest.raises(ValueError):
        preview.stage(evidence, tmp_path / "output")
    assert not (tmp_path / "output").exists()
    diff = api.approved_preview(approval=selected, allow_local_diff=True, **evidence)
    assert b"+    return d.render(size=text)" in diff
    selected["catalog"].write_bytes(b"{}")
    with pytest.raises(ValueError):
        api.approved_preview(approval=selected, allow_local_diff=True, **evidence)
