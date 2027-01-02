import pytest

from scripts import repair_keyword_selection as api
from tests.test_fleet import offline
from tests.test_repair_adaptation_checks import pair
from tests.test_repair_keyword_rule import upgrade


pytestmark = pytest.mark.usefixtures("offline")


def authorize(args, *rows):
    raw, pin = pair(dict(schema="depreach.keyword-approvals.v1", rules=list(rows)))
    args["catalog"].write_bytes(raw)
    return dict(args, catalog_sha256=pin)


@pytest.fixture
def selected(tmp_path, upgrade):
    args = dict(upgrade)
    receipt = tmp_path / "failure.json"
    receipt.write_bytes(args["failure"])
    args.update(failure=receipt, catalog=tmp_path / "catalog.json", recipes=[args.pop("recipe")])
    row = dict(project_id=args["project_id"], attempt_id=args["attempt_id"], failure_sha256=args["failure_sha256"],
               rule_sha256=args.pop("rule_sha256"), approved=True)
    return authorize(args, row)


def test_one_exact_approval(selected, upgrade):
    from tests.test_ci import read

    assert api.select(**selected)["rule_sha256"] == upgrade["rule_sha256"]
    row, = read(selected["catalog"])["rules"]
    for change in (dict(approved=1), dict(approved=False), dict(project_id="other"), dict(attempt_id="other"),
                   dict(failure_sha256="b" * 64), dict(rule_sha256="b" * 64)):
        with pytest.raises(ValueError):
            api.select(**authorize(selected, row | change))
    with pytest.raises(ValueError):
        api.select(**authorize(dict(selected, recipes=selected["recipes"] * 2), row, row))
    args = authorize(selected, row)
    recipe, = args["recipes"]
    recipe.write_bytes(recipe.read_bytes() + b" ")
    with pytest.raises(ValueError):
        api.select(**args)
