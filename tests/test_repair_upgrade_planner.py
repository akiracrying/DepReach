"""Simulated runner outcomes, with no candidate execution."""
import pytest

from scripts import repair_upgrade_planner as api
from tests.test_ci import repo
from tests.test_fleet import offline
from tests.test_repair_adaptation import failed
from tests.test_repair_keyword_rule import upgrade

pytestmark = pytest.mark.usefixtures("offline")


def case(tmp_path, inputs, family):
    job = dict(project_id="sample", attempt_id="trial-1",
               **{k: inputs[k] for k in ("root", "run", "revision", "upgraded")})
    path = tmp_path / (family + "-failure.json")
    path.write_bytes(inputs["failure"])
    option = dict(family=family, failure=path, **{k: inputs[k] for k in ("failure_sha256", "recipe", "rule_sha256")})
    return job, option


@pytest.fixture(params=["call", "keyword"])
def attempt(request, tmp_path):
    inputs = request.getfixturevalue("failed" if request.param == "call" else "upgrade")
    return case(tmp_path, inputs, request.param)


def test_diagnose(attempt):
    job, option = attempt
    result = api.diagnose(job, option)
    assert result["eligible"] and result["family"] == option["family"]
    assert result["diagnosis"] == "after_failed" and result["transitive"] == "unverified"
    option["failure"].write_bytes(b"private failure text")
    blocked = api.diagnose(job, option)
    assert not blocked["eligible"] and blocked["scan_exit_code"] == result["scan_exit_code"]


def authorize(job, option, **overrides):
    from tests.test_repair_adaptation_checks import pair

    row = dict(project_id=job["project_id"], attempt_id=job["attempt_id"], approved=True,
               failure_sha256=option["failure_sha256"], rule_sha256=option["rule_sha256"])
    family = "rename" if option["family"] == "call" else "keyword"
    raw, pin = pair(dict(schema=f"depreach.{family}-approvals.v1", rules=[row | overrides]))
    path = option["failure"].with_suffix(".catalog")
    path.write_bytes(raw)
    return dict(option, catalog=path, catalog_sha256=pin)


@pytest.fixture
def approved(attempt):
    job, option = attempt
    return job, [authorize(job, option)]


def test_catalog(attempt):
    job, option = attempt
    assert api.plan(job, [])["status"] == "blocked"
    valid = authorize(job, option)
    assert api.plan(job, [valid])["status"] == "eligible"
    assert not api.plan(job, [valid, valid])["choices"]
    for change in (dict(approved=False), dict(project_id="other"), dict(attempt_id="other")):
        assert not api.plan(job, [authorize(job, option, **change)])["choices"]


def owner(job, option, **changes):
    from tests.test_repair_adaptation_checks import pair

    choice = {k: option[k] for k in ("family", "failure_sha256", "catalog_sha256", "rule_sha256")}
    return pair(dict(schema="depreach.upgrade-selection.v1", project_id=job["project_id"],
                     attempt_id=job["attempt_id"], revision=job["revision"], **choice) | changes)


def test_owner(approved):
    job, options = approved
    option, = options
    assert api.select(job, options, owner(job, option))["family"] == option["family"]
    for field in ("project_id", "attempt_id", "catalog_sha256", "rule_sha256", "family", "model"):
        with pytest.raises(ValueError):
            api.select(job, options, owner(job, option, **{field: "other"}))
    with pytest.raises(ValueError):
        api.select(job, [], owner(job, option))


def test_stage(approved, tmp_path):
    job, options = approved
    selection = owner(job, options[0])
    target = tmp_path / "review-copy"
    with pytest.raises(ValueError):
        api.stage(job, options * 2, selection, target)
    assert not target.exists()
    assert api.stage(job, options, selection, target)["status"] == "staged"
    candidate = target / "candidate"
    assert (candidate / "test_app.py").read_bytes() == (job["root"] / "test_app.py").read_bytes()
    assert (candidate / "requirements.txt").read_bytes() == job["upgraded"].read_bytes()
    with pytest.raises(ValueError):
        api.stage(job, options, selection, target)


def test_stage_catalog_drift_before_publish(approved, tmp_path, monkeypatch):
    job, options = approved
    target = tmp_path / "withheld"
    catalog = options[0]["catalog"]
    before = set(tmp_path.rglob("*"))
    verify = api._verify

    def change_catalog(*args):
        result = verify(*args)
        catalog.write_bytes(b"{}")
        return result

    monkeypatch.setattr(api, "_verify", change_catalog)
    with pytest.raises(ValueError):
        api.stage(job, options, owner(job, options[0]), target)
    assert catalog.read_bytes() == b"{}"
    assert not target.exists() and set(tmp_path.rglob("*")) == before
