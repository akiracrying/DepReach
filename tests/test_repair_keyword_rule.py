"""Authored keyword rules and isolated offline evidence."""
import pytest

from scripts import repair_keyword_rule as api
from tests.test_python_keyword_migrate import SOURCE, SELECT
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")
from tests.test_repair_adaptation_checks import pair
from scripts.protection_checks import _digest


RULE = dict(schema="depreach.python-keyword.v1", file="app.py", sha256=_digest(SOURCE),
            purl="pkg:pypi/demo@1.2.0", target_purl="pkg:pypi/demo@1.3.0", sites=1, new="size", **SELECT)


def test_separate_contract():
    assert api.load_rule(*pair(RULE)) == RULE
    raw, _ = pair(RULE)
    for invalid in (raw + b" ", raw[:-1] + b', "new": "other"}'):
        with pytest.raises(ValueError):
            api.load_rule(invalid, _digest(raw) if invalid.endswith(b" ") else _digest(invalid))


@pytest.mark.parametrize("fields", [
    dict(schema=1), dict(extra=True), dict(sites=True), dict(sites=129), dict(sha256="0" * 64),
    dict(target_purl="pkg:pypi/other@2.0"), dict(target_purl="pkg:pypi/demo@1.2"),
    dict(purl="pkg:pypi/demo@1.0?x=y"), dict(module="other"), dict(file="../app.py"),
    dict(file="test_app.py"), dict(function="exec()"), dict(new="width"), dict(new="class")])
def test_bad_rule(fields):
    with pytest.raises(ValueError):
        api.load_rule(*pair(RULE | fields))


@pytest.fixture
def upgrade(tmp_path, monkeypatch, request):
    from types import SimpleNamespace
    from tests.test_ci import repo
    from tests.test_repair_adaptation import failed, attest

    source, codes = getattr(request, "param", (SOURCE, [0, 1]))
    root = repo.__wrapped__(tmp_path)
    inputs = failed.__wrapped__(root, tmp_path, monkeypatch, SimpleNamespace(param=(source, codes)))
    raw, pin = pair(dict(RULE, sha256=_digest(source)))
    inputs["recipe"].write_bytes(raw)
    ids = dict(project_id="sample", attempt_id="trial-1")
    return attest(dict(inputs, rule_sha256=pin, **ids), schema="depreach.keyword-failure.v1", rule_sha256=pin, **ids)


def test_failed_upgrade(upgrade):
    assert api.eligible(**upgrade)
    for change in (dict(project_id="other"), dict(revision="b" * 40), dict(failure_sha256="b" * 64)):
        assert not api.eligible(**dict(upgrade, **change))
    for path in (upgrade["upgraded"], upgrade["run"] / "verification.json", upgrade["root"] / "app.py"):
        raw = path.read_bytes()
        path.write_bytes(raw + b" ")
        assert not api.eligible(**upgrade)
        path.write_bytes(raw)


@pytest.mark.parametrize("upgrade", [(SOURCE, [0, 0]), (SOURCE, [0, 125])], indirect=True)
def test_not_failed(upgrade):
    assert not api.eligible(**upgrade)
