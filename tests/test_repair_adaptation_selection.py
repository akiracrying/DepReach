"""Preview a failed authored upgrade without staging or running a candidate."""
import pytest

from scripts import repair_adaptation_selection as api
from tests.test_ci import repo
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_adaptation import SOURCE, failed


pytestmark = pytest.mark.usefixtures("offline")


def test_read_only_preview(failed, tmp_path):
    before = snapshot(tmp_path)
    assert api.preview(**failed) == dict(diagnosis="after_failed", eligible=True,
                                        adaptation="single_python_call_rename",
                                        next_action="stage_for_isolated_checks", risk="open")
    for change in (dict(rule_sha256="0" * 64), dict(failure=b"private-sentinel"), dict(revision="b" * 40)):
        assert api.preview(**dict(failed, **change)) == dict(
            diagnosis="unconfirmed", eligible=False, adaptation="withheld", next_action="review_evidence", risk="open")
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("failed", [(SOURCE, [0, 125]), (SOURCE.replace(b"demo.old", b"demo.other"), [0, 1])],
                         indirect=True)
def test_no_eligible_rename(failed):
    assert api.preview(**failed)["eligible"] is False


def selection(inputs, attempt="trial-1"):
    from tests.test_repair_adaptation_checks import pair

    row = dict(project_id="demo", attempt_id=attempt, approved=True, failure_sha256=inputs["failure_sha256"],
               rule_sha256=inputs["rule_sha256"])
    raw, pin = pair(dict(schema="depreach.rename-approvals.v1", rules=[row]))
    return dict(project_id="demo", attempt_id=attempt, catalog=raw, catalog_sha256=pin, recipes=[inputs["recipe"]],
                failure_inputs={k: v for k, v in inputs.items() if k not in ("recipe", "rule_sha256")})


def catalog(args, rows, recipes):
    from tests.test_repair_adaptation_checks import pair

    raw, pin = pair(dict(schema="depreach.rename-approvals.v1", rules=rows))
    return dict(args, catalog=raw, catalog_sha256=pin, recipes=recipes)


@pytest.fixture
def approved(failed):
    return selection(failed)


def test_two_distinct_upgrades(failed, tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace
    from tests.test_ci import advisory, read, release, write
    from tests.test_repair_adaptation import failed as produce, attest, digest

    base = tmp_path / "second"
    base.mkdir()
    root = repo.__wrapped__(base)
    write(base / "db.json", [advisory(fix="1.4.0")])
    write(base / "releases.json", [release("1.4.0")])
    second = produce.__wrapped__(root, base, monkeypatch, SimpleNamespace())
    path = second["recipe"]
    target = "pkg:pypi/demo@1.4.0"
    write(path, dict(read(path), target_purl=target, new="replacement"))
    second["upgraded"].write_bytes((root / "requirements.txt").read_bytes().replace(b"1.2.0", b"1.4.0"))
    second = attest(dict(second, rule_sha256=digest(path)), target_purl=target, rule_sha256=digest(path))
    cases = [selection(failed), selection(second, "trial-2")]
    rows = [json.loads(case["catalog"])["rules"][0] for case in cases]
    recipes = [case["recipes"][0] for case in cases]
    for case, row in zip(cases, rows):
        result = api.select(**catalog(case, rows, recipes))
        assert result["rule_sha256"] == row["rule_sha256"] and result["eligible"]


def test_ambiguous_or_unauthorized(approved):
    import json

    row, = json.loads(approved["catalog"])["rules"]
    recipes = approved["recipes"]
    for bad in (dict(approved, project_id="other"), dict(approved, attempt_id="trial-2"),
                dict(approved, catalog_sha256="b" * 64), catalog(approved, [row] * 2, recipes * 2),
                catalog(approved, [row] * 13, recipes * 13), catalog(approved, [dict(row, approved=1)], recipes),
                catalog(approved, [dict(row, failure_sha256="b" * 64)], recipes)):
        with pytest.raises(ValueError, match="^Selection withheld$"):
            api.select(**bad)


def selection_command(tmp_path, approved):
    inputs = approved["failure_inputs"]
    paths = {k: inputs[k] for k in ("root", "run", "revision", "upgraded", "failure_sha256")}
    paths.update({k: approved[k] for k in ("project_id", "attempt_id", "catalog_sha256")})
    paths.update(failure=tmp_path / "failure.json", catalog=tmp_path / "approved.json", recipe=approved["recipes"][0])
    paths["failure"].write_bytes(inputs["failure"])
    paths["catalog"].write_bytes(approved["catalog"])
    return [arg for k, v in paths.items() for arg in ("--" + k.replace("_", "-"), str(v))]


def test_preview_then_stage_once(tmp_path, approved, capsys):
    import json

    command = selection_command(tmp_path, approved)
    before = snapshot(tmp_path)
    capsys.readouterr()
    assert api.main(command) == 0
    assert json.loads(capsys.readouterr().out) == api.select(**approved)
    assert snapshot(tmp_path) == before
    target = tmp_path / "attempt-trial-1"
    args = command + ["--destination", str(target)]
    assert api.main(args) == 0
    assert json.loads(capsys.readouterr().out)["staged"] is True
    assert (target / "candidate/app.py").read_bytes() == SOURCE.replace(b".old(", b".new(")
    assert all(p.read_bytes() == data for p, data in before.items())
    staged = snapshot(tmp_path)
    for destination in (target, tmp_path / "second"):
        assert api.main(command + ["--destination", str(destination)]) == 1
        assert capsys.readouterr() == ("", "Selection withheld.\n")
        assert snapshot(tmp_path) == staged


def test_revalidate_selection_before_staging(tmp_path, approved, capsys, monkeypatch):
    command = selection_command(tmp_path, approved)
    select = api.select

    def change(**inputs):
        result = select(**inputs)
        (tmp_path / "approved.json").write_bytes(b"{}")
        return result

    monkeypatch.setattr(api, "select", change)
    target = tmp_path / "attempt-trial-1"
    capsys.readouterr()
    assert api.main(command + ["--destination", str(target)]) == 1
    assert capsys.readouterr() == ("", "Selection withheld.\n")
    assert not target.exists()


def test_catalog_changed_after_candidate_generation(tmp_path, approved, capsys, monkeypatch):
    command = selection_command(tmp_path, approved)
    export = api.adaptation.export

    def change(**inputs):
        result = export(**inputs)
        path = tmp_path / "approved.json"
        path.write_bytes(path.read_bytes() + b" ")
        return result

    monkeypatch.setattr(api.adaptation, "export", change)
    target = tmp_path / "attempt-trial-1"
    capsys.readouterr()
    assert api.main(command + ["--destination", str(target)]) == 1
    assert capsys.readouterr() == ("", "Selection withheld.\n")
    assert not target.exists() and not list(tmp_path.glob(".selection-*"))
