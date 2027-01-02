import json

import pytest

from scripts import repair_keyword_preview as cli
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_python_keyword_migrate import SOURCE
from tests.test_repair_keyword_rule import upgrade
from tests.test_repair_keyword_selection import selected


pytestmark = pytest.mark.usefixtures("offline")


def command(inputs):
    return [arg for key, value in inputs.items() for item in (value if key == "recipes" else [value])
            for arg in ("--recipe" if key == "recipes" else "--" + key.replace("_", "-"), str(item))]


def test_preview_only(selected, tmp_path, capsysbinary):
    before = snapshot(tmp_path)
    argv = command(selected)
    capsysbinary.readouterr()
    assert cli.main(argv) == 0
    assert json.loads(capsysbinary.readouterr().out) == dict(status="preview", change="python_keyword",
                                                            sites=1, risk="open", approval="pending")
    assert cli.main(argv + ["--show-diff"]) == 0
    diff = capsysbinary.readouterr().out
    assert diff.count(b"--- a/") == 2 and b"1.3.0" in diff and b"+    return d.render(size=text)" in diff
    with pytest.raises(SystemExit) as exc:
        cli.main(argv + ["--run", "private"])
    assert exc.value.code == 2 and not capsysbinary.readouterr().out
    for extra in ([], ["--show-diff"]):
        assert cli.main(command(dict(selected, attempt_id="other")) + extra) == 1
        assert capsysbinary.readouterr() == (b"", b"Keyword preview withheld.\n")
    assert snapshot(tmp_path) == before


def test_fresh_stage(selected, tmp_path, capsysbinary):
    target = tmp_path / "output"
    before = snapshot(selected["root"])
    args = command(selected) + ["--destination", str(target)]
    capsysbinary.readouterr()
    assert cli.main(args) == 0
    assert json.loads(capsysbinary.readouterr().out)["status"] == "staged"
    assert snapshot(selected["root"]) == before
    assert cli.verify(selected, target)["schema"] == "depreach.keyword-preview.v1"
    assert (target / "candidate/test_app.py").read_bytes() == before[selected["root"] / "test_app.py"]
    staged = snapshot(tmp_path)
    assert cli.main(args) == 1
    assert snapshot(tmp_path) == staged
    with pytest.raises(ValueError):
        cli.stage(selected, selected["root"] / "inside")
    (target / "candidate/test_app.py").write_bytes(b"pass")
    with pytest.raises(ValueError):
        cli.verify(selected, target)


def test_linked_parent(selected, tmp_path, monkeypatch):
    from scripts import discovery

    parent = tmp_path / "linked"
    parent.mkdir()
    inode = parent.stat().st_ino
    original = discovery.redirected
    monkeypatch.setattr(discovery, "redirected", lambda info: info.st_ino == inode or original(info))
    with pytest.raises(ValueError):
        cli.stage(selected, parent / "output")
    assert not list(parent.iterdir())


@pytest.mark.parametrize("upgrade", [
    (SOURCE.replace(b"width=text", b"width=d.render(width=text)"), [0, 1]),
    (SOURCE.replace(b"return", b"first = d.render(width=text)\n    return"), [0, 1]),
], indirect=True)
def test_overlapping_changes(upgrade, tmp_path, capsysbinary):
    from tests.test_ci import read, write
    from tests.test_repair_adaptation import attest, digest
    from tests.test_repair_keyword_selection import authorize

    recipe = upgrade["recipe"]
    write(recipe, dict(read(recipe), sites=2))
    args = attest(upgrade, rule_sha256=digest(recipe))
    row = dict(project_id=args["project_id"], attempt_id=args["attempt_id"], approved=True,
               rule_sha256=digest(recipe), failure_sha256=args["failure_sha256"])
    receipt = tmp_path / "host.json"
    receipt.write_bytes(args.pop("failure"))
    args.pop("rule_sha256")
    args.update(failure=receipt, recipes=[args.pop("recipe")], catalog=tmp_path / "catalog.json")
    argv = command(authorize(args, row))
    target = tmp_path / "new"
    nested = b"width=d." in (upgrade["root"] / "app.py").read_bytes()
    capsysbinary.readouterr()
    for extra in ([], ["--show-diff"], ["--destination", str(target)]):
        assert cli.main(argv + extra) == int(nested)
        assert bool(capsysbinary.readouterr().out) is not nested
    assert target.exists() is not nested
    if not nested:
        from scripts.repair_keyword_checks import regression
        assert len(json.loads(regression(authorize(args, row), target))["sites"]) == 2
