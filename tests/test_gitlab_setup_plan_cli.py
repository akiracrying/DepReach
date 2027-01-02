import json

import pytest

from scripts.gitlab_setup_cli import main
from tests.test_fleet import offline
from tests.test_gitlab_preflight import BUILD, IMAGE, LOCAL, PARENT, PUBLISH

pytestmark = pytest.mark.usefixtures("offline")


def test_operator(tmp_path, capsys):
    root, target = tmp_path / "source", tmp_path / "candidate"
    root.mkdir()
    (root / PARENT).write_bytes((BUILD + PUBLISH + "  needs: [build] # private").encode())
    argv = [str(root), "--image", IMAGE, "--profile", "release", "--publish-job", "publish"]
    assert main(argv) == 0
    text = capsys.readouterr().out
    assert "private" not in text and IMAGE not in text and "pending_review" in text
    assert not target.exists() and not (root / LOCAL).exists()
    assert main(argv + ["--json", "--stage", str(target)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["gate"] == "mandatory" and "diff" not in data
    assert main(argv + ["--stage", str(target)]) == 4
    capsys.readouterr()
    assert main(argv + ["--show-diff", "--json"]) == 0
    raw = capsys.readouterr().out
    assert "private" not in raw and json.loads(raw)["diff"]


@pytest.mark.parametrize("extra", [[], ["--profile", "release"], ["--profile", "scan", "--publish-job", "publish"],
                                   ["--profile", "scan", "--image", "secret"], ["--profile", "scan", "--write"]])
def test_arguments(tmp_path, capsys, extra):
    assert main([str(tmp_path), "--image", IMAGE, "--json", *extra]) == 2
    assert "secret" not in capsys.readouterr().out and not list(tmp_path.iterdir())


def test_init_plan(tmp_path, capsys):
    from scripts import ci_setup

    argv = [str(tmp_path), "--platform", "gitlab", "--sca", "--image", IMAGE]
    assert ci_setup.main(argv) == 0
    before = capsys.readouterr().out
    assert ci_setup.main(argv + ["--gitlab-plan"]) == 0
    text = capsys.readouterr().out
    assert "add_standalone" in text and IMAGE not in text and "gitlab_setup_cli" in text
    assert ci_setup.main(argv) == 0 and capsys.readouterr().out == before
    for extra in (["--write"], ["--gitlab-plan"], ["--gitlab-layout", "include"],
                  ["--gitlab-preflight"], ["--platform=gitlab"], ["--source", "osv"]):
        with pytest.raises(SystemExit):
            ci_setup.main(argv + ["--gitlab-plan", *extra])
    assert not list(tmp_path.iterdir())
