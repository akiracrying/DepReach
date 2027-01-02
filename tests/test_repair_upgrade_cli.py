import pytest

from scripts import repair_upgrade_cli as cli
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_upgrade_planner import approved, attempt, failed, repo, upgrade

pytestmark = pytest.mark.usefixtures("offline")


def command(job, options):
    args = []
    for key, value in job.items():
        args.extend(["--" + key.replace("_", "-"), str(value)])
    for item in options:
        args.append("--option")
        args.extend(str(item[k]) for k in ("family", "failure", "failure_sha256", "recipe", "rule_sha256",
                                           "catalog", "catalog_sha256"))
    return args


def test_read_only_cli(approved, tmp_path, capsys):
    job, options = approved
    before = snapshot(tmp_path)
    capsys.readouterr()
    assert cli.main(command(job, options)) == 0
    output = capsys.readouterr().out
    assert "after_failed" in output and options[0]["family"] in output and "1.3.0" in output
    assert cli.main(command(job, [])) == 2
    assert "Blocked" in capsys.readouterr().out
    assert snapshot(tmp_path) == before


def test_explicit_diff(approved, tmp_path, capsys):
    from tests.test_repair_upgrade_planner import owner

    job, options = approved
    raw, pin = owner(job, options[0])
    path = tmp_path / "choice.json"
    path.write_bytes(raw)
    argv = command(job, options) + ["--show-diff", str(path), pin]
    capsys.readouterr()
    assert cli.main(argv) == 0
    diff = capsys.readouterr().out
    assert "+++ b/requirements.txt" in diff and "+++ b/app.py" in diff and "test_app" not in diff
    (job["root"] / "test_app.py").unlink()
    assert cli.main(argv) == 2 and capsys.readouterr().out == ""
