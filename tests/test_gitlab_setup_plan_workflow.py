"""Rehearse setup and policy separately without interpreting pipeline scripts."""
import pytest

from scripts import ci, gitlab_preflight as check, gitlab_setup_plan as setup
from tests.test_ci import advisory, read, write
from tests.test_fleet import offline
from tests.test_gitlab_preflight import IMAGE, LOCAL, PARENT

pytestmark = pytest.mark.usefixtures("offline")

TWO_STAGE = """stages: [build, deploy]
build:
  stage: build
  script: echo build
publish:
  stage: deploy
  script: echo release
  needs: [build]
"""


@pytest.mark.parametrize("version,code", [("1.3.0", 0), ("1.0.0", 1)])
def test_policy(tmp_path, version, code):
    root, target = tmp_path / "source", tmp_path / "candidate"
    root.mkdir()
    (root / PARENT).write_bytes(TWO_STAGE.encode())
    (root / "requirements.txt").write_bytes(f"demo=={version}\n".encode())
    candidate = setup.plan(root, check.profile(IMAGE, include_tags=True), publish="publish")
    result = setup.stage(candidate, target)
    assert result["status"] == "pending_review" and result["gate"] == "mandatory"
    assert set(p.name for p in target.iterdir()) == {PARENT, LOCAL}
    assert check._parse((target / PARENT).read_text())["publish"]["needs"] == ["depreach-sca", "build"]
    record = advisory()
    record["database_specific"]["severity"] = "CRITICAL"
    db = write(tmp_path / "db.json", [record])
    out = tmp_path / "report"
    assert ci.main([str(root), "--offline", "--advisories", str(db), "--fail-on", "critical", "-o", str(out)]) == code
    report = read(out / "summary.json")
    assert report["exit_code"] == code and report["findings"] == code
    assert (root / PARENT).read_bytes() == TWO_STAGE.encode() and not (root / LOCAL).exists()


def test_matrix(tmp_path):
    profile = check.profile(IMAGE, include_tags=True)
    job = check.canonical(profile, True)
    include = "include:\n  - local: depreach.gitlab-ci.yml\n"
    configured = include + TWO_STAGE.replace("[build]", "[depreach-sca, build]")
    cases = [
        (None, None, None, "pending_review", 1),
        (TWO_STAGE, None, "publish", "pending_review", 3),
        (configured, job, "publish", "unchanged", 0),
        (include + TWO_STAGE, job, "publish", "pending_review", 1),
        (include + TWO_STAGE, None, "publish", "pending_review", 2),
        (TWO_STAGE.replace("  needs: [build]", ""), None, "publish", "manual", 0),
        (include, job, None, "manual", 0),
        (TWO_STAGE + "workflow: {}", None, None, "unsupported", 0),
        (configured, job + "# customized", "publish", "unsupported", 0),
    ]
    manual = proposed = unchanged = edits = 0
    for i, (parent, local, publish, status, count) in enumerate(cases):
        root = tmp_path / str(i)
        root.mkdir()
        for name, body in ((PARENT, parent), (LOCAL, local)):
            if body is not None:
                (root / name).write_bytes(body.encode())
        result = setup.plan(root, profile, publish=publish)
        assert result.status == status
        assert len(setup.preview(result, show_diff=True)["diff"]) == count
        if result.proposed:
            setup.stage(result, tmp_path / f"candidate-{i}")
        manual += not result.proposed
        proposed += status == "pending_review"
        unchanged += status == "unchanged"
        edits += count
    assert (manual, proposed, unchanged, edits) == (4, 4, 1, 7)


def test_quick_start(tmp_path, capsys):
    import re
    import shlex
    from pathlib import Path
    from scripts import ci_setup, gitlab_preflight_cli, gitlab_setup_cli

    doc = (Path(__file__).resolve().parents[1] / "docs/GITLAB_SETUP_PLAN.md").read_text(encoding="utf8")
    commands = [shlex.split(line) for block in re.findall(r"```bash\n(.*?)```", doc, re.S)
                for line in block.splitlines()]
    source, staged = tmp_path / "source", tmp_path / "review"
    source.mkdir()
    variables = {"$APP": str(source), "$CANDIDATE": str(staged), "$IMAGE": IMAGE}
    assert len(commands) == 5
    for i, words in enumerate(commands):
        if i == 2:
            text = doc.split("```yaml\n")[1].split("```")[0]
            assert text == TWO_STAGE and not list(source.iterdir())
            (source / PARENT).write_bytes(text.encode())
        argv = [variables.get(k, k) for k in words]
        if i == 0:
            assert argv[:2] == ["depreach", "init"] and ci_setup.main(argv[2:]) == 0
        else:
            tool = gitlab_preflight_cli if i == 4 else gitlab_setup_cli
            assert argv[:4] == ["python", "-B", "-m", tool.__name__]
            assert tool.main(argv[4:]) == 0
        output = capsys.readouterr().out
        assert ("local_match" if i == 4 else "pending_review") in output
    assert (source / PARENT).read_bytes() == TWO_STAGE.encode() and not (source / LOCAL).exists()
