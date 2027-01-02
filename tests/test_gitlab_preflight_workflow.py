"""Exercise authored local GitLab configurations without running any jobs."""
import json

import pytest
import yaml

from scripts import ci_setup, gitlab_preflight_cli as cli
from tests.test_fleet import offline
from tests.test_gitlab_preflight import BUILD, IMAGE, INCLUDE, LOCAL, NEED, PARENT, PUBLISH

pytestmark = pytest.mark.usefixtures("offline")


def _preview(root, capsys, *options):
    argv = [str(root), "--platform", "gitlab", "--sca", "--image", IMAGE, *options]
    assert ci_setup.main(argv) == 0
    return capsys.readouterr().out


def _check(root, capsys, expected, *options):
    before = {p.name: p.read_bytes() for p in root.iterdir() if p.is_file()}
    assert cli.main([str(root), "--image", IMAGE, "--json", *options]) == expected
    data = json.loads(capsys.readouterr().out)
    assert before == {p.name: p.read_bytes() for p in root.iterdir() if p.is_file()}
    assert data["hosted"] == "unverified"
    return data


@pytest.mark.parametrize("tags", [False, True])
def test_rehearsal(tmp_path, capsys, tags):
    parent = tmp_path / PARENT
    parent.write_bytes((BUILD + PUBLISH).encode())
    flags = ["--include-tags"] if tags else []
    preview = _preview(tmp_path, capsys, *flags)
    assert not (tmp_path / LOCAL).exists()
    job = yaml.safe_load(preview)["depreach-sca"]
    assert job["stage"] == ".pre" and job["allow_failure"] is False
    assert "merge_request_event" in job["rules"][0]["if"]
    assert "--apply" not in preview and "--github-draft" not in preview
    (tmp_path / LOCAL).write_bytes(preview.encode())
    result = _check(tmp_path, capsys, 3, *flags)
    assert result["include_example"] == INCLUDE.strip()
    parent.write_bytes((INCLUDE + BUILD + PUBLISH + NEED).encode())
    result = _check(tmp_path, capsys, 0 if tags else 3, *flags, "--publish-job", "publish")
    assert result["gate"] == "mandatory"
    assert result["contexts"]["merge_request"] == "covered"
    assert result["contexts"]["tag_push"] == ("covered" if tags else "not_covered")


def test_gate_regression_with_valid_scan_artifact(tmp_path, capsys):
    from scripts import ci
    from tests.test_ci import advisory, read, write
    from tests.test_gitlab_preflight import _split

    before, after = tmp_path / "before", tmp_path / "after"
    before.mkdir()
    after.mkdir()
    _split(before, INCLUDE + PUBLISH + NEED, include_tags=True)
    _split(after, INCLUDE + PUBLISH + "  needs: []", include_tags=True)
    (after / "requirements.txt").write_bytes(b"demo==1.0.0\n")
    db = write(tmp_path / "db.json", [advisory()])
    report = tmp_path / "scan"
    assert ci.main([str(after), "--offline", "--advisories", str(db), "--fail-on", "high", "-o", str(report)]) == 1
    assert read(report / "summary.json")["findings"] == 1
    capsys.readouterr()
    result = _check(after, capsys, 3, "--compare", str(before), "--publish-job", "publish", "--include-tags")
    assert result["comparison"] == dict(previous_gate="mandatory", previous_status="local_match",
                                        current_gate="missing_need", lost_local_match=True, publication_proven=False)


def test_documented_matrix(tmp_path, capsys):
    from collections import Counter
    from pathlib import Path

    guide = (Path(__file__).resolve().parents[1] / "docs/GITLAB.md").read_text(encoding="utf8")
    parent = guide.split("## Add to an existing pipeline", 1)[1].split("```yaml\n", 1)[1].split("```", 1)[0]
    assert 'depreach init . --platform gitlab --sca --image "$DEPREACH_IMAGE"' in guide
    assert (tmp_path / PARENT).exists() is False
    (tmp_path / PARENT).write_bytes(parent.encode())
    preview = _preview(tmp_path, capsys)
    cases = [
        (parent, preview, "checked"),
        (parent.replace("'/depreach.gitlab-ci.yml'", LOCAL), preview, "checked"),
        (parent, None, "unavailable"),
        (parent.replace("$CI_COMMIT_BRANCH", "$OTHER"), preview, "unsupported"),
        (parent + "workflow: {rules: []}", preview, "unsupported"),
        (parent, preview.replace(IMAGE, IMAGE.replace("ab" * 32, "cd" * 32)), "mismatched"),
    ]
    counts = Counter()
    for index, (text, job, expected) in enumerate(cases):
        root = tmp_path / str(index)
        root.mkdir()
        (root / PARENT).write_bytes(text.encode())
        if job is not None:
            (root / LOCAL).write_bytes(job.encode())
        result = _check(root, capsys, 0 if expected == "checked" else 3, "--publish-job", "release")
        actual = ("unavailable" if result["job"] == "missing" else
                  "mismatched" if result["job"] == "drift" else
                  "checked" if result["status"] == "local_match" else "unsupported")
        assert actual == expected
        counts[actual] += 1
    assert counts == {"checked": 2, "unavailable": 1, "unsupported": 2, "mismatched": 1}


def test_quick_start(tmp_path, capsys):
    import re
    import shlex
    from pathlib import Path

    guide = (Path(__file__).resolve().parents[1] / "docs/GITLAB_PREFLIGHT.md").read_text(encoding="utf8")
    commands = [shlex.split(line) for block in re.findall(r"```bash\n(.*?)```", guide, re.S)
                for line in block.splitlines() if line]
    values = {"$APP": str(tmp_path), "$DEPREACH_IMAGE": IMAGE}
    preview, inspect, verify = [[values.get(word, word) for word in argv] for argv in commands]
    assert preview[:2] == inspect[:2] == ["depreach", "init"]
    assert verify[:4] == ["python", "-B", "-m", "scripts.gitlab_preflight_cli"]
    assert ci_setup.main(inspect[2:]) == 3
    capsys.readouterr()
    parent = guide.split("```yaml\n", 1)[1].split("```", 1)[0]
    (tmp_path / PARENT).write_bytes(parent.encode())
    assert ci_setup.main(preview[2:]) == 0
    (tmp_path / LOCAL).write_bytes(capsys.readouterr().out.encode())
    assert ci_setup.main(inspect[2:]) == 0
    capsys.readouterr()
    assert cli.main(verify[4:]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["gate"] == "mandatory" and report["hosted"] == "unverified"


@pytest.mark.parametrize("extra,valid", [
    ("", True), ("  rules: [{when: never}]\n", False), ("  needs: [publish]\n", False),
    ("  needs: [missing]\n", False), ("  needs: [prepare]\nprepare:\n  script: echo ok\n", True),
    ("  needs: [prepare]\nprepare:\n  script: echo ok\n  needs: [build]\n", False),
    ("  needs: [prepare]\nprepare:\n  script: echo ok\n  needs: [missing]\n", False),
    ("  needs: [prepare]\nprepare:\n  script: echo ok\n  when: never\n", False),
    ("  allow_failure: true\n", False), ("  rules: [{if: $DYNAMIC}]\n", False),
])
def test_upstream(tmp_path, capsys, extra, valid):
    from pathlib import Path
    from tests.test_gitlab_preflight import _split

    guide = (Path(__file__).resolve().parents[1] / "docs/GITLAB_PREFLIGHT.md").read_text(encoding="utf8")
    parent = guide.split("```yaml\n", 1)[1].split("```", 1)[0].replace("publish:", extra + "publish:")
    _split(tmp_path, parent, include_tags=True)
    flags = ["--publish-job", "publish", "--include-tags"]
    code = 0 if valid else 3
    report = _check(tmp_path, capsys, code, *flags)
    assert (report["gate"] == "mandatory") == valid
    assert (report["status"] == "local_match") == valid
    assert cli.main([str(tmp_path), "--image", IMAGE, *flags]) == code
    text = capsys.readouterr().out
    assert ("Publish dependency mandatory" in text) == valid
    assert ("local_match" in text) == valid
