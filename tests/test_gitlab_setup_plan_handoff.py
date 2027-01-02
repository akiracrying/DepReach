"""Race controls for the final candidate handoff."""
from pathlib import Path

import pytest

from scripts import gitlab_setup_plan as setup, gitlab_preflight as check
from tests.test_fleet import offline
from tests.test_gitlab_preflight import IMAGE, LOCAL, PARENT
from tests.test_gitlab_setup_plan_workflow import TWO_STAGE

pytestmark = pytest.mark.usefixtures("offline")


@pytest.fixture
def candidate(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / PARENT).write_bytes(TWO_STAGE.encode())
    return setup.plan(root, check.profile(IMAGE, include_tags=True), publish="publish")


@pytest.mark.parametrize("kind", ["changed", "extra", "source", "collision"])
def test_drift(candidate, tmp_path, monkeypatch, kind):
    target = tmp_path / "review"
    original = setup._write
    foreign = []

    def inject(plan, folder):
        original(plan, folder)
        if kind == "changed":
            path = folder / PARENT
            content = path.read_bytes().replace(b"echo release", b"echo changed")
        elif kind == "extra":
            path, content = folder / "extra.yml", b"private"
        elif kind == "source":
            path, content = plan.root / PARENT, b"changed"
        else:
            target.mkdir()
            path, content = target / "foreign", b"owned"
        path.write_bytes(content)
        foreign.append((path, content))

    monkeypatch.setattr(setup, "_write", inject)
    with pytest.raises((OSError, ValueError)):
        setup.stage(candidate, target)
    assert foreign and all(path.read_bytes() == data for path, data in foreign)
    assert target.exists() == (kind == "collision")


def test_second_file_error(candidate, tmp_path, monkeypatch):
    original = Path.open

    def fail(path, mode="r", *args, **kwargs):
        if mode == "xb" and path.name == LOCAL:
            raise OSError("second file failed")
        return original(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail)
    with pytest.raises(OSError):
        setup.stage(candidate, tmp_path / "review")
    assert set(tmp_path.iterdir()) == {candidate.root}


def test_complete(candidate, tmp_path):
    target = tmp_path / "review"
    setup.stage(candidate, target)
    assert {p.name: p.read_bytes() for p in target.iterdir()} == {
        name: text.encode() for name, text in candidate.proposed.items()}
    assert setup.plan(target, candidate.profile, publish="publish").status == "unchanged"


@pytest.mark.parametrize("kind", ["source", "staged", "empty_destination"])
def test_after_preflight(candidate, tmp_path, monkeypatch, kind):
    from scripts import gitlab_preflight_cli

    original = gitlab_preflight_cli.run
    target = tmp_path / "review"

    def change(root, *args):
        report = original(root, *args)
        if root != candidate.root:
            if kind == "source":
                (candidate.root / PARENT).write_bytes(b"edited")
            elif kind == "staged":
                (root / PARENT).write_bytes(b"foreign")
            else:
                target.mkdir()
        return report

    monkeypatch.setattr(gitlab_preflight_cli, "run", change)
    with pytest.raises((ValueError, OSError)):
        setup.stage(candidate, target)
    if kind == "empty_destination":
        assert target.is_dir() and not list(target.iterdir())
    else:
        assert not target.exists()
