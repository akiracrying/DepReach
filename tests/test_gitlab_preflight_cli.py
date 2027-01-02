import pytest

from scripts import gitlab_preflight_cli as cli
from tests.test_fleet import offline
from tests.test_gitlab_preflight import BUILD, IMAGE, INCLUDE, NEED, PUBLISH, _split

pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("parent,code,status", [
    (None, 3, "setup_required"), (BUILD, 3, "setup_required"),
    (INCLUDE + PUBLISH, 3, "gate_unverified"),
    (INCLUDE + PUBLISH + NEED, 0, "local_match"),
    (INCLUDE + PUBLISH + NEED + "  when: always", 3, "gate_unverified"),
])
def test_cli(tmp_path, capsys, parent, code, status):
    if parent:
        _split(tmp_path, parent.replace("echo", "secret"), include_tags=True)
    argv = [str(tmp_path), "--image", IMAGE, "--include-tags", "--publish-job", "publish"]
    assert cli.main(argv) == code
    text = capsys.readouterr().out
    assert status in text and "Hosted pipeline unverified" in text
    assert "secret" not in text and str(tmp_path) not in text and IMAGE not in text
    assert cli.main(argv) == code and capsys.readouterr().out == text


def test_bad_arguments(tmp_path, capsys):
    assert cli.main([str(tmp_path), "--image", "secret"]) == 2
    assert "secret" not in capsys.readouterr().out


@pytest.mark.parametrize("extra", [["--image", "secret"], ["--include-tags", "--include-tags"],
                                    ["--imag", "secret"], ["--json"], ["--publish-job", "../secret"]])
def test_machine(tmp_path, capsys, extra):
    import json

    argv = [str(tmp_path), "--image", IMAGE, "--json"]
    assert cli.main(argv + extra) == 2
    raw = capsys.readouterr().out
    assert "secret" not in raw and json.loads(raw)["status"] == "invalid_arguments"
    _split(tmp_path)
    assert cli.main(argv) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == 1 and data["hosted"] == "unverified"
    assert data["contexts"]["tag_push"] == "not_covered"
    assert cli.main([str(tmp_path / "secret"), *argv[1:]]) == 4
    assert json.loads(capsys.readouterr().out)["status"] == "unavailable"


def test_init(tmp_path, capsys):
    from scripts import ci_setup

    argv = [str(tmp_path), "--platform", "gitlab", "--sca", "--image", IMAGE]
    assert ci_setup.main(argv) == 0
    original = capsys.readouterr().out
    assert ci_setup.main(argv + ["--gitlab-preflight"]) == 3
    assert "setup_required" in capsys.readouterr().out
    assert not list(tmp_path.iterdir())
    assert ci_setup.main(argv) == 0 and capsys.readouterr().out == original
    (tmp_path / ".gitlab-ci.yml").write_bytes(original.encode())
    assert ci_setup.main(argv + ["--gitlab-preflight"]) == 0
    for extra in (["--write"], ["--gitlab-layout", "include"], ["--gitlab-preflight"]):
        with pytest.raises(SystemExit):
            ci_setup.main(argv + ["--gitlab-preflight", *extra])
    for flags in ([], ["--platform", "gitlab", "--image", IMAGE]):
        with pytest.raises(SystemExit):
            ci_setup.main([str(tmp_path), "--gitlab-preflight", *flags])
    assert len(list(tmp_path.iterdir())) == 1


@pytest.mark.parametrize("parent", [BUILD, INCLUDE + BUILD, BUILD + "workflow: {}", BUILD + "  rules: []",
                                    BUILD + "include: {remote: private}", BUILD + "depreach-sca: {}"])
def test_include_advice(tmp_path, capsys, parent):
    _split(tmp_path, parent)
    before = (tmp_path / ".gitlab-ci.yml").read_bytes()
    cli.main([str(tmp_path), "--image", IMAGE])
    assert (INCLUDE.strip() in capsys.readouterr().out) == (parent == BUILD)
    assert (tmp_path / ".gitlab-ci.yml").read_bytes() == before


@pytest.mark.parametrize("needs", [
    "  needs: [build]", "  needs: [{job: build, artifacts: false}, {job: depreach-sca, optional: true}]",
    "  needs: [$OTHER]", NEED, "  needs: [missing]", "  needs: [build, build]",
])
def test_needs_advice(tmp_path, needs):
    import yaml

    args = _split(tmp_path, INCLUDE + BUILD + PUBLISH + needs, include_tags=True)
    result = cli.run(tmp_path, args, "publish")
    if result["gate"] in {"missing_need", "optional"}:
        before, gate = yaml.safe_load(result["needs_example"])["needs"]
        assert before["job"] == "build" and gate == {"job": "depreach-sca"}
        if "artifacts" in needs:
            assert before["artifacts"] is False
    else:
        assert result["needs_example"] is None
