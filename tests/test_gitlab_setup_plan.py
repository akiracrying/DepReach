import pytest

from scripts import gitlab_preflight as check, gitlab_setup_plan as setup
from tests.test_fleet import offline
from tests.test_gitlab_preflight import BUILD, IMAGE, INCLUDE, LOCAL, PARENT, PUBLISH, NEED

pytestmark = pytest.mark.usefixtures("offline")


def _plan(root, body=None, **options):
    if body is not None:
        (root / PARENT).write_bytes(body.encode())
    before = {p.name: p.read_bytes() for p in root.iterdir()}
    args = check.profile(IMAGE)
    result = setup.plan(root, args, **options)
    assert result == setup.plan(root, args, **options)
    assert before == {p.name: p.read_bytes() for p in root.iterdir()}
    assert "private" not in repr(result) and str(root) not in str(result.summary())
    return result


def test_new(tmp_path):
    result = _plan(tmp_path)
    assert result.actions == ("add_standalone",)
    assert result.proposed == {PARENT: check.canonical(check.profile(IMAGE), False)}


def test_missing_local(tmp_path):
    result = _plan(tmp_path, INCLUDE + BUILD)
    assert result.actions == ("add_local_job",)
    assert result.proposed[PARENT] == INCLUDE + BUILD


@pytest.mark.parametrize("body", [BUILD + BUILD, BUILD + "workflow: {}", "depreach-sca: {}", "include: private"])
def test_ambiguous(tmp_path, body):
    result = _plan(tmp_path, body)
    assert result.status == "unsupported" and not result.proposed


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_minimal_include(tmp_path, newline):
    original = ("# private comment\n" + BUILD.rstrip()).replace("\n", newline)
    result = _plan(tmp_path, original)
    assert result.proposed[PARENT] == INCLUDE.replace("\n", newline) + original
    assert check._parse(result.proposed[PARENT]) == check._parse(INCLUDE + BUILD)
    assert result.actions == ("add_include", "add_local_job")


@pytest.mark.parametrize("body", ["---\n" + BUILD, BUILD + "  extends: .template", BUILD + ".private: {}",
                                  BUILD + "  rules: []", BUILD.replace("echo ready", "&x echo ready"),
                                  BUILD + "  stage: test\r\n"])
def test_unsupported_layout(tmp_path, body):
    assert not _plan(tmp_path, body).proposed


@pytest.mark.parametrize("spaces", [0, 2, 4])
def test_local_list(tmp_path, spaces):
    (tmp_path / "extra.yml").write_bytes(b"other: {script: echo ok}\n")
    indent = " " * spaces
    body = "include:\n" + indent + "- local: extra.yml # retained\n" + BUILD
    result = _plan(tmp_path, body)
    assert result.proposed[PARENT] == body.replace("- local:", "- local: " + LOCAL + "\n" + indent + "- local:")
    second = _plan(tmp_path, result.proposed[PARENT])
    assert second.actions == ("add_local_job",)


@pytest.mark.parametrize("entry", ["local: ../other.yml", "local: missing.yml", "remote: example",
                                    "local: other.yml", "local: $OTHER", "local: //extra.yml"])
def test_hidden_includes(tmp_path, entry):
    (tmp_path / "other.yml").write_text("depreach-sca: {script: echo private}")
    assert not _plan(tmp_path, "include:\n  - " + entry + "\n" + BUILD).proposed


@pytest.mark.parametrize("needs", ["  needs: [build]", "  needs: []",
                                    "  needs:\n    - job: build # retained\n      artifacts: false"])
def test_explicit_dag(tmp_path, needs):
    body = BUILD + PUBLISH + needs
    plan = _plan(tmp_path, body, publish="publish")
    result = check._parse(plan.proposed[PARENT])
    assert result["publish"]["needs"] == ["depreach-sca", *check._parse(body)["publish"]["needs"]]
    assert ("# retained" in body) == ("# retained" in plan.proposed[PARENT])


@pytest.mark.parametrize("extra", ["", "  needs: [absent]", "  needs: [build, build]",
                                    "  needs: [{job: depreach-sca, optional: true}]", NEED + "  rules: []"])
def test_no_shortcuts(tmp_path, extra):
    assert not _plan(tmp_path, BUILD + PUBLISH + extra, publish="publish").proposed


@pytest.mark.parametrize("body", [INCLUDE, INCLUDE + BUILD + "  stage: .pre", BUILD + "  stage: .post"])
def test_regular_job_required(tmp_path, body):
    result = _plan(tmp_path, body)
    assert result.actions == ("add_regular_stage_job",) and not result.proposed


def test_custom_stage(tmp_path):
    body = "stages: [verify]\n" + BUILD + "  stage: verify"
    assert _plan(tmp_path, body).proposed[PARENT] == INCLUDE + body
    assert not _plan(tmp_path, body + "\nworkflow: {}").proposed


@pytest.mark.parametrize("tags", [True, False])
def test_planned_contexts(tmp_path, tags):
    args = check.profile(IMAGE, include_tags=tags)
    candidate = setup.plan(tmp_path, args)
    contexts = candidate.summary()["scan_contexts"]
    assert contexts["default_branch"] == contexts["merge_request"] == contexts["web_on_tag"] == "covered"
    assert contexts["tag_push"] == ("covered" if tags else "not_covered")
    assert ("$CI_COMMIT_TAG" in candidate.proposed[PARENT]) == tags
    (tmp_path / PARENT).write_text(BUILD + "workflow: {rules: []}")
    refused = setup.plan(tmp_path, args)
    assert not refused.proposed and set(refused.contexts.values()) == {"unverified"}


def test_opt_in_insertions(tmp_path):
    import json

    body = "# private \u03bb\n" + BUILD + PUBLISH + "  needs: [build] # private"
    result = _plan(tmp_path, body, publish="publish")
    public = setup.preview(result)
    assert "diff" not in public and IMAGE not in json.dumps(public)
    changes = setup.preview(result, show_diff=True)["diff"]
    assert "private" not in json.dumps(changes)
    files = {PARENT: body.encode(), LOCAL: b""}
    for change in changes:
        name, pos = change["file"], change["offset"]
        raw = files[name]
        files[name] = raw[:pos] + change["insert"].encode() + raw[pos:]
    assert files == {k: v.encode() for k, v in result.proposed.items()}


def test_no_diff_on_ambiguity(tmp_path):
    assert setup.preview(_plan(tmp_path, BUILD + BUILD), show_diff=True)["diff"] == []


def test_external_staging(tmp_path):
    root, target = tmp_path / "source", tmp_path / "staged"
    root.mkdir()
    (root / "private.txt").write_text("private")
    candidate = _plan(root, BUILD)
    setup.stage(candidate, target)
    assert {p.name for p in target.iterdir()} == {PARENT, LOCAL}
    assert (root / PARENT).read_bytes() == BUILD.encode()
    assert not (root / LOCAL).exists()
    for path in (root, root / "new", target, tmp_path, tmp_path / "absent" / "new"):
        with pytest.raises((ValueError, OSError)):
            setup.stage(candidate, path)


@pytest.mark.parametrize("name", [PARENT, LOCAL])
def test_stale(tmp_path, name):
    root = tmp_path / "source"
    root.mkdir()
    candidate = _plan(root, BUILD)
    (root / name).write_bytes(b"changed")
    with pytest.raises(ValueError):
        setup.stage(candidate, tmp_path / "new")
    assert not (tmp_path / "new").exists()


def test_forged_output(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    candidate = _plan(root)
    candidate.proposed["../escape"] = "private"
    with pytest.raises(ValueError):
        setup.stage(candidate, tmp_path / "new")
    assert not (tmp_path / "escape").exists()


@pytest.mark.parametrize("tags", [True, False])
def test_preflight_before_staging(tmp_path, tags):
    root, target = tmp_path / "source", tmp_path / "approved"
    root.mkdir()
    (root / PARENT).write_bytes((BUILD + PUBLISH + "  needs: [build]").encode())
    candidate = setup.plan(root, check.profile(IMAGE, include_tags=tags), publish="publish")
    if tags:
        result = setup.stage(candidate, target)
        assert result["before"] == "setup_required" and result["after"] == "local_match"
        assert result["status"] == "pending_review" and result["gate"] == "mandatory"
    else:
        with pytest.raises(ValueError, match="Candidate preflight failed"):
            setup.stage(candidate, target)
        assert not target.exists()


@pytest.mark.parametrize("split", [False, True])
def test_upgrade(tmp_path, split):
    from scripts.gitlab_setup_cli import main

    old = IMAGE.replace("ab" * 32, "cd" * 32)
    name = LOCAL if split else PARENT
    if split:
        (tmp_path / PARENT).write_bytes((INCLUDE + BUILD).encode())
    raw = check.canonical(check.profile(old), split).encode()
    (tmp_path / name).write_bytes(raw)
    candidate = setup.upgrade(tmp_path, check.profile(IMAGE), old)
    assert candidate.proposed[name] == raw.decode().replace(old, IMAGE)
    assert candidate.actions == ("upgrade_image",)
    change, = setup.preview(candidate, show_diff=True)["diff"]
    assert change["file"] == name and change["remove_bytes"] == len(old) and change["insert"] == IMAGE
    argv = [str(tmp_path), "--image", IMAGE, "--profile", "scan", "--from-image", old]
    assert main(argv) == 0 and (tmp_path / name).read_bytes() == raw
    assert main(argv + ["--stage", str(tmp_path / "out")]) == 2
    (tmp_path / name).write_bytes(raw + b"# customized")
    assert main(argv) == 4


@pytest.mark.parametrize("layout", ["standalone", "split", "release", "list"])
def test_repeat(tmp_path, layout):
    root, target = tmp_path / "source", tmp_path / "review"
    root.mkdir()
    publish = None
    if layout != "standalone":
        body = BUILD
        if layout == "release":
            body += PUBLISH + "  needs: [build]\n"
            publish = "publish"
        if layout == "list":
            (root / "extra.yml").write_bytes(b"other: {script: echo ok}\n")
            body = "include:\n  - local: extra.yml\n" + body
        (root / PARENT).write_bytes(body.encode())
    profile = check.profile(IMAGE, include_tags=True)
    first = setup.plan(root, profile, publish=publish)
    setup.stage(first, target)
    again = setup.plan(target, profile, publish=publish)
    assert again.status == "unchanged" and again.proposed == first.proposed
    assert setup.preview(again, show_diff=True)["diff"] == []


@pytest.mark.parametrize("name", [PARENT, LOCAL, "extra.yml"])
def test_redirected_configuration(tmp_path, name, monkeypatch):
    from scripts import discovery

    root = tmp_path / "project"
    root.mkdir()
    (root / PARENT).write_bytes(("include:\n  - local: extra.yml\n" + BUILD).encode())
    target = tmp_path / "outside"
    target.write_bytes(b"other: {script: echo ok}\n")
    link = root / name
    link.unlink(missing_ok=True)
    try:
        link.symlink_to(target)
    except OSError:
        link.write_bytes(target.read_bytes())
        identity = link.stat().st_ino
        previous = discovery.redirected
        monkeypatch.setattr(discovery, "redirected", lambda info: info.st_ino == identity or previous(info))
    with pytest.raises((ValueError, OSError)):
        setup.plan(root, check.profile(IMAGE))


def test_changed_fragment(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    extra = root / "extra.yml"
    extra.write_bytes(b"other: {script: echo ok}\n")
    candidate = _plan(root, "include:\n  - local: extra.yml\n" + BUILD)
    extra.write_bytes(b"other: {script: echo no}\n")
    with pytest.raises(ValueError):
        setup.stage(candidate, tmp_path / "new")
    assert not (tmp_path / "new").exists()
