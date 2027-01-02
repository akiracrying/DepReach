import pytest

from scripts import gitlab_preflight as check
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")

PARENT = ".gitlab-ci.yml"
LOCAL = "depreach.gitlab-ci.yml"
INCLUDE = "include:\n  - local: depreach.gitlab-ci.yml\n"
BUILD = "build:\n  script: echo ready\n"


@pytest.mark.parametrize("parent,local,expected", [
    (None, None, "no_parent"), (None, "job", "orphan_include"),
    ("depreach-sca:\n  script: echo ready\n", None, "standalone_candidate"),
    (BUILD, None, "parent_only"), (INCLUDE, "job", "existing"),
])
def test_layout(tmp_path, parent, local, expected):
    for name, value in ((PARENT, parent), (LOCAL, local)):
        if value is not None:
            (tmp_path / name).write_bytes(value.encode())
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    result = check.inspect(tmp_path)
    assert result["layout"] == expected and result["hosted"] == "unverified"
    assert "echo" not in str(result)
    assert before == {p.name: p.read_bytes() for p in tmp_path.iterdir()}


@pytest.mark.parametrize("name", [PARENT, LOCAL])
def test_unsafe(tmp_path, name):
    file = tmp_path / name
    file.write_bytes(b"x" * (check.LIMIT + 1))
    with pytest.raises(ValueError):
        check.inspect(tmp_path)
    file.unlink()
    target = tmp_path / "source"
    target.write_bytes(b"private")
    try:
        file.symlink_to(target)
    except OSError:
        file.hardlink_to(target)
    with pytest.raises((ValueError, OSError)):
        check.inspect(tmp_path)


@pytest.mark.parametrize("body,status", [
    (INCLUDE, "direct"), ("include: {local: depreach.gitlab-ci.yml}", "direct"), (BUILD, "absent"),
    (INCLUDE + INCLUDE, "unverified"), (INCLUDE + "    rules: []", "unverified"),
    ("include: &x {local: depreach.gitlab-ci.yml}\ncopy: *x", "unverified"),
    ("include: !reference [test]", "unverified"), ("include: {remote: 'https://example.test'}", "unverified"),
    ("include: {local: other, local: depreach.gitlab-ci.yml}", "unverified"),
    ("include: " + "[" * 20 + "]" * 20, "unverified"),
])
def test_include(tmp_path, body, status):
    (tmp_path / PARENT).write_bytes(body.encode())
    assert check.inspect(tmp_path)["include"] == status


IMAGE = "registry.example.org/team/sca@sha256:" + "ab" * 32


@pytest.mark.parametrize("included", [False, True])
@pytest.mark.parametrize("change,status", [("none", "exact"), ("space", "unverified"),
                                           ("image", "drift"), ("tags", "drift"), ("source", "drift")])
def test_canonical(tmp_path, included, change, status):
    args = check.profile(IMAGE, include_tags=change == "tags", source="osv" if change == "source" else "vdb")
    text = check.canonical(args, included)
    if change == "space":
        text += "\n"
    if change == "image":
        text = text.replace(IMAGE, "private")
    (tmp_path / (LOCAL if included else PARENT)).write_bytes(text.encode())
    result = check.inspect(tmp_path, check.profile(IMAGE))
    assert result["job" if included else "standalone"] == status
    assert "private" not in str(result) and IMAGE not in str(result)


def _split(root, parent=INCLUDE + BUILD, **options):
    args = check.profile(IMAGE, **options)
    (root / LOCAL).write_bytes(check.canonical(args, True).encode())
    (root / PARENT).write_bytes(parent.encode())
    return args


@pytest.mark.parametrize("parent,expected", [
    (INCLUDE + BUILD, "split"), (BUILD, "missing_include"),
    (INCLUDE + "depreach-sca: {allow_failure: true}", "conflicting_job"),
    (INCLUDE + "  - local: depreach.gitlab-ci.yml", "include_unverified"),
    (INCLUDE + "default: {image: other}", "unsupported_override"),
])
def test_effective(tmp_path, parent, expected):
    args = _split(tmp_path, parent)
    assert check.inspect(tmp_path, args)["effective"] == expected


def test_standalone_and_missing_local(tmp_path):
    args = check.profile(IMAGE)
    (tmp_path / PARENT).write_bytes(check.canonical(args, False).encode())
    assert check.inspect(tmp_path, args)["effective"] == "standalone"
    (tmp_path / PARENT).write_bytes(INCLUDE.encode())
    assert check.inspect(tmp_path, args)["effective"] == "missing_local"


PUBLISH = "publish:\n  stage: deploy\n  script: echo release\n"
NEED = "  needs: [depreach-sca]\n"


@pytest.mark.parametrize("extra,expected", [
    (NEED, "mandatory"), ("  needs: [{job: depreach-sca, optional: false}]", "mandatory"),
    ("  needs: [{job: depreach-sca, optional: true}]", "optional"),
    ("", "missing_need"), ("  needs: []", "missing_need"), (NEED + "  when: always", "bypassable"),
    (NEED + "  allow_failure: true", "allow_failure"), (NEED + "  rules: []", "unverified"),
    ("  needs: [depreach-sca, depreach-sca]", "unverified"), ("  needs: [$GATE]", "unverified"),
])
def test_gate(tmp_path, extra, expected):
    args = _split(tmp_path, INCLUDE + PUBLISH + extra)
    assert check.inspect(tmp_path, args, publish="publish")["gate"] == expected


@pytest.mark.parametrize("tags", [True, False])
def test_contexts(tmp_path, tags):
    args = _split(tmp_path, include_tags=tags)
    contexts = check.inspect(tmp_path, args)["contexts"]
    assert contexts.pop("tag_push") == ("covered" if tags else "not_covered")
    assert contexts == dict(default_branch="covered", web="covered", web_on_tag="covered", merge_request="covered")
    (tmp_path / PARENT).write_bytes((INCLUDE + BUILD + "workflow: {rules: [{when: never}]}").encode())
    assert set(check.inspect(tmp_path, args)["contexts"].values()) == {"unverified"}


@pytest.mark.parametrize("rules", [check._DEFAULT_RULES, check._VERIFY_RULES])
@pytest.mark.parametrize("tags", [False, True])
def test_conditional_regular_job_alone_cannot_establish_contexts(tmp_path, rules, tags):
    import yaml
    from scripts.gitlab_preflight_cli import run

    parent = INCLUDE + PUBLISH + NEED + "  rules: " + yaml.safe_dump(rules, default_flow_style=True)
    args = _split(tmp_path, parent, include_tags=tags)
    publish = "publish" if rules == check._DEFAULT_RULES else None
    result = run(tmp_path, args, publish)
    assert result["regular_stage"] == result["status"] == "unverified"
    assert set(result["contexts"].values()) == {"unverified"}
    for control in (parent + BUILD, BUILD + parent):
        _split(tmp_path, control, include_tags=tags)
        result = run(tmp_path, args, publish)
        assert result["regular_stage"] == "present" and result["status"] == "local_match"


def test_default_and_verify_rules_do_not_cover_tag_pushes(tmp_path):
    parent = (INCLUDE + PUBLISH + NEED + "  rules: [{if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'}]\n"
              + BUILD + """  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_PIPELINE_SOURCE == "web"'
""")
    for tags, expected in ((True, "unverified"), (False, "present")):
        args = _split(tmp_path, parent, include_tags=tags)
        result = check.inspect(tmp_path, args)
        assert result["regular_stage"] == expected
        assert result["contexts"]["tag_push"] == ("unverified" if tags else "not_covered")


@pytest.mark.parametrize("parent,expected", [
    ("", "missing"), (BUILD, "present"), ("stages: [release]\n" + BUILD, "unsupported_stage"),
    (BUILD + "  stage: .pre", "missing"), (BUILD + "  stage: .post", "missing"),
    (BUILD + "  rules: [{when: never}]", "skipped"), (BUILD + "  rules: [{if: $RUN}]", "unverified"),
    ("stages: [release]\n" + BUILD + "  stage: release", "present"),
])
def test_regular_stage(tmp_path, parent, expected):
    args = _split(tmp_path, INCLUDE + parent)
    assert check.inspect(tmp_path, args)["regular_stage"] == expected
