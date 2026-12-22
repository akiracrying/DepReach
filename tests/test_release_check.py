"""In-memory fixture contents and mocked, read-only Git. Never create a tag."""
import base64
import hashlib
import io
import json
import stat
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

from scripts import release_check


TAG, SHA = "v1.2.3", "a" * 40
NOTES = "docs/releases/v1.2.3.md"
TEXT = b"# Example release\n\nAuthored fixture.\n"
BASE = "depreach-1.2.3"
WHEEL, SDIST = BASE + "-py3-none-any.whl", BASE + ".tar.gz"
INFO = BASE + ".dist-info/"
METADATA = b"Metadata-Version: 2.4\nName: depreach\nVersion: 1.2.3\n\n"
FILES = {"depreach.py": b"raise AssertionError('must never import this')\n", "scripts/__init__.py": b"",
         "scripts/vulnerability_models.json": b"[]",
         "scripts/check_node.cjs": b"// synthetic", "scripts/checked_modules.py": b"pass",
         "scripts/npm_cli.cjs": Path(release_check.__file__).with_name("npm_cli.cjs").read_bytes(),
         **{f"scripts/{module}.py": b"pass" for module in
            ("ci", "ai_review", "watch", "watch_events", "demo", "ci_explain", "ci_setup", "ci_profile", "node_reviewed",
             "export_inventory", "check_python", "checked_wheels", "isolated_tests", "spdx",
             "python_reviewed", "python_wheel_sources", "python_witness",
             "review_catalog", "pub_lock", "swift_lock",
             "cargo_registry", "cargo_fix", "python_pin_graph",
             "doctor_sources", "doctor",
             "uv_contract", "uv_fix", "uv_resolver",
             "offline_install", "offline_bundle", "wheelhouse",
             "flag_control", "flag_rule", "flag_edit",
             "ci_supply", "supply_diff", "npm_supply", "supply_explain",
             "go_list", "go_graph", "go_releases",
             "go_fix", "go_artifacts", "go_contract",
             "migration", "python_migrate",
             "demo_extended", "demo_report",
             "risk", "risk_data", "risk_fetch")}}
ARGS = ["--tag", TAG, "--sha", SHA, "--main-sha", SHA]


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = Path(NOTES)
    path.parent.mkdir(parents=True)
    path.write_bytes(TEXT)
    objects = {"HEAD^{commit}": SHA, f"refs/tags/{TAG}^{{commit}}": SHA, "notes": TEXT}

    def fake_run(argv, **kwargs):
        assert argv[:2] == ["git", "--no-replace-objects"]
        assert kwargs["env"]["GIT_NO_LAZY_FETCH"] == "1"
        assert kwargs["check"] is True and kwargs["stdin"] == subprocess.DEVNULL
        if argv[2:4] == ["rev-parse", "--verify"]:
            value = objects[argv[4]].encode("ascii") + b"\n"
        else:
            assert argv[2:] == ["show", "HEAD:" + NOTES]
            value = objects["notes"]
        return subprocess.CompletedProcess(argv, 0, stdout=value)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: pytest.fail("No network expected"))
    return objects


def wheel(dist, *, extra=None, metadata=METADATA, tamper=False, link=False):
    files = {**FILES, INFO + "METADATA": metadata,
             INFO + "entry_points.txt": b"[console_scripts]\ndepreach = depreach:main\n"
                                        b"depreach-review = scripts.ai_review:main\n",
             INFO + "WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
             **(extra or {})}
    record = []
    with zipfile.ZipFile(dist / WHEEL, "w") as archive:
        for path, data in files.items():
            member = zipfile.ZipInfo(path)
            if link and path == "depreach.py":
                member.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(member, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
            record.append(f"{path},sha256={digest},{len(data)}\n")
        if tamper:
            record.pop(0)
        archive.writestr(INFO + "RECORD", "".join(record) + INFO + "RECORD,,\n")


def sdist(dist, *, extra=None, metadata=METADATA, link=False):
    files = {**FILES, "PKG-INFO": metadata, "pyproject.toml": b"[project]\nname='depreach'\n",
             NOTES: TEXT, **(extra or {})}
    with tarfile.open(dist / SDIST, "w:gz") as archive:
        for path, data in files.items():
            member = tarfile.TarInfo(BASE + "/" + path)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        if link:
            member = tarfile.TarInfo(BASE + "/link")
            member.type = tarfile.SYMTYPE
            member.linkname = "../outside"
            archive.addfile(member)


@pytest.fixture
def dist(checkout, tmp_path):
    path = tmp_path / "dist"
    path.mkdir()
    wheel(path)
    sdist(path)
    return path


def test_preflight_has_no_artifacts_and_normalizes_checkout_crlf(checkout, capsys):
    Path(NOTES).write_bytes(TEXT.replace(b"\n", b"\r\n"))
    assert release_check.main(ARGS) == 0
    assert json.loads(capsys.readouterr().out) == {
        "tag": TAG, "sha": SHA, "release_notes": NOTES,
        "notes_sha256": hashlib.sha256(TEXT).hexdigest(), "artifacts": []}


@pytest.mark.parametrize("tag", ["v1", "1.2.3", "v1.2.3rc1", "v1.2.3+build", "v01.2.3", "v1.02.3",
                                 "v1.2.03", "v١.٢.٣", "v1.2.3\n", "v1.2.3/../../other", "--help"])
def test_rejects_noncanonical_tags_before_git(tag, monkeypatch):
    monkeypatch.setattr(release_check, "_git", lambda *_: pytest.fail("Unexpected Git call"))
    with pytest.raises(ValueError, match="canonical"):
        release_check.check_release(tag, SHA, SHA)


@pytest.mark.parametrize("sha,main", [(SHA, "b" * 40), ("abcdef", "abcdef"), ("z" * 40, "z" * 40),
                                      ("0" * 40, "0" * 40), (SHA + "\n", SHA)])
def test_sha_must_be_full_and_equal_to_main(sha, main):
    with pytest.raises(ValueError, match="main SHA"):
        release_check.check_release(TAG, sha, main)


@pytest.mark.parametrize("ref", ["HEAD^{commit}", f"refs/tags/{TAG}^{{commit}}"])
def test_wrong_checkout_or_moved_tag(checkout, ref):
    checkout[ref] = "b" * 40
    with pytest.raises(ValueError, match="resolve"):
        release_check.check_release(TAG, SHA, SHA)


@pytest.mark.parametrize("body", [b"", b" \n\t", b"\xef\xbb\xbf\n", b"different contents"])
def test_empty_or_uncommitted_notes(checkout, body):
    Path(NOTES).write_bytes(body)
    assert release_check.main(ARGS) == 2


def test_missing_notes_or_git_object(checkout, monkeypatch):
    def missing(*_, **__):
        raise subprocess.CalledProcessError(128, ["git"])

    monkeypatch.setattr(subprocess, "run", missing)
    assert release_check.main(ARGS) == 2


def test_release_hashes_match_exact_artifacts_without_extracting(dist, capsys):
    assert release_check.main([*ARGS, "--dist", str(dist)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert {row["name"] for row in report["artifacts"]} == {WHEEL, SDIST}
    for row in report["artifacts"]:
        data = (dist / row["name"]).read_bytes()
        assert row["sha256"] == hashlib.sha256(data).hexdigest() and row["size"] == len(data)
    assert not Path("depreach.py").exists() and not Path(BASE).exists()


@pytest.mark.parametrize("writer", [wheel, sdist])
@pytest.mark.parametrize("metadata", [
    METADATA.replace(b"depreach", b"another"), METADATA.replace(b"1.2.3", b"1.2.4"),
    b"Version: 1.2.3\n" + METADATA, b"Name: depreach\n" + METADATA,
])
def test_metadata_must_match_exactly(dist, writer, metadata):
    writer(dist, metadata=metadata)
    with pytest.raises(ValueError, match="metadata"):
        release_check.check_release(TAG, SHA, SHA, dist)


@pytest.mark.parametrize("writer", [wheel, sdist])
@pytest.mark.parametrize("path", [".agents/skills/SKILL.md", "sub/.codex/config", "sub/AGENTS.md", "AgEnTs.MD",
                                  "scripts/../extra", "dir\\.codex\\file", "scripts/./x", "C:/bad"])
def test_rejects_agent_files_and_ambiguous_paths(dist, writer, path):
    writer(dist, extra={path: b"ignored"})
    assert release_check.main([*ARGS, "--dist", str(dist)]) == 2


@pytest.mark.parametrize("writer", [wheel, sdist])
def test_links_are_not_regular_artifact_members(dist, writer):
    writer(dist, link=True)
    with pytest.raises(ValueError, match="link"):
        release_check.check_release(TAG, SHA, SHA, dist)


def test_records_and_runtime_sources_are_cross_checked(dist):
    wheel(dist, tamper=True)
    with pytest.raises(ValueError, match="RECORD"):
        release_check.check_release(TAG, SHA, SHA, dist)
    wheel(dist, extra={"scripts/new.py": b"pass"})
    with pytest.raises(ValueError, match="Runtime files differ"):
        release_check.check_release(TAG, SHA, SHA, dist)


def test_wrong_source_notes_or_extra_artifacts(dist):
    sdist(dist, extra={NOTES: b"stale release notes"})
    with pytest.raises(ValueError, match="notes differ"):
        release_check.check_release(TAG, SHA, SHA, dist)
    (dist / "unexpected.whl").write_bytes(b"not an artifact")
    with pytest.raises(ValueError, match="exactly"):
        release_check.check_release(TAG, SHA, SHA, dist)


@pytest.mark.parametrize("filename", [WHEEL, SDIST])
def test_unreadable_archives_fail_without_dumping_the_input(dist, filename, capsys):
    (dist / filename).write_bytes(b"private-input")
    assert release_check.main([*ARGS, "--dist", str(dist)]) == 2
    captured = capsys.readouterr()
    assert "private-input" not in captured.err and not captured.out


def test_decompression_budget_applies_before_metadata(dist, monkeypatch):
    monkeypatch.setattr(release_check, "_MAX_EXPANDED", 128)
    with pytest.raises(ValueError, match="expanded size"):
        release_check.check_release(TAG, SHA, SHA, dist)
