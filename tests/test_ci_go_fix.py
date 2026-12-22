"""Verify a two-file Go proposal offline using independently computed module checksums."""
import base64
import hashlib
import json
import subprocess
from types import SimpleNamespace
import zipfile

import pytest

from scripts import ci, isolated_tests
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_go_list import _advisory, offline as offline
from tests.test_ci_go_plan import _hint
from tests.test_go_native import _fixture, _module
from tests.test_isolated_tests import IMAGE, _snapshot


_NAME = "example.org/leaf"
_BEFORE = "v1.2.3"
_AFTER = "v1.2.4"
_CHECK = ("--verify-image", IMAGE)
_APPLY = (*_CHECK, "--apply")
_PRIVATE = "private-go-receipt"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _hash1(files):
    # Go dirhash.Hash1 hashes a sorted list of inner checksums and file names.
    lines = "".join(f"{_sha(files[name])}  {name}\n" for name in sorted(files))
    return "h1:" + base64.b64encode(hashlib.sha256(lines.encode()).digest()).decode("ascii")


def _receipt(proxy, name, version):
    folder = proxy / name / "@v"
    with zipfile.ZipFile(folder / f"{version}.zip") as archive:
        contents = {key: archive.read(key) for key in archive.namelist()}
    return {
        "Path": name, "Version": version, "Sum": _hash1(contents),
        "GoModSum": _hash1({"go.mod": (folder / f"{version}.mod").read_bytes()}),
        "Dir": f"/cache/{_PRIVATE}", "Origin": {"URL": f"https://{_PRIVATE}.invalid/"},
    }


def _lines(row):
    prefix = f"{row['Path']} {row['Version']}"
    return f"{prefix} {row['Sum']}\n{prefix}/go.mod {row['GoModSum']}\n".encode()


def _inputs(root):
    return (root / "go.mod").read_bytes(), (root / "go.sum").read_bytes()


@pytest.fixture
def case(tmp_path):
    root, _ = _fixture(tmp_path)
    proxy = tmp_path / "proxy"
    _module(proxy, _NAME, _AFTER, {
        "go.mod": b"module example.org/leaf\n\ngo 1.22.0\n",
        "codec/codec.go": b"package codec\n// private-go-receipt\n",
    })
    records = [_receipt(proxy, "example.org/bridge", "v1.0.0"), _receipt(proxy, _NAME, _BEFORE),
               _receipt(proxy, _NAME, _AFTER)]
    downloads = tmp_path / "downloads.json"
    downloads.write_bytes(b"".join((json.dumps(item, indent=2) + "\n").encode() for item in records))
    (root / "go.sum").write_bytes(_lines(records[0]) + _lines(records[1]))
    (root / "app.go").write_bytes(b'package app\n\nimport _ "example.org/bridge"\n')
    original, sums = _inputs(root)
    target = original.replace(b"example.org/leaf v1.2.3", b"example.org/leaf v1.2.4", 1)
    assert target != original
    return SimpleNamespace(root=root, proxy=proxy, downloads=downloads, rows=records,
                           db=write(tmp_path / "advisories.json", [_hint()]),
                           before=(original, sums), after=(target, sums + _lines(records[2])))


@pytest.fixture
def checker(case, monkeypatch):
    state = SimpleNamespace(copies=[], fail_on=0, edit=None)

    def run(command, **kwargs):
        assert command[:2] == ["trusted-docker", "run"] and IMAGE in command
        assert not kwargs["shell"] and "--pull=never" in command
        assert command[command.index("--network") + 1] == "none"
        folder = _snapshot(command)
        assert not folder.is_relative_to(case.root)
        assert _inputs(case.root) == case.before
        assert (folder / "app.go").read_bytes() == (case.root / "app.go").read_bytes()
        state.copies.append(_inputs(folder))
        if len(state.copies) == 2 and state.edit:
            state.edit()
        return subprocess.CompletedProcess(command, int(len(state.copies) == state.fail_on))

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "trusted-docker")
    monkeypatch.setattr(isolated_tests.subprocess, "run", run)
    return state


def _args(case):
    return [str(case.root), "--offline", "--advisories", str(case.db),
            "--go-releases", str(case.downloads), "--go-proxy", str(case.proxy)]


def _scan(case, *flags, name="report", expected=0):
    output = case.root.parent / name
    code = ci.main([*_args(case), *flags, "-o", str(output)])
    summary = read(output / "summary.json")
    assert code == summary["exit_code"] == expected, summary
    assert all(_PRIVATE.encode() not in data for data in snapshot(output).values())
    if expected:
        assert not summary["applied"]
    if expected != 4:
        project, = summary["projects"]
        assert project["provider"] == "gomod" and project["manifest"] == "go.mod"
        assert not summary["errors"] and summary["coverage"] == "partial"
    return output, summary


def _proposal(output):
    return read(output / "project-0001/proposal.json")


def _assert_proposed(case, output, *, verified=False):
    proposal = _proposal(output)
    assert proposal["status"] == "proposed" and proposal["apply_eligible"] is verified
    assert proposal["project_tests"] == ("passed" if verified else "not_run")
    action, = proposal["actions"]
    assert action["candidate_version"] == _AFTER
    assert proposal["archives_checked"] == 3 and proposal["archive_verified"] is True
    html = (output / "index.html").read_text(encoding="utf-8")
    assert "Verified Go archives and module files · 3 releases" in html
    assert "Direct modules 1 · Indirect 1" in html
    assert "pkg:golang/example.org/leaf@v1.2.4" in html
    assert proposal["module_checks"] == {
        "status": "verified", "modules": 2, "direct": 1, "indirect": 1, "edges": 2, "releases": 3,
        "sums_added": len(case.after[1].splitlines()) - len(case.before[1].splitlines()),
    }
    for label, (module, sums) in (("before", case.before), ("after", case.after)):
        assert proposal[f"{label}_sha256"] == _sha(module)
        assert proposal[f"{label}_sum_sha256"] == _sha(sums)
    assert proposal["rescan"]["status"] == "passed" and not proposal["rescan"]["remaining"]
    assert proposal["rescan"]["input_sha256"] == proposal["after_sha256"]
    sbom = read(output / "project-0001/proposed-sbom.json")
    assert {item["purl"] for item in sbom["components"]} == {
        "pkg:golang/example.org/bridge@v1.0.0", "pkg:golang/example.org/leaf@v1.2.4",
    }
    row, = read(output / "findings.json")
    assert row["purl"] == "pkg:golang/example.org/leaf@v1.2.3"
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    risk, = read(output / "project-0001/open-risks.json")
    assert risk["status"] == "open" and risk["candidate_version"] == _AFTER
    assert len(read(output / "results.sarif")["runs"][0]["results"]) == 1


def test_preview_only_reports_the_exact_two_files_without_testing_or_writing(case):
    before = snapshot(case.root.parent)
    output, summary = _scan(case)
    assert summary["projects"][0]["update"] == "proposed" and not summary["applied"]
    assert not (output / "verification.json").exists()
    _assert_proposed(case, output)
    assert {p: data for p, data in snapshot(case.root.parent).items() if not p.is_relative_to(output)} == before


@pytest.mark.parametrize("existing", ["neither", "module", "both"])
def test_apply_checks_both_exact_copies_preserves_every_old_sum_and_repeats_cleanly(case, checker, existing):
    if existing != "neither":
        extra = _lines(case.rows[2])
        if existing == "module":
            extra = extra.splitlines(keepends=True)[1]
        (case.root / "go.sum").write_bytes(case.before[1] + extra)
        case.before = _inputs(case.root)
    output, summary = _scan(case, *_APPLY)
    assert checker.copies == [case.before, case.after]
    assert summary["verification"] == "passed"
    assert summary["applied"] == (["go.mod"] if existing == "both" else ["go.mod", "go.sum"])
    assert _inputs(case.root) == case.after
    assert set(case.before[1].splitlines()) <= set(case.after[1].splitlines())
    _assert_proposed(case, output, verified=True)
    repeat, clean = _scan(case, *_APPLY, name="repeat")
    assert not clean["findings"] and not clean["applied"] and read(repeat / "findings.json") == []
    assert clean["projects"][0]["update"] == "no_findings"
    assert _inputs(case.root) == case.after and checker.copies == [case.before, case.after]


def test_confirmation_without_apply_never_commits_the_tested_copies(case, checker):
    output, summary = _scan(case, *_CHECK)
    assert checker.copies == [case.before, case.after] and not summary["applied"]
    assert _inputs(case.root) == case.before
    _assert_proposed(case, output, verified=True)


def test_only_the_requirement_token_changes_with_comments_tabs_and_crlf(case, checker):
    module = (b"// example.org/leaf v1.2.3 was pinned here\r\n"
              b"module example.org/app\r\n\r\ngo 1.22.0\r\n\r\nrequire (\r\n"
              b"\texample.org/bridge v1.0.0\r\n"
              b"\texample.org/leaf\tv1.2.3  // indirect\r\n)\r\n")
    (case.root / "go.mod").write_bytes(module)
    (case.root / "go.sum").write_bytes(case.before[1].replace(b"\n", b"\r\n"))
    case.before = _inputs(case.root)
    case.after = module.replace(b"\tv1.2.3 ", b"\tv1.2.4 "), case.after[1].replace(b"\n", b"\r\n")
    output, _ = _scan(case, *_APPLY)
    assert _inputs(case.root) == case.after and checker.copies == [case.before, case.after]
    _assert_proposed(case, output, verified=True)


def test_failure_policy_precedes_application_checks(case, checker):
    output, summary = _scan(case, *_APPLY, "--fail-on", "any", expected=1)
    assert summary["policy"]["triggered"] and not checker.copies
    assert _inputs(case.root) == case.before and not (output / "verification.json").exists()
    _assert_proposed(case, output)


@pytest.mark.parametrize("apply", [False, True])
def test_a_second_advisory_for_the_target_blocks_the_update_even_in_preview(case, checker, apply):
    other = _advisory()
    other["id"] = "TEST-TARGET"
    other["affected"][0]["versions"] = ["1.2.4"]
    write(case.db, [_hint(), other])
    output, summary = _scan(case, *(_APPLY if apply else ()), expected=3)
    assert summary["projects"][0]["update"] == "blocked" and summary["findings"] == 1
    assert _proposal(output)["status"] == "blocked" and _proposal(output)["reason"] == "candidate_has_findings"
    assert not checker.copies and _inputs(case.root) == case.before


def test_a_second_affected_module_never_receives_an_implicit_upgrade(case, checker):
    other = _advisory()
    other["id"] = "TEST-BRIDGE"
    other["affected"][0].update(package={"ecosystem": "Go", "name": "example.org/bridge"}, versions=["1.0.0"])
    write(case.db, [_hint(), other])
    output, summary = _scan(case, *_APPLY, expected=3)
    assert summary["findings"] == 2 and summary["projects"][0]["update"] == "blocked"
    assert _proposal(output)["reason"] == "go_requires_one_candidate"
    assert not checker.copies and _inputs(case.root) == case.before


@pytest.mark.parametrize("kind", ["zip", "mod"])
def test_local_proxy_must_match_both_trusted_archive_and_go_mod_sums(case, checker, kind):
    folder = case.proxy / _NAME / "@v"
    if kind == "mod":
        path = folder / f"{_AFTER}.mod"
        path.write_bytes(path.read_bytes() + b"\n")
    else:
        prefix = f"{_NAME}@{_AFTER}/"
        with zipfile.ZipFile(folder / f"{_AFTER}.zip", "w") as archive:
            archive.writestr(prefix + "go.mod", (folder / f"{_AFTER}.mod").read_bytes())
            archive.writestr(prefix + "codec/codec.go", b"package codec\n// changed\n")
    output, _ = _scan(case, *_APPLY, expected=3)
    assert _proposal(output)["reason"] == f"go_artifact_{kind}_sum_mismatch"
    assert not checker.copies and _inputs(case.root) == case.before


@pytest.mark.parametrize("index,field", [(0, "Sum"), (1, "GoModSum"), (2, "Sum"), (2, "GoModSum")])
def test_go_sum_disagreement_is_never_repaired_by_overwriting_a_checksum(case, checker, index, field):
    raw = case.after[1] if index == 2 else case.before[1]
    altered = raw.replace(case.rows[index][field].encode(), _hash1({"other": b"mismatch"}).encode(), 1)
    assert altered != raw
    (case.root / "go.sum").write_bytes(altered)
    output, _ = _scan(case, *_APPLY, expected=3)
    proposal = _proposal(output)
    assert proposal["status"] == "blocked" and proposal["reason"] == "go_sum_mismatch"
    assert not checker.copies and _inputs(case.root) == (case.before[0], altered)


@pytest.mark.parametrize("failure,verification", [(1, "blocked"), (2, "failed")])
def test_failed_checks_leave_both_original_files_intact(case, checker, failure, verification):
    checker.fail_on = failure
    output, summary = _scan(case, *_APPLY, expected=3)
    assert checker.copies == [case.before, case.after][:failure] and summary["verification"] == verification
    assert not _proposal(output)["apply_eligible"] and _inputs(case.root) == case.before


@pytest.mark.parametrize("changed", ["go.mod", "go.sum", "receipts", "proxy", "advisories"])
def test_changed_inputs_invalidate_two_successful_checks_without_any_write(case, checker, changed):
    path = {"receipts": case.downloads, "advisories": case.db,
            "proxy": case.proxy / _NAME / "@v" / f"{_AFTER}.mod"}.get(changed, case.root / changed)
    original = path.read_bytes()
    checker.edit = lambda: path.write_bytes(original + b"\n")
    output, _ = _scan(case, *_APPLY, expected=3)
    assert checker.copies == [case.before, case.after] and not _proposal(output)["apply_eligible"]
    assert path.read_bytes() == original + b"\n"
    for index, name in enumerate(("go.mod", "go.sum")):
        assert (case.root / name).read_bytes() == case.before[index] + (b"\n" if name == changed else b"")


def test_source_changed_during_receipt_recheck_prevents_write(case, checker, monkeypatch):
    from scripts.go_fix import Update

    original = Update.confirm
    revision = b"package app\n// changed after the project checks\n"

    def raced(update, report, proposals):
        assert original(update, report, proposals)
        (case.root / "app.go").write_bytes(revision)
        return True

    monkeypatch.setattr(Update, "confirm", raced)
    output, summary = _scan(case, *_APPLY, expected=3)
    assert summary["verification"] == "passed" and _proposal(output)["reason"] == "go_inputs_changed"
    assert not _proposal(output)["apply_eligible"] and _inputs(case.root) == case.before
    assert (case.root / "app.go").read_bytes() == revision


def test_failure_writing_go_sum_rolls_back_the_already_replaced_go_mod(case, checker, monkeypatch):
    replace = ci._replace
    attempted = []

    def fail_second_file(path, before, after):
        attempted.append(path.name)
        if path.name == "go.sum":
            assert _inputs(case.root) == (case.after[0], case.before[1])
            raise OSError("simulated write failure")
        replace(path, before, after)

    monkeypatch.setattr(ci, "_replace", fail_second_file)
    output, summary = _scan(case, *_APPLY, expected=4)
    assert summary["projects"][0]["update"] == "blocked" and not _proposal(output)["apply_eligible"]
    assert _proposal(output)["reason"] == "go_apply_failed" and not summary["applied"]
    assert checker.copies == [case.before, case.after] and summary["errors"][0]["stage"] == "apply"
    assert attempted == ["go.mod", "go.sum", "go.mod"] and _inputs(case.root) == case.before


def test_invalid_receipts_stop_before_testing(case, checker):
    case.downloads.write_bytes(b'{"Path":')
    _, summary = _scan(case, *_APPLY, expected=4)
    assert summary["errors"] and not checker.copies and _inputs(case.root) == case.before


def test_default_output_cannot_write_into_approved_proxy(case, monkeypatch):
    monkeypatch.chdir(case.proxy)
    with pytest.raises(SystemExit) as exc:
        ci.main(_args(case))
    assert exc.value.code == 2 and not (case.proxy / ".depreach-ci").exists()


@pytest.mark.parametrize("issue", ["--go-releases", "--go-proxy", "--verify-image", "internal", "relative"])
def test_go_fix_options_require_a_trusted_pair_and_application_requires_checks(case, issue):
    args = _args(case)
    if issue == "--verify-image":
        args.append("--apply")
    elif issue == "internal":
        internal = case.root / "downloads.json"
        internal.write_bytes(case.downloads.read_bytes())
        args[args.index("--go-releases") + 1] = str(internal)
    elif issue == "relative":
        args[args.index("--go-proxy") + 1] = "proxy"
    else:
        index = args.index(issue)
        del args[index:index + 2]
    output = case.root.parent / "invalid"
    with pytest.raises(SystemExit) as exc:
        ci.main([*args, "-o", str(output)])
    assert exc.value.code == 2 and not output.exists()
