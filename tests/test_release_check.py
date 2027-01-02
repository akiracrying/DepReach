"""In-memory fixture contents and mocked, read-only Git. Never create a tag."""
import ast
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
PIN = "scripts/action_commit.json"
STAMP = b'{"repository":"akiracrying/DepReach","sha":"' + SHA.encode("ascii") + b'"}\n'
NOTES = "docs/releases/v1.2.3.md"
TEXT = b"# Example release\n\nAuthored fixture.\n"
NOTICE = b"MIT License\n\nSynthetic release notice\n"
WHEEL_FILES = {}
SDIST_FILES = {}
BASE = "depreach-1.2.3"
WHEEL, SDIST = BASE + "-py3-none-any.whl", BASE + ".tar.gz"
INFO = BASE + ".dist-info/"
METADATA = b"Metadata-Version: 2.4\nName: depreach\nVersion: 1.2.3\n\n"
_REQUIRED_MODULES = (
    "action_pin", "action_autofix", "action_watch", "evidence_bundle", "reach_entrypoints", "build_paths", "build_diff",
    "sca_brief", "sca_workflow",
    "auto_evidence", "auto_links", "auto_node", "auto_python", "auto_report",
    "actions_yaml", "actions_inventory", "actions_scan",
    "review_files", "review_provenance",
    "shadow", "shadow_candidates", "shadow_html", "shadow_provider",
    "unresolved_rank",
    "repair_changes", "repair_checks", "repair_rank",
    "advisory_source", "advisory_replay",
    "risk_comparison", "risk_replay",
    "python_alternatives",
    "shadow_build", "shadow_bytecode", "shadow_source",
    "shadow_dart", "shadow_swift",
    "mitigations", "release_check", "pnpm_lock", "pnpm_supply", "pnpm_workspace", "watch_setup",
    "go_scope", "go_osv",
    "build_calls", "go_call_review", "go_capture",
    "jvm_review", "jvm_jars", "jvm_class",
    "gradle_build", "gradle_graph",
    "dotnet_review", "dotnet_capture",
    "cargo_graph", "cargo_build",
    "pub_build", "pub_graph",
    "dart_review", "dart_units",
    "dart_tokens",
    "swift_build", "swift_graph",
    "swift_review", "swift_sil",
    "hex_lock",
    "mix_build",
    "rebar_lock", "rebar_build",
    "beam_file", "erlang_review", "shadow_erlang",
    "r_review", "r_syntax", "shadow_r",
    "renv_lock", "renv_version", "renv_build",
    "bioconductor",
    "julia_build", "julia_version", "julia_manifest", "snapshot_graph",
    "julia_syntax", "julia_review", "shadow_julia",
    "haskell_review", "shadow_haskell",
    "ocaml_review", "shadow_ocaml", "shadow_chain",
    "cabal_build", "cabal_plan", "cabal_version",
    "opam_build", "opam_switch", "opam_version",
    "deno_lock", "deno_build",
    "deno_esm", "deno_review", "shadow_deno",
    "lua_syntax", "lua_review",
    "gleam_build", "gleam_manifest",
    "debian_version", "dpkg_build", "dpkg_status",
    "alpine_version", "apk_build", "apk_installed",
    "wordpress_version", "wordpress_inventory", "wordpress_build",
    "purl_catalog", "purl_build",
    "cocoapods_lock", "cocoapods_build",
    "carton_lock", "carton_build",
    "luarocks_lock", "luarocks_build",
    "zig_archive", "zig_build", "zig_manifest",
    "shards_lock", "shards_build",
    "conan_build", "conan_graph",
    "cpp_elf", "cpp_ir", "cpp_review", "shadow_cpp",
    "vcpkg_status", "vcpkg_build",
    "vcpkg_osv",
    "rust_calls", "rust_inputs", "rust_review",
    "php_calls", "php_inputs", "php_review",
    "class_review", "ruby_calls", "ruby_inputs", "ruby_review",
    "capabilities", "capability_data", "capability_html",
    "npm_bundle", "preview_bundle", "check_preview", "checked_go",
    "reach_explain", "reach_guidance",
    "python_graph", "python_environment",
    "nuget_contract", "nuget_packages", "nuget_fix", "paired_update",
    "composer_contract", "composer_fix", "composer_packages", "composer_resolver",
    "gem_contract", "gem_fix", "gem_packages", "gem_resolver", "locked_patch",
    "pub_contract", "pub_fix", "pub_packages", "pub_resolver",
    "yarn_contract", "yarn_fix", "yarn_packages", "yarn_resolver",
    "yarn_lock",
    "analysis_session", "bom", "cache", "composition_analysis", "dependency_sources", "detect_type", "reachability",
    "ci_data", "ci_diff", "ci_html", "scan_summary", "html_report", "sarif_report", "reachability_result",
    "discovery", "inventory", "polyglot", "python_locks", "remediation", "package_metadata", "update_db",
    "osv", "osv_batch", "maven_tree", "maven_version", "nuget_assets", "nuget_version",
    "node_coverage", "node_test_evidence", "node_evidence", "node_entrypoints", "node_imports", "node_resolution",
    "node_symbols", "javascript_syntax", "javascript_bindings", "javascript_values",
    "typescript_strip",
    "npm_inventory", "npm_constraints", "npm_paths", "npm_sources", "source_store",
)
FILES = {
    **{path: b"pass" for path in release_check._RUNTIME_FILES if path.endswith(".py")},
    "depreach.py": b"raise AssertionError('must never import this')\n", "scripts/__init__.py": b"",
    "scripts/vulnerability_models.json": b"[]",
    "scripts/check_node.cjs": b"// synthetic", "scripts/check_pnpm.cjs": b"// synthetic",
    "scripts/check_go.go": b"package main\n",
    "scripts/go_calls.go": b"package main\n",
    "scripts/go_http_entries.go": b"package main\n",
    "scripts/gradle_capture.gradle": b"// synthetic capture\n",
    "scripts/il_capture.cs": b"class Capture {}\n",
    "scripts/il_capture.csproj.in": b"<Project />\n",
    "scripts/npm_cli.cjs": Path(release_check.__file__).with_name("npm_cli.cjs").read_bytes(),
}
CAPTURE_TOOLS = {path: b"synthetic capture\n" for path in release_check._CAPTURE_TOOLS}
ARGS = ["--tag", TAG, "--sha", SHA, "--main-sha", SHA]


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = Path(NOTES)
    path.parent.mkdir(parents=True)
    path.write_bytes(TEXT)
    monkeypatch.setitem(WHEEL_FILES, INFO + "licenses/LICENSE", NOTICE)
    monkeypatch.setitem(SDIST_FILES, "LICENSE", NOTICE)
    objects = {"HEAD^{commit}": SHA, f"refs/tags/{TAG}^{{commit}}": SHA, "notes": TEXT}

    def fake_run(argv, **kwargs):
        assert argv[:2] == ["git", "--no-replace-objects"]
        assert kwargs["env"]["GIT_NO_LAZY_FETCH"] == "1"
        assert kwargs["env"]["GIT_OPTIONAL_LOCKS"] == "0"
        assert kwargs["check"] is True and kwargs["stdin"] == subprocess.DEVNULL
        if argv[2:4] == ["rev-parse", "--verify"]:
            value = objects[argv[4]].encode("ascii") + b"\n"
        elif argv[2:] == ["rev-parse", "--is-shallow-repository"]:
            value = objects.get("shallow", b"false\n")
        elif argv[2:] == ["status", "--porcelain=v1", "-z", "--untracked-files=all", "--", "docs/releases"]:
            value = objects.get("dirty", b"")
        elif argv[2:] == ["ls-tree", "-z", "--name-only", SHA, "--", "docs/releases/"]:
            value = objects.get("names", NOTES.encode() + b"\0")
        elif argv[2:] == ["show-ref", "--head", "--dereference"]:
            value = SHA.encode() + b" HEAD\n" + objects.get("refs", b"")
            if objects.get("moved"):
                objects["HEAD^{commit}"] = "b" * 40
        elif argv[2:] == ["show", objects["HEAD^{commit}"] + ":LICENSE"]:
            value = objects.get("license", NOTICE)
        elif argv[2] == "show" and argv[3].startswith(objects["HEAD^{commit}"] + ":tools/"):
            assert argv[3].partition(":")[2] in release_check._CAPTURE_TOOLS
            value = b"synthetic capture\n"
        else:
            assert argv[2:] == ["show", objects["HEAD^{commit}"] + ":" + NOTES]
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
             **WHEEL_FILES, **(extra or {})}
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
    files = {**FILES, **CAPTURE_TOOLS, "PKG-INFO": metadata, "pyproject.toml": b"[project]\nname='depreach'\n",
             NOTES: TEXT, **SDIST_FILES, **(extra or {})}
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
def dist(checkout, tmp_path, monkeypatch):
    path = tmp_path / "dist"
    path.mkdir()
    monkeypatch.setitem(FILES, PIN, STAMP)
    wheel(path)
    sdist(path)
    return path


def test_preflight_has_no_artifacts_and_normalizes_checkout_crlf(checkout, capsys):
    Path(NOTES).write_bytes(TEXT.replace(b"\n", b"\r\n"))
    assert release_check.main(ARGS) == 0
    assert json.loads(capsys.readouterr().out) == {
        "tag": TAG, "sha": SHA, "release_notes": NOTES,
        "notes_sha256": hashlib.sha256(TEXT).hexdigest(), "artifacts": []}


def _ref(tag, commit="b" * 40):
    return f"{commit} refs/tags/{tag}\n".encode()


@pytest.mark.parametrize("refs", [
    b"", _ref("v0.20.100") + _ref("v1.2.2") + _ref("v9.0.0-rc1") + _ref("v01.2.4"),
    _ref(TAG, SHA), _ref(TAG) + _ref(TAG + "^{}", SHA), _ref(TAG + "^{}", SHA) + _ref(TAG),
])
def test_plan_first_advance_or_retry(checkout, refs, capsys):
    checkout["refs"] = refs
    names = ("v1.0.0", "v0.99.99", TAG, "v2.0.0+build", "v1.02.4", "v9.0.0rc1", "v٣.٤.٥", "README")
    checkout["names"] = b"".join(f"docs/releases/{name}.md\0".encode() for name in names)
    for opts in ([], ["--sha", SHA, "--main-sha", SHA]):
        assert release_check.main(["--next-tag", *opts]) == 0
        out, err = capsys.readouterr()
        assert out == TAG + "\n" and not err


@pytest.mark.parametrize("refs", [
    _ref(TAG), _ref("v1.2.10"), _ref("v10.0.0"), _ref("v2.1.0") + _ref(TAG, SHA),
    _ref("v0.2.0", SHA), _ref("v1.1.0", SHA) + _ref(TAG, SHA),
    _ref("v1.2.2") + _ref("v1.2.2^{}", SHA), _ref(TAG) + _ref(TAG + "^{}", "c" * 40),
])
def test_plan_rejects_stale_notes_downgrades_and_second_tags(checkout, refs, capsys):
    checkout["refs"] = refs
    assert release_check.main(["--next-tag"]) == 2
    assert not capsys.readouterr().out


@pytest.mark.parametrize("change", [
    {"shallow": b"true\n"}, {"moved": True}, {"names": b"docs/releases/v1.2.4-rc1.md\0"},
    {"dirty": b" M docs/releases/v1.2.3.md\0"}, {"dirty": b"M  docs/releases/v1.2.3.md\0"},
    {"dirty": b"?? docs/releases/v1.2.4.md\0"}, {"notes": b"other notes"},
    {"names": b"docs/releases/v1.2.10.md\0docs/releases/v1.2.3.md\0"},
])
def test_plan_requires_committed_notes_at_exact_head(checkout, change, capsys):
    checkout.update(change)
    assert release_check.main(["--next-tag"]) == 2
    assert not capsys.readouterr().out


@pytest.mark.parametrize("opts", [
    ["--sha", SHA], ["--main-sha", SHA], ["--sha", "b" * 40, "--main-sha", "b" * 40],
    ["--sha", SHA, "--main-sha", "b" * 40],
])
def test_plan_pins_both_sha_values_together(checkout, opts, capsys):
    assert release_check.main(["--next-tag", *opts]) == 2
    assert not capsys.readouterr().out


@pytest.mark.parametrize("opts", [
    ["--next-tag", "--dist", "dist"], ["--next-tag", *ARGS], ["--tag", TAG], ["--sha", SHA],
])
def test_plan_and_preflight_are_distinct_modes(opts, monkeypatch):
    monkeypatch.setattr(release_check, "_git", lambda *_: pytest.fail("Unexpected Git call"))
    with pytest.raises(SystemExit) as exc:
        release_check.main(opts)
    assert exc.value.code == 2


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


@pytest.mark.parametrize("writer,files,path", [
    (wheel, WHEEL_FILES, INFO + "licenses/LICENSE"), (sdist, SDIST_FILES, "LICENSE"),
])
@pytest.mark.parametrize("notice", [None, b"", NOTICE + b" ", b"MIT License\n\nprivate-input\n"])
def test_dist_requires_each_committed_notice(dist, writer, files, path, notice, capsys, monkeypatch):
    if notice is None:
        monkeypatch.delitem(files, path)
    else:
        monkeypatch.setitem(files, path, notice)
    writer(dist)
    assert release_check.main([*ARGS, "--dist", str(dist)]) == 2
    out, err = capsys.readouterr()
    assert not out and "license notice" in err.lower() and "private-input" not in err


def test_dist_uses_committed_notice_even_if_checkout_and_both_archives_agree(checkout, dist, capsys):
    Path("LICENSE").write_bytes(NOTICE)
    checkout["license"] = b"MIT License\n\nprivate-commit\n"
    assert release_check.main([*ARGS, "--dist", str(dist)]) == 2
    out, err = capsys.readouterr()
    assert not out and err == "Release check failed. License notice differs from the release commit\n"
    wheel(dist, extra={INFO + "licenses/LICENSE": checkout["license"].replace(b"\n", b"\r\n")})
    sdist(dist, extra={"LICENSE": checkout["license"]})
    assert release_check.main([*ARGS, "--dist", str(dist)]) == 0
    assert "private-commit" not in capsys.readouterr().out


def test_unstamped_local_archives_are_valid_but_not_publishable(checkout, tmp_path):
    local = tmp_path / "local"
    local.mkdir()
    wheel(local)
    sdist(local)
    sources = release_check._wheel((local / WHEEL).read_bytes(), "1.2.3")
    assert "scripts/action_pin.py" in sources and PIN not in sources
    assert sources == release_check._sdist((local / SDIST).read_bytes(), "1.2.3", NOTES, TEXT)
    with pytest.raises(ValueError, match="GitHub Action revision"):
        release_check.check_release(TAG, SHA, SHA, local)


def test_required_runtime_covers_unconditional_local_imports():
    """Parse only the checkout. Never read or import Python from a distribution."""
    root = Path(__file__).resolve().parents[1]
    required = release_check._RUNTIME_FILES
    imports = set()
    for path in sorted(required):
        if not path.endswith(".py"):
            continue
        for node in ast.parse((root / path).read_bytes(), filename=path).body:
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                module = ("scripts." if node.level == 1 else "") + (node.module or "")
                if module in {"scripts", "scripts."}:
                    imports.update("scripts." + alias.name for alias in node.names)
                else:
                    imports.add(module)
    local = {name.replace(".", "/") + ".py" for name in imports if name.startswith("scripts.")}
    assert not local - required


@pytest.mark.parametrize("filename", [f"{module}.py" for module in _REQUIRED_MODULES]
                         + ["check_go.go", "go_calls.go", "go_http_entries.go", "gradle_capture.gradle", "il_capture.cs", "il_capture.csproj.in"])
def test_required_runtime_modules_even_in_unstamped_local_archives(tmp_path, monkeypatch, filename):
    monkeypatch.delitem(FILES, f"scripts/{filename}")
    wheel(tmp_path)
    sdist(tmp_path)
    with pytest.raises(ValueError, match="missing runtime"):
        release_check._wheel((tmp_path / WHEEL).read_bytes(), "1.2.3")
    with pytest.raises(ValueError, match="missing runtime"):
        release_check._sdist((tmp_path / SDIST).read_bytes(), "1.2.3", NOTES, TEXT)


@pytest.mark.parametrize("filename", sorted(CAPTURE_TOOLS))
@pytest.mark.parametrize("change", ["absent", "altered", "extra", "wheel"])
def test_source_only_tools_follow_the_release_commit(dist, filename, change, monkeypatch):
    if change == "wheel":
        wheel(dist, extra={filename: CAPTURE_TOOLS[filename]})
    else:
        if change == "absent":
            monkeypatch.delitem(CAPTURE_TOOLS, filename)
        if change == "altered":
            monkeypatch.setitem(CAPTURE_TOOLS, filename, b"unreviewed")
        sdist(dist, extra={"tools/extra.py": b"pass"} if change == "extra" else None)
    with pytest.raises(ValueError, match="capture tool"):
        release_check.check_release(TAG, SHA, SHA, dist)


def test_pin_must_follow_the_verified_release_commit(dist, checkout):
    selected = "beef1234" * 5
    checkout["HEAD^{commit}"] = checkout[f"refs/tags/{TAG}^{{commit}}"] = selected
    with pytest.raises(ValueError, match="GitHub Action revision"):
        release_check.check_release(TAG, selected, selected, dist)
    stamp = STAMP.replace(SHA.encode(), selected.encode())
    for writer in (wheel, sdist):
        writer(dist, extra={PIN: stamp})
    assert release_check.check_release(TAG, selected, selected, dist)["sha"] == selected


@pytest.mark.parametrize("writer", [wheel, sdist])
@pytest.mark.parametrize("absent", [False, True])
def test_action_pin_missing_or_different_in_only_one_archive(dist, monkeypatch, writer, absent):
    if absent:
        monkeypatch.delitem(FILES, PIN)
    else:
        monkeypatch.setitem(FILES, PIN, STAMP.replace(SHA.encode(), b"b" * 40))
    writer(dist)
    with pytest.raises(ValueError, match="Runtime files differ"):
        release_check.check_release(TAG, SHA, SHA, dist)


@pytest.mark.parametrize("stamp", [
    b"", STAMP.rstrip(), STAMP.replace(b"\n", b"\r\n"), STAMP.replace(b":", b": "),
    STAMP.replace(b"DepReach", b"private-input"), STAMP.replace(SHA.encode(), b"A" * 40),
    STAMP.replace(SHA.encode(), b"0" * 40), STAMP.replace(b"{", b'{"sha":"private-input",'),
])
def test_matching_noncanonical_stamps_never_pass_release_preflight(dist, capsys, stamp):
    wheel(dist, extra={PIN: stamp})
    sdist(dist, extra={PIN: stamp})
    assert release_check.main([*ARGS, "--dist", str(dist)]) == 2
    output = capsys.readouterr()
    assert "GitHub Action revision" in output.err and "private-input" not in output.err and not output.out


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
    wheel(dist, extra={"scripts/check_go.go": b"package main\n// different checker\n"})
    with pytest.raises(ValueError, match="Runtime files differ"):
        release_check.check_release(TAG, SHA, SHA, dist)
    wheel(dist, extra={"scripts/gradle_capture.gradle": b"// changed capture\n"})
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
