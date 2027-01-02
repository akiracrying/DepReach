"""Local release preflight. The workflow supplies a fresh main SHA and gates on required CI.

Never import, install or extract an artifact, update refs or contact a registry.
The SHA-256 manifest describes the exact two files that passed inspection.
"""
import argparse
import base64
import configparser
import csv
import gzip
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import zipfile
import zlib
from email.parser import BytesHeaderParser
from pathlib import Path


_NUMBER = r"(?:0|[1-9][0-9]*)"
_TAG = re.compile(rf"v{_NUMBER}\.{_NUMBER}\.{_NUMBER}")
_SHA = re.compile(r"[0-9a-f]{40}")
_MAX_ARCHIVE = 64 * 1024 * 1024
_MAX_EXPANDED = 128 * 1024 * 1024
_MAX_MEMBERS = 10000
_FORBIDDEN = {".agents", ".codex", "agents.md"}


class _Rejected(ValueError):
    """A fixed diagnostic that never contains untrusted artifact content."""


def _require(condition, reason):
    if not condition:
        raise _Rejected(reason)


def _git(*args):
    """Local read-only commands. Disable object replacement and promisor downloads."""
    completed = subprocess.run(
        ["git", "--no-replace-objects", *args], stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, check=True, timeout=15,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"},
    )
    return completed.stdout


def _regular(path, limit):
    for location in (*reversed(path.absolute().parents), path.absolute()):
        info = location.lstat()
        _require(not (stat.S_ISLNK(info.st_mode)
                      or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),
                 "Release input uses a link")
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit,
             "Missing, linked, empty or oversized release file")
    with path.open("rb") as source:
        contents = source.read(limit + 1)
    _require(len(contents) == info.st_size, "Release input changed while reading")
    return contents


def _member(name, seen):
    parts = name.split("/")
    _require("\\" not in name and ":" not in name and name.isprintable()
             and all(part not in ("", ".", "..") and not part.endswith((".", " ")) for part in parts),
             "Unsafe archive path")
    _require(not _FORBIDDEN.intersection(part.casefold() for part in parts),
             "Development files present in distribution")
    _require(len(seen) < _MAX_MEMBERS and name.casefold() not in seen,
             "Duplicate or excessive archive members")
    seen.add(name.casefold())


def _metadata(data, version):
    headers = BytesHeaderParser().parsebytes(data)
    _require(not headers.defects and headers.get_all("Name") == ["depreach"]
             and headers.get_all("Version") == [version] and len(headers.get_all("Metadata-Version", [])) == 1,
             "Package metadata does not match the release")


_RUNTIME_FILES = {
    "depreach.py", "scripts/__init__.py", "scripts/vulnerability_models.json",
    "scripts/analysis_session.py", "scripts/bom.py", "scripts/cache.py", "scripts/composition_analysis.py",
    "scripts/dependency_sources.py", "scripts/detect_type.py", "scripts/reachability.py",
    "scripts/ci.py", "scripts/ai_review.py", "scripts/watch.py", "scripts/demo.py",
    "scripts/ci_data.py", "scripts/ci_diff.py", "scripts/ci_html.py", "scripts/scan_summary.py",
    "scripts/html_report.py", "scripts/sarif_report.py", "scripts/reachability_result.py",
    "scripts/discovery.py", "scripts/inventory.py", "scripts/polyglot.py", "scripts/python_locks.py",
    "scripts/remediation.py", "scripts/package_metadata.py", "scripts/update_db.py",
    "scripts/osv.py", "scripts/osv_batch.py", "scripts/maven_tree.py", "scripts/maven_version.py",
    "scripts/maven_fix.py", "scripts/maven_contract.py", "scripts/maven_packages.py",
    "scripts/nuget_assets.py", "scripts/nuget_version.py", "scripts/build_paths.py", "scripts/build_diff.py",
    "scripts/nuget_contract.py", "scripts/nuget_packages.py", "scripts/nuget_fix.py", "scripts/paired_update.py",
    "scripts/fleet.py", "scripts/fleet_sources.py", "scripts/fleet_html.py",
    "scripts/pnpm_fix.py", "scripts/pnpm_changes.py", "scripts/pnpm_ci.py", "scripts/pnpm_lock.py",
    "scripts/ci_explain.py", "scripts/ci_setup.py", "scripts/watch_setup.py", "scripts/export_inventory.py",
    "scripts/sca_brief.py", "scripts/sca_workflow.py",
    "scripts/auto_evidence.py", "scripts/auto_links.py", "scripts/auto_node.py",
    "scripts/auto_python.py", "scripts/auto_report.py",
    "scripts/action_pin.py", "scripts/ci_components.py", "scripts/action_explain.py", "scripts/explain_html.py",
    "scripts/actions_yaml.py", "scripts/actions_inventory.py", "scripts/actions_scan.py",
    "scripts/action_autofix.py", "scripts/evidence_bundle.py", "scripts/reach_entrypoints.py", "scripts/action_watch.py",
    "scripts/review_files.py", "scripts/review_provenance.py", "scripts/review_store.py",
    "scripts/shadow.py", "scripts/shadow_candidates.py", "scripts/shadow_html.py", "scripts/shadow_provider.py",
    "scripts/unresolved_rank.py",
    "scripts/repair_changes.py", "scripts/repair_checks.py", "scripts/repair_rank.py",
    "scripts/advisory_source.py", "scripts/advisory_replay.py",
    "scripts/risk_comparison.py", "scripts/risk_replay.py",
    "scripts/python_alternatives.py",
    "scripts/shadow_build.py", "scripts/shadow_bytecode.py", "scripts/shadow_source.py",
    "scripts/shadow_dart.py", "scripts/shadow_swift.py",
    "scripts/check_python.py", "scripts/checked_wheels.py", "scripts/isolated_tests.py",
    "scripts/hashed_pins.py", "scripts/hashed_fix.py", "scripts/python_fix.py",
    "scripts/check_node.cjs", "scripts/checked_modules.py", "scripts/ci_profile.py",
    "scripts/check_pnpm.cjs", "scripts/checked_pnpm.py",
    "scripts/check_go.go", "scripts/checked_go.py",
    "scripts/npm_fix.py", "scripts/npm_parent.py", "scripts/npm_stable.py", "scripts/ci_proposals.py",
    "scripts/watch_events.py", "scripts/spdx.py",
    "scripts/risk.py", "scripts/risk_data.py", "scripts/risk_fetch.py",
    "scripts/python_environment.py", "scripts/python_graph.py",
    "scripts/python_reviewed.py", "scripts/python_wheel_sources.py", "scripts/python_witness.py",
    "scripts/python_coverage.py", "scripts/python_covered_lines.py", "scripts/python_test_evidence.py",
    "scripts/review_catalog.py", "scripts/pub_lock.py", "scripts/swift_lock.py",
    "scripts/cargo_registry.py", "scripts/cargo_fix.py", "scripts/python_pin_graph.py",
    "scripts/cargo_graph.py", "scripts/cargo_build.py",
    "scripts/pub_build.py", "scripts/pub_graph.py",
    "scripts/dart_review.py", "scripts/dart_units.py",
    "scripts/dart_tokens.py",
    "scripts/swift_build.py", "scripts/swift_graph.py",
    "scripts/swift_review.py", "scripts/swift_sil.py",
    "scripts/hex_lock.py",
    "scripts/mix_build.py",
    "scripts/rebar_lock.py", "scripts/rebar_build.py",
    "scripts/beam_file.py", "scripts/erlang_review.py", "scripts/shadow_erlang.py",
    "scripts/r_review.py", "scripts/r_syntax.py", "scripts/shadow_r.py",
    "scripts/renv_lock.py", "scripts/renv_version.py", "scripts/renv_build.py",
    "scripts/bioconductor.py",
    "scripts/julia_build.py", "scripts/julia_version.py", "scripts/julia_manifest.py", "scripts/snapshot_graph.py",
    "scripts/julia_syntax.py", "scripts/julia_review.py", "scripts/shadow_julia.py",
    "scripts/haskell_review.py", "scripts/shadow_haskell.py",
    "scripts/ocaml_review.py", "scripts/shadow_ocaml.py", "scripts/shadow_chain.py",
    "scripts/cabal_build.py", "scripts/cabal_plan.py", "scripts/cabal_version.py",
    "scripts/opam_build.py", "scripts/opam_switch.py", "scripts/opam_version.py",
    "scripts/deno_lock.py", "scripts/deno_build.py",
    "scripts/deno_esm.py", "scripts/deno_review.py", "scripts/shadow_deno.py",
    "scripts/lua_syntax.py", "scripts/lua_review.py",
    "scripts/gleam_build.py", "scripts/gleam_manifest.py",
    "scripts/debian_version.py", "scripts/dpkg_build.py", "scripts/dpkg_status.py",
    "scripts/alpine_version.py", "scripts/apk_build.py", "scripts/apk_installed.py",
    "scripts/wordpress_version.py", "scripts/wordpress_inventory.py", "scripts/wordpress_build.py",
    "scripts/purl_catalog.py", "scripts/purl_build.py",
    "scripts/cocoapods_lock.py", "scripts/cocoapods_build.py",
    "scripts/carton_lock.py", "scripts/carton_build.py",
    "scripts/luarocks_lock.py", "scripts/luarocks_build.py",
    "scripts/zig_archive.py", "scripts/zig_build.py", "scripts/zig_manifest.py",
    "scripts/shards_lock.py", "scripts/shards_build.py",
    "scripts/conan_build.py", "scripts/conan_graph.py",
    "scripts/cpp_elf.py", "scripts/cpp_ir.py", "scripts/cpp_review.py", "scripts/shadow_cpp.py",
    "scripts/vcpkg_status.py", "scripts/vcpkg_build.py",
    "scripts/vcpkg_osv.py",
    "scripts/rust_calls.py", "scripts/rust_inputs.py", "scripts/rust_review.py",
    "scripts/php_calls.py", "scripts/php_inputs.py", "scripts/php_review.py",
    "scripts/class_review.py", "scripts/ruby_calls.py", "scripts/ruby_inputs.py", "scripts/ruby_review.py",
    "scripts/capabilities.py", "scripts/capability_data.py", "scripts/capability_html.py",
    "scripts/doctor_sources.py", "scripts/doctor.py",
    "scripts/uv_contract.py", "scripts/uv_fix.py", "scripts/uv_resolver.py",
    "scripts/offline_install.py", "scripts/offline_bundle.py", "scripts/wheelhouse.py", "scripts/release_check.py",
    "scripts/npm_bundle.py", "scripts/preview_bundle.py", "scripts/check_preview.py",
    "scripts/flag_control.py", "scripts/flag_rule.py", "scripts/flag_edit.py", "scripts/mitigations.py",
    "scripts/ci_supply.py", "scripts/supply_diff.py", "scripts/npm_supply.py", "scripts/supply_explain.py",
    "scripts/pnpm_supply.py", "scripts/pnpm_workspace.py",
    "scripts/reach_explain.py", "scripts/reach_guidance.py",
    "scripts/go_list.py", "scripts/go_graph.py", "scripts/go_releases.py",
    "scripts/go_scope.py", "scripts/go_osv.py",
    "scripts/build_calls.py", "scripts/go_call_review.py", "scripts/go_capture.py", "scripts/go_calls.go", "scripts/go_http_entries.go",
    "scripts/jvm_review.py", "scripts/jvm_jars.py", "scripts/jvm_class.py",
    "scripts/gradle_build.py", "scripts/gradle_graph.py", "scripts/gradle_capture.gradle",
    "scripts/dotnet_review.py", "scripts/dotnet_capture.py", "scripts/il_capture.cs", "scripts/il_capture.csproj.in",
    "scripts/go_download.py", "scripts/go_downloads.py", "scripts/go_profile.py",
    "scripts/github_go.py", "scripts/github_pr.py",
    "scripts/composer_graph.py", "scripts/composer_projection.py",
    "scripts/composer_contract.py", "scripts/composer_fix.py",
    "scripts/gem_contract.py", "scripts/gem_fix.py", "scripts/gem_packages.py", "scripts/gem_resolver.py", "scripts/locked_patch.py",
    "scripts/pub_contract.py", "scripts/pub_fix.py", "scripts/pub_packages.py", "scripts/pub_resolver.py",
    "scripts/yarn_contract.py", "scripts/yarn_fix.py", "scripts/yarn_packages.py", "scripts/yarn_resolver.py",
    "scripts/yarn_lock.py",
    "scripts/composer_packages.py", "scripts/composer_resolver.py",
    "scripts/dependency_explain.py", "scripts/dependency_guidance.py", "scripts/npm_explain_paths.py",
    "scripts/bun_lock.py", "scripts/bun_json.py",
    "scripts/go_fix.py", "scripts/go_artifacts.py", "scripts/go_contract.py",
    "scripts/migration.py", "scripts/python_migrate.py",
    "scripts/demo_extended.py", "scripts/demo_report.py",
    "scripts/node_coverage.py", "scripts/node_test_evidence.py", "scripts/node_evidence.py",
    "scripts/node_entrypoints.py", "scripts/node_imports.py", "scripts/node_resolution.py",
    "scripts/node_symbols.py", "scripts/javascript_syntax.py", "scripts/javascript_bindings.py",
    "scripts/typescript_strip.py",
    "scripts/javascript_values.py", "scripts/npm_inventory.py", "scripts/npm_constraints.py",
    "scripts/npm_paths.py", "scripts/npm_sources.py", "scripts/source_store.py",
    "scripts/node_reviewed.py", "scripts/npm_cli.cjs",
}


_CAPTURE_TOOLS = {
    "tools/dart_capture/pubspec.yaml", "tools/dart_capture/pubspec.lock",
    "tools/dart_capture/bin/capture.dart", "tools/dart_capture/lib/inputs.dart",
    "tools/r_capture/capture.py",
    "tools/julia_capture/capture.py",
    "tools/ghc_capture/Main.hs",
    "tools/ocaml_capture/capture.ml",
}


def _source_hashes(files):
    _require(_RUNTIME_FILES <= files.keys(), "Distribution is missing runtime files")
    return {path: hashlib.sha256(data).hexdigest() for path, data in files.items()
            if path == "depreach.py" or re.fullmatch(r"scripts/[^/]+\.(?:py|json|cjs|go|cs|csproj\.in|gradle)", path)}


def _check_notice(body, expected_notice):
    if expected_notice is not None:
        _require(body is not None, "Missing license notice")
        _require(body.replace(b"\r\n", b"\n") == expected_notice,
                 "License notice differs from the release commit")


def _wheel(data, version, *, expected_notice=None):
    files, seen = {}, set()
    prefix = f"depreach-{version}.dist-info/"
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        _require(sum(row.file_size for row in archive.infolist()) <= _MAX_EXPANDED,
                 "Wheel exceeds expanded size limit")
        for row in archive.infolist():
            path = row.filename
            _member(path.removesuffix("/"), seen)
            mode = stat.S_IFMT(row.external_attr >> 16)
            _require(path == row.orig_filename and mode in (0, stat.S_IFDIR if row.is_dir() else stat.S_IFREG),
                     "Wheel contains a link or unsupported file")
            _require(".dist-info/" not in path or path.startswith(prefix), "Unexpected wheel metadata directory")
            if not row.is_dir():
                files[path] = archive.read(row)
    info, wheel, record = (prefix + suffix for suffix in ("METADATA", "WHEEL", "RECORD"))
    entrypoints = prefix + "entry_points.txt"
    _require({info, wheel, record, entrypoints} <= files.keys(), "Wheel metadata is incomplete")
    _metadata(files[info], version)
    config = configparser.ConfigParser(interpolation=None)
    config.optionxform = str
    try:
        config.read_string(files[entrypoints].decode("utf-8"))
    except configparser.Error:
        raise _Rejected("Invalid wheel entry points") from None
    _require(config.sections() == ["console_scripts"] and not config.defaults()
             and dict(config["console_scripts"]) == {"depreach": "depreach:main",
                                                      "depreach-review": "scripts.ai_review:main"},
             "Unexpected wheel entry points")
    headers = BytesHeaderParser().parsebytes(files[wheel])
    _require(headers.get_all("Tag") == ["py3-none-any"] and headers.get_all("Root-Is-Purelib") == ["true"],
             "Unexpected wheel compatibility tag")
    expected = {}
    for path, body in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(body).digest()).decode().rstrip("=")
        expected[path] = ("", "") if path == record else ("sha256=" + digest, str(len(body)))
    for row in csv.reader(io.StringIO(files[record].decode("utf-8")), strict=True):
        _require(len(row) == 3 and expected.pop(row[0], None) == tuple(row[1:]), "Wheel RECORD mismatch")
    _require(not expected, "Wheel RECORD is incomplete")
    _require(not any("tools" in path.casefold().split("/") for path in files),
             "Wheel contains a source-only capture tool")
    _check_notice(files.get(prefix + "licenses/LICENSE"), expected_notice)
    return _source_hashes(files)


def _sdist(data, version, notes_path, notes, *, commit=None, expected_notice=None):
    # Bound decompression before tar parsing, including extension and PAX headers.
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as source:
        contents = source.read(_MAX_EXPANDED + 1)
    _require(len(contents) <= _MAX_EXPANDED, "Source archive exceeds expanded size limit")
    root = f"depreach-{version}"
    files, seen = {}, set()
    with tarfile.open(fileobj=io.BytesIO(contents), mode="r:") as archive:
        for row in archive:
            _member(row.name, seen)
            _require((row.name == root and row.isdir()) or row.name.startswith(root + "/"),
                     "Unexpected source distribution directory")
            if row.isdir():
                continue
            _require(row.isreg() and not row.issparse(), "Source distribution contains a link or unsupported file")
            with archive.extractfile(row) as source:
                files[row.name[len(root) + 1:]] = source.read()
    _require({"PKG-INFO", "pyproject.toml", notes_path} <= files.keys(), "Source distribution is incomplete")
    _metadata(files["PKG-INFO"], version)
    if "depreach.egg-info/PKG-INFO" in files:
        _metadata(files["depreach.egg-info/PKG-INFO"], version)
    _require(files[notes_path].replace(b"\r\n", b"\n") == notes, "Source distribution release notes differ")
    _check_notice(files.get("LICENSE"), expected_notice)
    tools = {name for name in files if name.casefold().startswith("tools/")}
    _require(tools == _CAPTURE_TOOLS and all(files[name] for name in tools),
             "Source distribution has an unexpected capture tool selection")
    if commit is not None:
        for path in sorted(tools):
            _require(files[path] == _git("show", f"{commit}:{path}"),
                     "Source distribution capture tool differs from the release commit")
    return _source_hashes(files)


def _artifacts(dist, version, notes_path, notes, sha):
    base = f"depreach-{version}"
    wheel, sdist = base + "-py3-none-any.whl", base + ".tar.gz"
    _require(not dist.is_symlink() and {p.name for p in dist.iterdir()} == {wheel, sdist},
             "Expected exactly one version-matched wheel and one source distribution")
    # Both archives must independently match the pinned commit, even if they agree with each other.
    notice = _git("show", f"{sha}:LICENSE").replace(b"\r\n", b"\n")
    _require(notice.startswith(b"MIT License\n"), "Expected the committed MIT license notice")
    output = []
    for filename in (wheel, sdist):
        data = _regular(dist / filename, _MAX_ARCHIVE)
        if filename == wheel:
            sources = _wheel(data, version, expected_notice=notice)
        else:
            _require(sources == _sdist(data, version, notes_path, notes, commit=sha, expected_notice=notice),
                     "Runtime files differ between the wheel and source distribution")
        output.append({"name": filename, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    # Local bundles can be unstamped. Publication requires both checked archives
    # to contain the exact Action revision established by the Git preflight.
    stamp = b'{"repository":"akiracrying/DepReach","sha":"' + sha.encode("ascii") + b'"}\n'
    _require(sources.get("scripts/action_commit.json") == hashlib.sha256(stamp).hexdigest(),
             "Bundled GitHub Action revision does not match the release commit")
    return output


def _notes(tag, sha):
    notes_path = f"docs/releases/{tag}.md"
    notes = _regular(Path(notes_path), 1024 * 1024).replace(b"\r\n", b"\n")
    _require(notes.decode("utf-8-sig").strip() and _git("show", f"{sha}:{notes_path}") == notes,
             "Release notes must be nonempty and committed at HEAD")
    return notes_path, notes


def _version(tag):
    _require(len(tag) <= 64, "Release version is too long")
    return tuple(map(int, tag[1:].split(".")))


def next_tag(sha=None, main_sha=None):
    """Plan a stable tag from committed notes. Never advance an existing ref."""
    head = _git("rev-parse", "--verify", "HEAD^{commit}").strip().decode("ascii")
    _require(_SHA.fullmatch(head) and head != "0" * 40
             and ((sha is None and main_sha is None) or head == sha == main_sha),
             "HEAD must match the release and main commits")
    _require(_git("rev-parse", "--is-shallow-repository").strip() == b"false",
             "Fetch full history and tags before planning a release")
    _require(not _git("status", "--porcelain=v1", "-z", "--untracked-files=all", "--", "docs/releases"),
             "Commit release notes before planning a tag")
    names = _git("ls-tree", "-z", "--name-only", head, "--", "docs/releases/").split(b"\0")
    candidates = [name.decode("ascii")[len("docs/releases/"):-3] for name in names
                  if name.isascii() and name.startswith(b"docs/releases/") and name.endswith(b".md")]
    tag = max(filter(_TAG.fullmatch, candidates), key=_version, default=None)
    _require(tag is not None, "No committed stable release notes found")
    _notes(tag, head)

    # --head also succeeds on the first release. Prefer the peeled commit of
    # an annotated tag over its tag object, regardless of enumeration order.
    tags = {}
    for line in _git("show-ref", "--head", "--dereference").splitlines():
        oid, _, ref = line.partition(b" ")
        if not ref.startswith(b"refs/tags/") or not ref.isascii():
            continue
        name = ref.decode("ascii").removeprefix("refs/tags/").removesuffix("^{}")
        if _TAG.fullmatch(name) and (name not in tags or ref.endswith(b"^{}")):
            tags[name] = oid.decode("ascii")
    for name, commit in tags.items():
        if commit == head:
            _require(name == tag, "HEAD already has another stable release tag")
        else:
            _require(_version(name) < _version(tag), "Add release notes for a newer stable version")
    _require(_git("rev-parse", "--verify", "HEAD^{commit}").strip() == head.encode("ascii"),
             "HEAD changed while planning a release")
    return tag


def check_release(tag, sha, main_sha, dist=None):
    _require(len(tag) <= 64 and _TAG.fullmatch(tag), "Expected a canonical vX.Y.Z tag")
    _require(_SHA.fullmatch(sha) and sha != "0" * 40 and sha == main_sha,
             "The release commit must equal the current main SHA")
    for ref in ("HEAD", f"refs/tags/{tag}"):
        commit = _git("rev-parse", "--verify", ref + "^{commit}").strip()
        _require(commit == sha.encode("ascii"), "The release tag and HEAD must resolve to the release commit")
    notes_path, notes = _notes(tag, sha)
    artifacts = _artifacts(Path(dist), tag[1:], notes_path, notes, sha) if dist is not None else []
    return {"tag": tag, "sha": sha, "release_notes": notes_path,
            "notes_sha256": hashlib.sha256(notes).hexdigest(), "artifacts": artifacts}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--tag")
    mode.add_argument("--next-tag", action="store_true",
                      help="Print the highest committed stable notes version after checking all local tags")
    parser.add_argument("--sha")
    parser.add_argument("--main-sha")
    parser.add_argument("--dist", type=Path)
    args = parser.parse_args(argv)
    if args.next_tag and args.dist is not None:
        parser.error("--dist requires --tag")
    if not args.next_tag and (args.sha is None or args.main_sha is None):
        parser.error("--tag requires --sha and --main-sha")
    try:
        if args.next_tag:
            print(next_tag(args.sha, args.main_sha))
            return 0
        result = check_release(args.tag, args.sha, args.main_sha, args.dist)
    except _Rejected as exc:
        print(f"Release check failed. {exc}", file=sys.stderr)
        return 2
    except (OSError, EOFError, ValueError, RuntimeError, subprocess.SubprocessError,
            zipfile.BadZipFile, tarfile.TarError, csv.Error, zlib.error) as exc:
        print(f"Release check failed ({type(exc).__name__})", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
