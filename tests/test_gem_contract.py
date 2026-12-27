"""Verify the patch contract with inert declarations and a simulated native process."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess

import pytest

from scripts import gem_contract, gem_resolver
from scripts.gem_packages import Feed
from tests.gem_example import build
from tests.gem_fixtures import archive


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def denied(*args, **kwargs):
        pytest.fail("No network or project execution")

    for path in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(path, denied)


@pytest.fixture()
def native(monkeypatch):
    calls = []

    def verify(ruby, roots, records):
        gem_resolver._problem(roots, records)
        calls.append((roots, deepcopy(records)))
        return "3.2.0", "3.4.0"

    monkeypatch.setattr(gem_resolver, "verify", verify)
    return calls


def _prepare(case, *, manifest=None, raw=None, current="1.2.0", version="1.2.1", feed=None):
    if feed is None:
        feed = Feed(case.archives, case.approved, outside=(case.app,))
    return gem_contract.prepare(case.project.read_bytes() if manifest is None else manifest,
                                case.lock.read_bytes() if raw is None else raw,
                                "leaf", current, version, feed=feed, ruby=case.ruby)


@pytest.mark.parametrize("mode,count", [("direct", 1), ("diamond", 2), ("both", 3)])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_only_version_and_checksum_change_after_both_selections(tmp_path, native, mode, count, newline):
    case = build(tmp_path, None, mode=mode, newline=newline)
    raw = case.lock.read_bytes()
    result, proof = _prepare(case)
    assert result == case.updated and raw == case.lock.read_bytes()
    assert len(native) == 2 and native[0][0] == native[1][0]
    original, proposed = (rows for _, rows in native)
    assert proposed == [dict(row, version="1.2.1") if row["name"] == "leaf" else row for row in original]
    assert proof == {
        "strategy": "bundler_locked_patch", "incoming_requirements": count, "packages_checked": len(original),
        "before_sha256": hashlib.sha256(raw).hexdigest(), "after_sha256": hashlib.sha256(result).hexdigest(),
        "project_sha256": hashlib.sha256(case.project.read_bytes()).hexdigest(),
        "manifest_sha256": hashlib.sha256(case.approved.read_bytes()).hexdigest(),
        "previous_archive_sha256": case.digests["leaf", "1.2.0"],
        "candidate_archive_sha256": case.digests["leaf", "1.2.1"],
        "ruby_version": "3.2.0", "rubygems_version": "3.4.0",
    }


def test_default_and_multiple_explicit_bounds_match_lock(tmp_path, native):
    case = build(tmp_path, None)
    manifest = b"""source 'https://rubygems.org/'
gem 'left'
gem "right", "<2", ">=1.0"
"""
    raw = case.lock.read_bytes().replace(b"  left (~> 1.0)", b"  left").replace(
        b"  right (~> 1.0)", b"  right (>= 1.0, < 2)").rstrip()
    updated, _ = _prepare(case, manifest=manifest, raw=raw)
    assert native[0][0] == {"left": ">= 0", "right": "< 2, >= 1.0"}
    assert updated.endswith(b"2.6.9")


@pytest.mark.parametrize("declaration", [
    b"gem 'leaf', git: 'https://invalid/'", b"gem 'leaf', '~> 1.2' if true",
    b"gem 'leaf', '>= 1.2, < 2'", b"gem 'leaf', '~> 1.2'\ngem 'leaf', '~> 1.2'",
    b"gem 'leaf', '~> 1.2'\ngemspec", b"eval_gemfile 'dependencies.rb'",
    b'gem "#{name}"', b'gem "leaf", "#{bound}"', b'gem "leaf"; exit', b'gem "leaf", "1.2.0.pre"',
    b"gem 'leaf', '~> 1.2'\r", b"gem 'leaf'\x00", b"gem 'leaf', '~> 1.2'\n# encoding: shift_jis",
    b"gem 'leaf', '~> 1.2'\nsource 'https://rubygems.org'", b"gem 'leaf'", b"gem 'other', '~> 1.2'",
    b"gem 'leaf', '~> 1.2'" + b" " * 1024, b"gem 'leaf', '~> 1.2'\n" + b"\n" * 4096,
])
def test_unmodeled_gemfile_or_root_drift_blocks_before_resolver(tmp_path, native, declaration):
    case = build(tmp_path, None, mode="direct")
    with pytest.raises(ValueError, match=r"^gem_[a-z_]+$"):
        _prepare(case, manifest=b'source "https://rubygems.org"\n' + declaration)
    assert not native


@pytest.mark.parametrize("original,replacement", [
    (b"GEM", b"GIT"), (b"https://rubygems.org/", b"https://registry.invalid/"),
    (b"  ruby\n", b"  ruby\n  x86_64-linux\n"), (b"  ruby\n", b"  x86_64-linux\n"),
    (b"DEPENDENCIES", b"RUBY VERSION\n   ruby 3.2.0p0\n\nDEPENDENCIES"),
    (b"2.6.9", b"2.4.0"), (b"2.6.9", b"2.6.9.pre"), (b"2.6.9", b"2.6.9\n\nRUBY ABIS\n   3.2"),
    (b"      leaf (~> 1.2)", b"      missing"), (b"      leaf (~> 1.2)", b"      leaf (>= 0)"),
    (b"    leaf (1.2.0)", b"    leaf (1.2.0)\n    leaf (1.2.1)"),
    (b"    leaf (1.2.0)", b"    leaf (1.2.0)\n      left"),
    (b"    leaf (1.2.0)", b"    leaf (1.2.0-java)"),
    (b"    left (1.0.0)", b"    left (01.0.0)"), (b"  right (~> 1.0)", b"  right (~> 1.0)\n  right"),
    (b"CHECKSUMS", b"OTHER"), (b"CHECKSUMS", b"CHECKSUMS\nCHECKSUMS"),
    (b"  leaf (1.2.0) sha256=", b"  leaf (1.2.1) sha256="),
])
def test_invalid_or_inconsistent_graph_fails_closed(tmp_path, native, original, replacement):
    case = build(tmp_path, None)
    raw = case.lock.read_bytes()
    assert original in raw
    with pytest.raises(ValueError, match=r"^gem_[a-z_]+$"):
        _prepare(case, raw=raw.replace(original, replacement))
    assert not native


@pytest.mark.parametrize("key", [("leaf", "1.2.0"), ("left", "1.0.0"), ("right", "1.0.0")])
def test_checksum_of_every_locked_archive_matters(tmp_path, native, key):
    case = build(tmp_path, None)
    raw = case.lock.read_bytes()
    with pytest.raises(ValueError, match="^gem_checksum_mismatch$"):
        _prepare(case, raw=raw.replace(case.digests[key].encode(), b"0" * 64))
    with pytest.raises(ValueError):
        _prepare(case, raw=raw.split(b"CHECKSUMS")[0])
    assert not native


@pytest.mark.parametrize("version", ["1.2.0", "1.1.9", "1.3.0", "2.0.0", "1.2", "1.2.01", "1.2.1.pre", "1.2.1.0"])
def test_candidate_must_be_a_canonical_patch(tmp_path, native, version):
    case = build(tmp_path, None)
    with pytest.raises(ValueError, match="^gem_not_patch_upgrade$"):
        _prepare(case, version=version)
    assert not native


@pytest.mark.parametrize("mode", ["direct", "diamond", "both"])
def test_one_exact_requirement_blocks_patch(tmp_path, native, mode):
    case = build(tmp_path, None, mode=mode, constraint="= 1.2.0")
    with pytest.raises(ValueError, match="^gem_parent_constraint$"):
        _prepare(case)
    assert not native


def test_candidate_cannot_add_a_dependency(tmp_path, native):
    case = build(tmp_path, None, changed=True)
    with pytest.raises(ValueError, match="^gem_requirements_changed$"):
        _prepare(case)
    assert not native


@pytest.mark.parametrize("required", [{"leaf": "~> 1.2"}, {"leaf": ">= 1.2"}, {}])
def test_non_leaf_candidate_must_preserve_child_constraints(tmp_path, native, required):
    case = build(tmp_path, None)
    body = archive("left", "1.0.1", required)
    digest = hashlib.sha256(body).hexdigest()
    (case.archives / f"{digest}.gem").write_bytes(body)
    approval = json.loads(case.approved.read_bytes())
    approval["packages"].append({"name": "left", "version": "1.0.1", "sha256": digest})
    case.approved.write_bytes(json.dumps(approval).encode())
    feed = Feed(case.archives, case.approved, outside=(case.app,))
    raw = case.lock.read_bytes()

    def update():
        return gem_contract.prepare(case.project.read_bytes(), raw, "left", "1.0.0", "1.0.1", feed=feed, ruby=None)

    if required == {"leaf": "~> 1.2"}:
        updated, proof = update()
        assert proof["incoming_requirements"] == 1 and len(native) == 2
        assert updated == raw.replace(b"left (1.0.0)", b"left (1.0.1)").replace(
            case.digests["left", "1.0.0"].encode(), digest.encode())
    else:
        with pytest.raises(ValueError, match="^gem_requirements_changed$"):
            update()
        assert not native


def test_missing_candidate_archive_requires_a_new_feed(tmp_path, native):
    case = build(tmp_path, None)
    with pytest.raises(ValueError, match="^gem_package_missing$"):
        _prepare(case, version="1.2.3")
    assert not native


def test_feed_drift_between_native_check_and_final_confirmation(tmp_path, monkeypatch):
    case = build(tmp_path, None)
    calls = []

    def verify(*args):
        calls.append(args)
        if len(calls) == 2:
            case.approved.write_bytes(b"{}")
        return "3.2.0", "3.4.0"

    monkeypatch.setattr(gem_resolver, "verify", verify)
    with pytest.raises(ValueError, match="^gem_feed_changed$"):
        _prepare(case)
    assert len(calls) == 2


def test_runtime_change_between_selections_refuses_output(tmp_path, monkeypatch):
    versions = iter([("3.2.0", "3.4.0"), ("3.2.1", "3.4.0")])
    monkeypatch.setattr(gem_resolver, "verify", lambda *args: next(versions))
    with pytest.raises(ValueError, match="^gem_resolver_changed$"):
        _prepare(build(tmp_path, None))


def _records():
    return [{"name": "Private-Gem", "version": "1.0.0", "require": {}, "ruby": ">= 0", "rubygems": ">= 0"}]


@pytest.mark.parametrize("damage", ["duplicate", "case", "extra", "too_many", "invalid_name", "prerelease",
                                    "unknown", "installed", "cycle", "ruby", "invalid", "empty", "limit"])
def test_invalid_solver_input_never_starts_a_process(damage):
    records, roots = _records(), {"Private-Gem": ">= 0"}
    if damage == "duplicate":
        records += _records()
    elif damage == "case":
        records.append(dict(records[0], name="private-gem"))
    elif damage == "extra":
        records[0]["path"] = "private-location"
    elif damage == "too_many":
        records = [dict(records[0], name=f"x{i}") for i in range(129)]
    elif damage == "invalid_name":
        records[0]["name"] = "a\nb"
    elif damage == "prerelease":
        records[0]["version"] = "1.2.3-rc"
    elif damage == "unknown":
        roots["missing"] = "~> 1"
    elif damage == "installed":
        records[0]["require"]["bundler"] = ">= 0"
    elif damage == "cycle":
        records[0]["require"] = roots
    elif damage == "ruby":
        records[0]["ruby"] = ">= 3.0.0.1"
    elif damage == "invalid":
        records[0]["rubygems"] = ">= invalid"
    elif damage == "empty":
        roots = {}
    else:
        roots["Private-Gem"] = "9" * 257
    with pytest.raises(ValueError, match="^gem_resolver_input$"):
        gem_resolver.verify(Path("invalid"), roots, records)


@pytest.mark.parametrize("damage", ["valid", "timeout", "exit", "wrong", "duplicate", "oversize", "extra", "tool"])
def test_only_projected_metadata_enters_solver(tmp_path, monkeypatch, damage):
    binary = tmp_path / "trusted"
    binary.write_bytes(b"placeholder")
    monkeypatch.setattr(gem_resolver, "_tool", lambda path: (path, gem_resolver._identity(path)))
    monkeypatch.setenv("RUBYOPT", "private-configuration")
    monkeypatch.setenv("GEM_HOME", "private-home")

    def run(command, *, cwd, env, shell, check, input, stdout, stderr, timeout):
        assert command == [str(binary), "--disable-gems", "--disable-rubyopt", "-e", gem_resolver._DRIVER]
        assert not list(cwd.iterdir()) and cwd.is_absolute()
        assert "RUBYOPT" not in env and "private-home" not in env.values()
        assert Path(env["HOME"]).is_dir() and not list(Path(env["GEM_HOME"]).iterdir())
        assert Path(env["PATH"]).is_dir() and not list(Path(env["PATH"]).iterdir())
        assert not shell and not check and stdout == stderr == subprocess.DEVNULL and timeout == 30
        assert b"Private-Gem" not in input and b"private" not in input
        packet = json.loads(input)
        assert packet["roots"] == {"depreach-p0": ">= 0"}
        assert packet["packages"] == [dict(_records()[0], name="depreach-p0")]
        if damage == "timeout":
            raise subprocess.TimeoutExpired("private", timeout)
        if damage == "tool":
            binary.write_bytes(b"changed")
        if damage == "extra":
            (cwd / "extra").write_bytes(b"")
        selected = [["depreach-p0", "1.0.1" if damage == "wrong" else "1.0.0"]]
        response = json.dumps(["3.2.0", "3.4.0", selected * (2 if damage == "duplicate" else 1)])
        (cwd / "result.json").write_bytes(b" " * 20000 if damage == "oversize" else response.encode())
        return subprocess.CompletedProcess(command, int(damage == "exit"))

    monkeypatch.setattr(subprocess, "run", run)
    if damage == "valid":
        assert gem_resolver.verify(binary, {"Private-Gem": ">= 0"}, _records()) == ("3.2.0", "3.4.0")
    else:
        with pytest.raises(ValueError, match=r"^gem_[a-z_]+$"):
            gem_resolver.verify(binary, {"Private-Gem": ">= 0"}, _records())


@pytest.mark.parametrize("path", ["ruby", "../ruby", "//server/ruby"])
def test_no_relative_or_remote_ruby(path):
    with pytest.raises(ValueError, match="^gem_resolver_path$"):
        gem_resolver.verify(Path(path), {"Private-Gem": ">= 0"}, _records())
