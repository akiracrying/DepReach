"""QA of the private wheel bundle. Node sees an authored process double, never a real uv."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import zipfile

import pytest

from scripts import npm_bundle, preview_bundle, release_check
from scripts.npm_inventory import VERSION
from tests import test_release_check as artifacts
from tests.test_distribution_contract import _WHEEL_NOTICE, _check_wheel_notice, _notice
from tests.test_preview_bundle import _tar

# Reuse the sealed Python distributions and their read-only Git double.
checkout = artifacts.checkout
dist = artifacts.dist


@pytest.fixture
def bundle(tmp_path):
    artifacts.wheel(tmp_path)
    original = tmp_path / artifacts.WHEEL
    before = original.read_bytes()
    directory = tmp_path / "bundle"
    package = npm_bundle.build(original, directory)
    assert original.read_bytes() == before
    assert (directory / original.name).read_bytes() == before
    assert json.loads((directory / "package.json").read_bytes()) == package
    return directory, package


def test_refuse_launcher_from_a_different_revision(tmp_path):
    artifacts.wheel(tmp_path, extra={"scripts/npm_cli.cjs": b"// different revision"})
    with pytest.raises(ValueError, match="launcher"):
        npm_bundle.build(tmp_path / artifacts.WHEEL, tmp_path / "out")
    assert not (tmp_path / "out").exists()
    output = tmp_path / "depreach-1.2.3.tgz"
    with pytest.raises(ValueError, match="launcher"):
        npm_bundle.release_archive(tmp_path / artifacts.WHEEL, output)
    assert not output.exists()


def test_closed_package_manifest_and_unchanged_wheel(bundle):
    directory, package = bundle
    assert package["name"] == "depreach-local-preview" and package["private"] is True
    assert package["license"] == "MIT" and package["engines"] == {"node": ">=22"}
    assert package["version"] == "1.2.3" and package["bin"] == {"depreach": "cli.cjs"}
    assert set(package["files"]) == {"cli.cjs", artifacts.WHEEL}
    assert not ({"scripts", "dependencies", "devDependencies", "optionalDependencies",
                 "peerDependencies", "bundledDependencies"} & package.keys())
    assert {p.name for p in directory.iterdir()} == {"cli.cjs", artifacts.WHEEL, "package.json"}
    assert package["depreach"] == {
        "version": "1.2.3", "wheel": artifacts.WHEEL,
        "sha256": hashlib.sha256((directory / artifacts.WHEEL).read_bytes()).hexdigest()}
    script = directory / "cli.cjs"
    assert script.read_bytes().startswith(b"#!/usr/bin/env node\n")
    if os.name != "nt":
        assert os.access(script, os.X_OK)


def test_unreleased_wheel_gets_a_valid_npm_prerelease(tmp_path, monkeypatch):
    version = "1.2.3.post1.dev42"
    prefix = "depreach-" + version
    monkeypatch.setattr(artifacts, "WHEEL", prefix + "-py3-none-any.whl")
    monkeypatch.setattr(artifacts, "INFO", prefix + ".dist-info/")
    artifacts.wheel(tmp_path, metadata=artifacts.METADATA.replace(b"1.2.3", version.encode()))
    package = npm_bundle.build(tmp_path / artifacts.WHEEL, tmp_path / "preview")
    assert package["depreach"]["version"] == version
    assert VERSION.fullmatch(package["version"]) and "-dev." in package["version"]
    assert package["depreach"]["sha256"][:12] in package["version"]
    output = tmp_path / f"depreach-{version}.tgz"
    with pytest.raises(ValueError, match="stable"):
        npm_bundle.release_archive(tmp_path / artifacts.WHEEL, output)
    assert not output.exists()


def test_release_is_reproducible_and_contains_only_the_checked_payloads(tmp_path, capsys):
    artifacts.wheel(tmp_path, extra={artifacts.PIN: artifacts.STAMP})
    wheel = tmp_path / artifacts.WHEEL
    expected = wheel.read_bytes()
    output = tmp_path / "depreach-1.2.3.tgz"
    assert npm_bundle.main(["--wheel", str(wheel), "--release-archive", str(output)]) == 0
    meta = json.loads(capsys.readouterr().out)
    assert meta == {"version": "1.2.3", "wheel": artifacts.WHEEL, "sha256": hashlib.sha256(expected).hexdigest()}
    other = tmp_path / "second" / output.name
    other.parent.mkdir()
    package = npm_bundle.release_archive(wheel, other)
    assert output.read_bytes() == other.read_bytes() and wheel.read_bytes() == expected
    assert package["name"] == "depreach" and package["private"] is True
    assert package["version"] == "1.2.3" and package["depreach"] == meta
    assert package["bin"] == {"depreach": "cli.cjs"}
    assert set(package) == {"name", "private", "version", "license", "engines", "description", "bin", "files", "depreach"}
    launcher = Path(npm_bundle.__file__).with_name("npm_cli.cjs").read_text(encoding="utf-8").encode()
    preview_bundle._verify_npm(output.read_bytes(), package, launcher, expected)
    with tarfile.open(output) as archive:
        assert [(part.name, part.mode) for part in archive] == [
            ("package/package.json", 0o644), ("package/cli.cjs", 0o755), ("package/" + artifacts.WHEEL, 0o644)]
        assert all(part.mtime == part.uid == part.gid == 0 for part in archive)
    with pytest.raises(FileExistsError):
        npm_bundle.release_archive(wheel, output)
    assert output.read_bytes() == other.read_bytes()


def _read_npm_payload(archive):
    # Inspect only the synthetic tarball in memory, without extracting members.
    data = gzip.decompress(archive.read_bytes())
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as payload:
        assert sorted(payload.getnames()) == sorted(
            ["package/package.json", "package/cli.cjs", "package/" + artifacts.WHEEL])
        assert all(member.isfile() for member in payload)
        files = {m.name: data[m.offset_data:m.offset_data + m.size] for m in payload}
    return json.loads(files["package/package.json"]), files["package/" + artifacts.WHEEL]


@pytest.mark.parametrize("name", ["depreach", "depreach-local-preview"])
def test_npm_tarball_matches_python_release_manifest(dist, tmp_path, name):
    manifest = release_check.check_release(artifacts.TAG, artifacts.SHA, artifacts.SHA, dist)
    wheel = dist / artifacts.WHEEL
    archive = tmp_path / f"{name}-1.2.3.tgz"
    if name == "depreach":
        npm_bundle.release_archive(wheel, archive)
    else:
        directory = tmp_path / "development"
        npm_bundle.build(wheel, directory)
        # Model npm pack from the actual preview files without invoking npm.
        entries = [("package/" + p.name, p.read_bytes()) for p in directory.iterdir()]
        archive.write_bytes(gzip.compress(_tar(entries)))
        preview_bundle.build(wheel, archive, manifest["sha"], tmp_path / "checked")

    package, embedded = _read_npm_payload(archive)
    assert package["name"] == name and package["private"] is True
    assert package["license"] == "MIT"
    assert package["bin"] == {"depreach": "cli.cjs"} and "scripts" not in package
    assert package["version"] == manifest["tag"][1:] == "1.2.3"
    digest = hashlib.sha256(embedded).hexdigest()
    assert package["depreach"] == {"wheel": artifacts.WHEEL, "sha256": digest, "version": "1.2.3"}
    assert [a for a in manifest["artifacts"] if a["name"] == artifacts.WHEEL] == [
        {"name": artifacts.WHEEL, "size": len(embedded), "sha256": digest}]
    with zipfile.ZipFile(io.BytesIO(embedded)) as bundled:
        assert json.loads(bundled.read(artifacts.PIN)) == {
            "repository": "akiracrying/DepReach", "sha": manifest["sha"]}


@pytest.mark.parametrize("case", ["current", "stale", "absent"])
def test_release_tarball_license_and_embedded_notice(tmp_path, case):
    extra = {artifacts.PIN: artifacts.STAMP}
    if case == "current":
        extra[_WHEEL_NOTICE] = _notice().replace(b"\n", b"\r\n")
    elif case == "stale":
        extra[_WHEEL_NOTICE] = b"MIT License\n\nSynthetic obsolete notice\n"
    artifacts.wheel(tmp_path, extra=extra)
    archive = tmp_path / "depreach-1.2.3.tgz"
    npm_bundle.release_archive(tmp_path / artifacts.WHEEL, archive)

    # An intact digest and an MIT label alone cannot identify the notice in the wheel.
    package, embedded = _read_npm_payload(archive)
    assert package["license"] == "MIT"
    assert package["depreach"]["sha256"] == hashlib.sha256(embedded).hexdigest()
    if case == "current":
        _check_wheel_notice(embedded)
    else:
        reason = "Missing license notice" if case == "absent" else "License notice differs from LICENSE"
        with pytest.raises(ValueError, match=f"^{reason}$"):
            _check_wheel_notice(embedded)


def test_release_rejects_mismatched_names_and_exclusive_arguments(tmp_path):
    artifacts.wheel(tmp_path)
    wheel = tmp_path / artifacts.WHEEL
    for name in ("depreach-1.2.4.tgz", "depreach-local-preview-1.2.3.tgz", "depreach-1.2.3.tar.gz"):
        with pytest.raises(ValueError, match="matching"):
            npm_bundle.release_archive(wheel, tmp_path / name)
        assert not (tmp_path / name).exists()
    for options in ([], ["--release-archive", str(tmp_path / "depreach-1.2.3.tgz"), "--output", str(tmp_path / "x")]):
        with pytest.raises(SystemExit) as exc:
            npm_bundle.main(["--wheel", str(wheel), *options])
        assert exc.value.code == 2
    assert list(tmp_path.iterdir()) == [wheel]


@pytest.mark.parametrize("filename", [
    "other-1.2.3-py3-none-any.whl", "depreach-1.2-py3-none-any.whl", "depreach-v1.2.3-py3-none-any.whl",
    "depreach-1.2.3-py3-none-any.whl.bak", "depreach-1.2.3-cp311-cp311-win_amd64.whl",
    "depreach-1.2.3+custom-py3-none-any.whl", "depreach-1.2.3.tar.gz",
])
def test_rejects_unexpected_wheel_names_before_output(tmp_path, filename):
    output = tmp_path / "out"
    with pytest.raises(ValueError):
        npm_bundle.build(tmp_path / filename, output)
    assert not output.exists()


@pytest.mark.parametrize("kwargs", [
    {"metadata": artifacts.METADATA.replace(b"1.2.3", b"2.0.0")},
    {"extra": {".agents/skills/config": b"private"}},
    {"link": True}, {"tamper": True},
])
def test_rejects_untrusted_wheel_contents(tmp_path, kwargs):
    artifacts.wheel(tmp_path, **kwargs)
    output = tmp_path / "out"
    with pytest.raises(ValueError):
        npm_bundle.build(tmp_path / artifacts.WHEEL, output)
    assert not output.exists()
    archive = tmp_path / "depreach-1.2.3.tgz"
    with pytest.raises(ValueError):
        npm_bundle.release_archive(tmp_path / artifacts.WHEEL, archive)
    assert not archive.exists()


def test_cli_returns_wheel_digest_and_preserves_existing_output(tmp_path, capsys):
    artifacts.wheel(tmp_path)
    directory = tmp_path / "dist"
    args = ["--wheel", str(tmp_path / artifacts.WHEEL), "--output", str(directory)]
    assert npm_bundle.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == json.loads((directory / "package.json").read_bytes())["depreach"]
    sentinel = directory / "cli.cjs"
    sentinel.write_bytes(b"keep")
    with pytest.raises(FileExistsError):
        npm_bundle.build(tmp_path / artifacts.WHEEL, directory)
    assert sentinel.read_bytes() == b"keep"


# Record only test values. Fail loudly on any network, secondary process, or shell use.
_HARNESS = r"""
const deny = () => { throw new Error('prohibited runtime operation'); };
const cp = require('node:child_process');
for (const name of ['spawn', 'execSync', 'exec', 'execFileSync', 'execFile', 'fork']) cp[name] = deny;
require('node:net').Socket.prototype.connect = deny;
require('node:dgram').createSocket = deny;
require('node:dns').lookup = deny;
globalThis.fetch = deny;
cp.spawnSync = (command, args, opts) => {
  const environment = {};
  for (const key of ['PYTHONSAFEPATH','PYTHONPATH','PYTHONHOME','VIRTUAL_ENV','CONDA_PREFIX',
                     'UV_CONFIG_FILE','UV_PROJECT','UV_ENV_FILE']) {
    if (key in opts.env) environment[key] = opts.env[key];
  }
  console.log(JSON.stringify({command, args, environment, shell: opts.shell, stdio: opts.stdio}));
  return {status: 37};
};
require(process.argv[1]);
"""


@pytest.fixture
def launcher(bundle, tmp_path):
    node = shutil.which("node")
    if not node:
        if os.getenv("DEPREACH_REQUIRE_NODE_ORACLE"):
            pytest.fail("Required Node runtime unavailable")
        pytest.skip("Node 22 or 24 required for authored launcher checks")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("NODE_", "UV_", "PYTHON", "DEPREACH_PYTHON"))}
    version = subprocess.check_output([node, "--version"], env=env, text=True, timeout=10)
    if version.split(".")[0] not in ("v22", "v24"):
        if os.getenv("DEPREACH_REQUIRE_NODE_ORACLE"):
            pytest.fail("Required Node version unavailable")
        pytest.skip("Node 22 or 24 required for authored launcher checks")
    directory, _ = bundle
    uv = "uv.exe" if os.name == "nt" else "uv"
    project = tmp_path / "project"
    tools = tmp_path / "trusted-tools"
    local = tmp_path / "node_modules" / ".bin"
    for path in (project, tools, local):
        path.mkdir(parents=True)
        fake = path / uv
        fake.write_bytes(b"placeholder for PATH resolution, never execute")
        fake.chmod(0o755)
    env.update({k: str(project) for k in ("VIRTUAL_ENV", "CONDA_PREFIX", "PYTHONPATH", "PYTHONHOME",
                                          "UV_CONFIG_FILE", "UV_ENV_FILE", "UV_PROJECT")})

    def run(*arguments, with_trusted=True, offline_env=False):
        search = [".", str(project), str(local)] + ([str(tools)] if with_trusted else [])
        process_env = {**env, "PATH": os.pathsep.join(search)}
        if offline_env:
            process_env["UV_OFFLINE"] = "1"
        return subprocess.run([node, "-e", _HARNESS, "--", str(directory / "cli.cjs"), *arguments],
                              text=True, capture_output=True, timeout=20, cwd=project, env=process_env)

    return run, tools / uv


def test_offline_forwarding_immutable_path_and_exit_code(launcher, bundle):
    run, uv = launcher
    directory, _ = bundle
    user_args = ["ci", "a project with spaces", "--offline", "--advisories", "my-data.json"]
    result = run(*user_args)
    assert result.returncode == 37 and result.stderr == ""
    call = json.loads(result.stdout)
    assert Path(call["command"]).samefile(uv)
    assert call["shell"] is False and call["stdio"] == "inherit"
    assert call["environment"] == {"PYTHONSAFEPATH": "1"}
    args = call["args"]
    index = args.index("depreach")
    assert args[:2] == ["tool", "run"] and args[index + 1:] == user_args
    assert {"--offline", "--no-build", "--no-config", "--no-env-file",
            "--no-python-downloads", "--isolated"}.issubset(args[:index])
    assert Path(args[args.index("--from") + 1]).samefile(directory / artifacts.WHEEL)
    assert args[args.index("--python") + 1] == "3.11"


@pytest.mark.parametrize("language,extra", [("npm", "node"), ("rust", "rust"), ("php", "php"), ("ruby", "ruby")])
@pytest.mark.parametrize("joined", [False, True])
def test_reviewed_targets_request_parsers_from_the_bundled_wheel(launcher, bundle, language, extra, joined):
    from urllib.parse import unquote, urlsplit

    option = f"--{language}-reviewed-targets"
    flag = [option + "=trusted.json"] if joined else [option, "trusted targets.json"]

    run, _ = launcher
    directory, _ = bundle
    result = run("ci", "--offline", *flag)
    assert result.returncode == 37 and result.stderr == ""
    args = json.loads(result.stdout)["args"]
    prefix = f"depreach[{extra}] @ "
    requirement = args[args.index("--from") + 1]
    assert requirement.startswith(prefix)
    parsed = urlsplit(requirement[len(prefix):])
    assert parsed.scheme == "file" and not (parsed.netloc or parsed.query or parsed.fragment)
    assert unquote(parsed.path) == unquote(urlsplit((directory / artifacts.WHEEL).as_uri()).path)
    assert args[args.index("depreach") + 1:] == ["ci", "--offline", *flag]


def test_default_command_and_uv_offline_flag(launcher):
    run, _ = launcher
    result = run(offline_env=True)
    assert result.returncode == 37 and result.stderr == ""
    args = json.loads(result.stdout)["args"]
    index = args.index("depreach")
    assert "--offline" in args[:index] and args[index + 1:] == ["ci", "--offline"]


@pytest.mark.parametrize("arguments", [("--help",), ("init", ".", "--sca")])
def test_offline_startup_checks_require_trusted_uv_and_preserve_arguments(launcher, arguments):
    run, _ = launcher
    missing = run(*arguments, with_trusted=False, offline_env=True)
    assert missing.returncode == 4 and not missing.stdout
    assert "Install uv and Python 3.11" in missing.stderr

    result = run(*arguments, offline_env=True)
    assert result.returncode == 37 and not result.stderr
    args = json.loads(result.stdout)["args"]
    index = args.index("depreach")
    assert "--offline" in args[:index] and "--no-python-downloads" in args[:index]
    assert args[index + 1:] == list(arguments)


def test_offline_shortcut(launcher):
    run, _ = launcher
    result = run("--offline")
    args = json.loads(result.stdout)["args"]
    assert args[-3:] == ["depreach", "ci", "--offline"]


def test_no_project_or_node_modules_uv_fallback(launcher):
    run, _ = launcher
    result = run("ci", "--offline", with_trusted=False)
    assert result.returncode == 4 and not result.stdout
    assert "Install uv" in result.stderr


def test_node_checks_wheel_digest_before_spawn(launcher, bundle):
    run, _ = launcher
    directory, _ = bundle
    wheel = directory / artifacts.WHEEL
    wheel.write_bytes(wheel.read_bytes() + b"changed")
    result = run("ci", "--offline")
    assert result.returncode == 4 and not result.stdout and "checksum mismatch" in result.stderr


@pytest.mark.parametrize("malformed", ["../outside.whl", "/tmp/file.whl", "..\\outside.whl", "package.json"])
def test_manifest_cannot_redirect_away_from_bundle(launcher, bundle, malformed):
    run, _ = launcher
    directory, package = bundle
    package["depreach"]["wheel"] = malformed
    (directory / "package.json").write_text(json.dumps(package), encoding="utf-8")
    result = run("ci", "--offline")
    assert result.returncode == 4 and not result.stdout and "Invalid DepReach wheel name" in result.stderr
