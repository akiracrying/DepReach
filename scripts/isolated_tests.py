"""Compare offline checks in independent Linux containers using a trusted local image.

The image supplies /bin/sh, cp and /usr/local/bin/depreach-check. The checker
must build and test using preloaded dependencies, returning zero on success.
Use a secret-free checkout on a dedicated local Docker worker. Filename
exclusions cannot detect credentials embedded in arbitrary project sources.
"""
import hashlib
import json
import keyword
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import uuid
from pathlib import Path

from scripts.discovery import EXCLUDED, check_path, redirected


_NAME = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
_IMAGE = re.compile(rf"(?:{_NAME}(?::[0-9]{{1,5}})?/)?(?:{_NAME}/)*{_NAME}@sha256:[0-9a-f]{{64}}")
_LOCAL_ID = re.compile(r"sha256:[0-9a-f]{64}")
_EXCLUDE = EXCLUDED | {"reports", "coverage", "secrets", "credentials", "id_rsa", "id_ecdsa",
                       "id_ed25519", "id_dsa", "kubeconfig", "auth.json", "service-account.json"}
_PRIVATE = (".key", ".pem", ".p12", ".pfx", ".jks", ".kdbx", ".gpg", ".env", ".pyc")
_LIMIT = 128 * 1024 * 1024
_FILE_LIMIT = 16 * 1024 * 1024
_COMMAND = ("/bin/sh", "-ec", "cp -R /input/. /work/ && exec /usr/local/bin/depreach-check")
PYTHON_IMAGE = "docker.io/library/python@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254"
_CHECKER = Path(__file__).with_name("check_python.py")
NODE_VERSION = "24.22.3"
NODE_IMAGE = "docker.io/library/node@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530"
_NODE_CHECKER = Path(__file__).with_name("check_node.cjs")
_PNPM_CHECKER = Path(__file__).with_name("check_pnpm.cjs")
GO_VERSION = "1.26.12"
GO_IMAGE = "docker.io/library/golang@sha256:a446c5af8caa4baa7ca94c57ed5c790ad749df3e5795c2fbf429c54c6488655a"
_GO_CHECKER = Path(__file__).with_name("check_go.go")
# Build only the shipped standard-library checker from outside the application.
# Start with an empty environment and a read-only local file proxy. The temporary
# Go build directory needs an executable filesystem for the test binaries.
_GO_COMMAND = (
    "/bin/sh", "-ec",
    "cp -R /input/. /work/ && mkdir /work/.tmp && "
    "exec /usr/bin/env -i PATH=/usr/local/go/bin:/usr/bin:/bin HOME=/tmp "
    "GOPROXY=file:///proxy GOSUMDB=off GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 "
    "GOENV=off GOCACHE=/tmp/cache GOMODCACHE=/tmp/modules GOTMPDIR=/work/.tmp "
    "GOMAXPROCS=2 /bin/sh -ec 'cd /checker && "
    f'test "$(go env GOVERSION)" = "go{GO_VERSION}" && '
    "GO111MODULE=off go build -buildvcs=false -o /work/.tmp/verify /checker/run.go && "
    "cd /work && exec /work/.tmp/verify'",
)
_HEX = re.compile(r"[a-f0-9]{64}")
_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")


def _migration(root, updates, regression, python_profile, node_profile):
    """Only a root pin plus a single application module can use this profile."""
    if regression is None:
        return None, None
    if python_profile not in ("unittest", "pytest") or node_profile is not False:
        raise _Blocked("requires_python_profile")
    if (not isinstance(regression, bytes) or not 0 < len(regression) <= 16 * 1024
            or not regression.strip() or re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", regression)):
        raise _Blocked("invalid_regression")
    try:
        regression.decode("utf-8")
    except UnicodeError:
        raise _Blocked("invalid_regression") from None
    if (not isinstance(updates, (list, tuple)) or len(updates) != 2 or any(
            not isinstance(update, (tuple, list)) or len(update) != 3 or not isinstance(update[0], Path)
            for update in updates)):
        raise _Blocked("invalid_migration_updates")
    requirements, module = (update[0] for update in updates)
    stem = module.stem
    if (requirements.parent != root or requirements.name != "requirements.txt"
            or module.parent != root or module.suffix != ".py" or not _MODULE.fullmatch(stem)
            or keyword.iskeyword(stem) or stem.lower().startswith(("test", "__"))
            or stem.lower().endswith("_test")
            or stem.lower() in sys.stdlib_module_names
            or re.fullmatch(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])", stem.lower())
            or stem.lower() in {"setup", "conftest", "sitecustomize", "usercustomize"}):
        raise _Blocked("invalid_migration_updates")
    return stem, hashlib.sha256(regression).hexdigest()


def _regression_matches(data, digest):
    if digest is None:
        return "regression_sha256" not in data
    return data.get("regression_sha256") == digest


def _command(profile, node_profile=False, module=None, *, pnpm=False, go_profile=False):
    if go_profile:
        if go_profile is not True or profile is not None or node_profile is not False or module or pnpm:
            raise _Blocked("invalid_go_profile")
        return _GO_COMMAND
    if node_profile:
        if profile is not None or node_profile is not True:
            raise _Blocked("invalid_node_profile")
        if pnpm:
            return ("/bin/sh", "-ec", "cp -R /input/. /work/ && /usr/local/bin/node /checker/pnpm.cjs && "
                    "unset DEPREACH_PNPM_REGISTRY_SHA256 && exec /usr/local/bin/node /checker/run.cjs")
        return ("/bin/sh", "-ec", "cp -R /input/. /work/ && mkdir /work/node_modules && "
                "cp -R /modules/. /work/node_modules/ && exec /usr/local/bin/node /checker/run.cjs")
    if profile is None:
        return _COMMAND
    if profile not in ("unittest", "pytest"):
        raise _Blocked("invalid_python_profile")
    if module is not None:
        return ("/bin/sh", "-ec", "cp -R /input/. /work/ && "
                'exec /usr/local/bin/python -I -B -S /checker/run.py "$1" "$2"', "depreach", profile, module)
    return ("/bin/sh", "-ec", "cp -R /input/. /work/ && "
            'exec /usr/local/bin/python -I -B -S /checker/run.py "$1"', "depreach", profile)


def _valid_suite(data):
    return (type(data.get("tests")) is int and 0 < data["tests"] <= 1_000_000
            and isinstance(data.get("suite_sha256"), str) and _HEX.fullmatch(data["suite_sha256"]))


def _matching_suites(report):
    before, after = report.get("before"), report.get("after")
    return (isinstance(before, dict) and isinstance(after, dict)
            and _valid_suite(before) and _valid_suite(after)
            and (before["tests"], before["suite_sha256"]) == (after["tests"], after["suite_sha256"]))


def _validate_go(go_inputs, image, download, regression, wheelhouse, archive_cache, lookup_release):
    if (image != GO_IMAGE or type(go_inputs) is not tuple or len(go_inputs) != 3 or download
            or not all(isinstance(item, Path) and item.is_absolute() for item in go_inputs)
            or regression is not None or wheelhouse is not None or archive_cache is not None
            or lookup_release is not None):
        raise _Blocked("invalid_go_profile")
    return go_inputs


class _Blocked(Exception):
    """Only internal, fixed reason codes may be returned in reports."""


def excluded_name(name):
    name = name.lower()
    return (name in _EXCLUDE or name.endswith(_PRIVATE)
            or name.startswith((".", "credentials.", "secrets.", "secret.", "service-account.")))


def git_blob(data):
    """Git object identity for comparing with a recursive tree response."""
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()


def file_set_digest(entries):
    """Commit to all tested file paths, executable bits and object IDs, in stable order."""
    value = hashlib.sha256()
    for path, mode, oid in sorted(entries):
        value.update(path.encode("utf-8") + b"\0" + mode.encode("ascii") + bytes.fromhex(oid))
    return value.hexdigest()


def _docker(root):
    # Never resolve a "docker" wrapper from the scanned repository or current
    # directory. On Windows only an executable is acceptable, never a batch file.
    for folder in os.get_exec_path():
        if not Path(folder).is_absolute():
            continue
        path = Path(folder) / ("docker.exe" if os.name == "nt" else "docker")
        if path.is_relative_to(root):
            continue
        if path.is_file() and os.access(path, os.X_OK):
            executable = path.resolve(strict=True)
            if not executable.is_relative_to(root):
                return str(executable)
    raise _Blocked("docker_unavailable")


def _read_file(path, expected):
    if not stat.S_ISREG(expected.st_mode) or expected.st_nlink != 1:
        raise _Blocked("unsafe_file")
    if expected.st_size > _FILE_LIMIT:
        raise _Blocked("snapshot_size_limit")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not os.path.samestat(info, expected) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise _Blocked("snapshot_drift")
        raw = stream.read(_FILE_LIMIT + 1)
        if len(raw) != expected.st_size or os.fstat(stream.fileno()).st_mtime_ns != expected.st_mtime_ns:
            raise _Blocked("snapshot_drift")
    return raw


def _snapshots(root, updates, directories, exclude):
    """Read each ordinary file once. Only validated substitutions may differ."""
    check_path(root)
    pending = {}
    for path, before, after in updates:
        path = path if path.is_absolute() else root / path
        if (not path.is_relative_to(root) or ".." in path.parts or path in pending
                or not isinstance(before, bytes) or not isinstance(after, bytes)
                or before == after or len(after) > _FILE_LIMIT):
            raise _Blocked("invalid_update")
        pending[path] = before, after
    if not pending:
        raise _Blocked("no_updates")
    digests = [hashlib.sha256(), hashlib.sha256()]
    tracked = [[], []]
    for directory in directories:
        if directory is not None:
            directory.mkdir()
            directory.chmod(0o755)
    size = entries = excluded = 0

    def visit(folder, depth):
        nonlocal size, entries, excluded
        if depth > 48:
            raise _Blocked("snapshot_depth_limit")
        children = []
        with os.scandir(folder) as listing:
            for entry in listing:
                entries += 1
                if entries > 25000:
                    raise _Blocked("snapshot_file_limit")
                children.append(Path(entry.path))
        for path in sorted(children, key=lambda child: child.name):
            if path in exclude:
                excluded += 1
                continue
            info = path.lstat()
            if redirected(info):
                raise _Blocked("linked_input")
            if excluded_name(path.name):
                excluded += 1
                continue
            relative = path.relative_to(root)
            key = relative.as_posix().encode("utf-8") + b"\0"
            if stat.S_ISDIR(info.st_mode):
                for directory, digest in zip(directories, digests):
                    if directory is not None:
                        dest = directory / relative
                        dest.mkdir()
                        dest.chmod(0o755)
                    digest.update(b"d" + key)
                visit(path, depth + 1)
                continue
            raw = _read_file(path, info)
            original, changed = pending.pop(path, (raw, raw))
            if original != raw:
                raise _Blocked("stale_update")
            size += max(len(raw), len(changed))
            if size > _LIMIT:
                raise _Blocked("snapshot_size_limit")
            executable = bool(info.st_mode & 0o111)
            for directory, digest, entries_for_side, content in zip(directories, digests, tracked, (raw, changed)):
                if directory is not None:
                    dest = directory / relative
                    with dest.open("xb") as stream:
                        stream.write(content)
                    dest.chmod(0o755 if executable else 0o644)
                entries_for_side.append((relative.as_posix(), "100755" if executable else "100644", git_blob(content)))
                digest.update((b"x" if executable else b"f") + key + hashlib.sha256(content).digest())

    visit(root, 0)
    if pending:
        raise _Blocked("missing_or_excluded_update")
    inputs = {side: file_set_digest(files) for side, files in zip(("before", "after"), tracked)}
    return [digest.hexdigest() for digest in digests], excluded, inputs


def _is_pnpm(root, updates, node_profile):
    return bool(node_profile and isinstance(updates, (tuple, list)) and len(updates) == 1
                and isinstance(updates[0], (tuple, list)) and len(updates[0]) == 3
                and updates[0][0] == root / "pnpm-lock.yaml")


def confirm(root, updates, report, *, image, timeout, exclude, python_profile=None,
            lookup_release=None, wheelhouse=None, download=False, node_profile=False, archive_cache=None,
            regression: bytes | None = None, go_inputs=None):
    """Rebuild the two fingerprints from the live checkout just before use."""
    if (report.get("status") != "passed" or report.get("schema_version") != 1
            or report.get("image") != image or report.get("timeout_seconds") != timeout
            or report.get("reasons") != [] or report.get("python_profile") != python_profile
            or report.get("node_profile", False) is not node_profile
            or report.get("go_profile", False) is not (go_inputs is not None)):
        return None
    try:
        root = root.resolve(strict=True)
        module, expected = _migration(root, updates, regression, python_profile, node_profile)
        if not _regression_matches(report, expected):
            return None
        if python_profile and module is None and (len(updates) != 1 or updates[0][0] != root / "requirements.txt"):
            return None
        if python_profile:
            from scripts.check_python import pytest_source
            source = pytest_source(root, ())
            if source is not None and (python_profile != "pytest" or module is not None):
                return None
            if report.get("python_source_root") != (source.name if source else None):
                return None
        pnpm = _is_pnpm(root, updates, node_profile)
        if pnpm:
            from scripts.checked_pnpm import confirm_preparation
            from scripts.discovery import declaration_bytes
            from scripts.pnpm_ci import supported_layout
            lock, before, after = updates[0]
            if (not supported_layout(lock)
                    or report.get("pnpm_checker_sha256") != hashlib.sha256(_PNPM_CHECKER.read_bytes()).hexdigest()
                    or not confirm_preparation(before, after, declaration_bytes(root / "package.json", 1024 * 1024),
                                                report.get("module_preparation"), lookup_release=lookup_release)):
                return None
        if go_inputs is not None:
            from scripts import checked_go
            proxy, receipts, output = _validate_go(go_inputs, image, download, regression, wheelhouse,
                                                   archive_cache, lookup_release)
            if (not _matching_suites(report)
                    or report.get("checker_sha256") != hashlib.sha256(_GO_CHECKER.read_bytes()).hexdigest()
                    or not checked_go.confirm(root, updates, report.get("go_preparation"),
                                              proxy=proxy, receipts=receipts, output=output)):
                return None
        command = list(_command(python_profile, node_profile, module, pnpm=pnpm, go_profile=go_inputs is not None))
        hashes, _, inputs = _snapshots(root, updates, (None, None), {p.absolute() for p in exclude})
    except (_Blocked, OSError, ValueError):
        return None
    if report.get("verified_inputs") != inputs or hashes[0] == hashes[1]:
        return None
    for side, digest in zip(("before", "after"), hashes):
        result = report.get(side)
        if (not isinstance(result, dict) or result.get("status") != "passed"
                or type(result.get("exit_code")) is not int or result["exit_code"] != 0
                or result.get("command") != command or not _regression_matches(result, expected)
                or result.get("snapshot_sha256") != digest):
            return None
    if python_profile or node_profile:
        prepared = report.get("wheel_preparation" if python_profile else "module_preparation", {})
        if python_profile:
            from scripts.checked_wheels import declared_wheels_match
            from scripts.hashed_fix import requested
            _, before, after = updates[0]
            if not isinstance(prepared, dict):
                return None
            if requested(before) or requested(after) or prepared.get("declared_hashes_verified"):
                if not declared_wheels_match(before, after, prepared):
                    return None
        count = "wheels" if python_profile else "packages"
        checker = _CHECKER if python_profile else _NODE_CHECKER
        if (not _matching_suites(report) or prepared.get("status") != "prepared"
                or report.get("checker_sha256") != hashlib.sha256(checker.read_bytes()).hexdigest()):
            return None
        for side in ("before", "after"):
            manifest = prepared.get(side, {})
            if (type(manifest.get(count)) is not int or manifest[count] < 1
                    or not _HEX.fullmatch(str(manifest.get("manifest_sha256")))):
                return None
    return inputs


def _invoke(args, cwd, timeout, *, stdout=subprocess.DEVNULL):
    # A fresh HOME and Docker config also avoid forwarding registry credentials,
    # client proxy settings or remote Docker contexts.
    env = {"HOME": str(cwd), "DOCKER_CONFIG": str(cwd)}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    return subprocess.run(args, shell=False, env=env, cwd=cwd, timeout=timeout, check=False,
                          stdin=subprocess.DEVNULL, stdout=stdout,
                          stderr=subprocess.DEVNULL).returncode


def _inspect_id(docker, image, cwd, timeout):
    # A full config ID is distinct from a repository manifest digest. Require
    # an exact local lookup, and only retain the fixed-length ID field.
    args = [docker, "image", "inspect", "--format", "{{.Id}}", image]
    with tempfile.TemporaryFile(dir=cwd) as output:
        try:
            code = _invoke(args, cwd, min(timeout, 10), stdout=output)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise _Blocked("image_inspection_failed") from exc
        output.seek(0)
        if code != 0 or output.read(74) not in ((image + "\n").encode(), (image + "\r\n").encode()):
            raise _Blocked("image_id_mismatch")


def _suite_result(args, cwd, timeout, outcome, regression_sha256=None):
    """Read at most 1 KiB of checker evidence. Discard arbitrary output and names."""
    from scripts.ci_data import _unique
    fd_in, fd_out = os.pipe()
    result = []

    def consume():
        with os.fdopen(fd_in, "rb") as stream:
            result.append(stream.read(1025))

    reader = threading.Thread(target=consume, daemon=True)
    with os.fdopen(fd_out, "wb", buffering=0) as writer:
        reader.start()
        code = _invoke(args, cwd, timeout, stdout=writer)
    reader.join(timeout=2)
    if code != 0:
        return code
    if not result or len(result[0]) > 1024:
        raise _Blocked("invalid_test_evidence")
    try:
        data = json.loads(result[0], object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise _Blocked("invalid_test_evidence") from None
    fields = {"tests", "suite_sha256"}
    if regression_sha256 is not None:
        fields.add("regression_sha256")
    if (not isinstance(data, dict) or set(data) != fields or not _valid_suite(data)
            or not _regression_matches(data, regression_sha256)):
        raise _Blocked("invalid_test_evidence")
    outcome.update(data)
    return code


def _run(docker, snapshot, image, timeout, outcome, *, python_profile=None, node_profile=False,
         module=None, regression_sha256=None, registry_sha256=None, go_profile=False):
    name = "depreach-" + uuid.uuid4().hex
    private = snapshot.parent / name
    private.mkdir(mode=0o700)
    if _LOCAL_ID.fullmatch(image):
        _inspect_id(docker, image, private, timeout)
    command = _command(python_profile, node_profile, module, pnpm=registry_sha256 is not None, go_profile=go_profile)
    extra = []
    if python_profile or node_profile or go_profile:
        kind = "wheels" if python_profile else "proxy" if go_profile else "modules"
        extra = ["--mount", f"type=bind,source={snapshot.parent / 'checker'},target=/checker,readonly",
                 "--mount", f"type=bind,source={snapshot.parent / kind / snapshot.name},target=/{kind},readonly"]
    if registry_sha256 is not None:
        if not node_profile or not isinstance(registry_sha256, str) or not _HEX.fullmatch(registry_sha256):
            raise _Blocked("invalid_registry_digest")
        extra.extend(["--env", "DEPREACH_PNPM_REGISTRY_SHA256=" + registry_sha256])
    args = [docker, "run", "--rm", "--name", name, "--pull=never", "--network", "none",
            "--no-healthcheck", "--log-driver=none", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--user=65534:65534", "--pids-limit=128",
            "--cpus=1", "--memory=1g", "--memory-swap=1g", "--ulimit", "nofile=1024:1024",
            "--mount", f"type=bind,source={snapshot},target=/input,readonly",
            "--tmpfs", "/work:rw,exec,nosuid,nodev,size=512m,mode=1777",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=512m,mode=1777" if python_profile or registry_sha256 or go_profile
            else "/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777",
            *extra, "--env", "HOME=/tmp", "--workdir=/work", "--entrypoint", command[0], image, *command[1:]]
    try:
        if python_profile or node_profile or go_profile:
            code = _suite_result(args, private, timeout, outcome, regression_sha256)
        else:
            code = _invoke(args, private, timeout)
    except subprocess.TimeoutExpired:
        # Killing the host CLI on timeout does not necessarily stop the container.
        outcome["status"] = "timeout"
        try:
            cleanup = _invoke([docker, "rm", "--force", "--volumes", name], private, 10)
            outcome["cleanup_confirmed"] = cleanup == 0
        except (OSError, subprocess.TimeoutExpired):
            outcome["cleanup_confirmed"] = False
        return
    except OSError:
        outcome["status"] = "runtime_error"
        return
    outcome["exit_code"] = code
    if code == 0:
        outcome["status"] = "passed"
    elif code in (125, 126, 127) or code < 0:
        outcome["status"] = "runtime_error"
    else:
        outcome["status"] = "failed"


def _stage_checker(parent, report, path, filename):
    checker = parent / "checker"
    checker.mkdir()
    checker.chmod(0o755)
    source = path.read_bytes()
    report["checker_sha256"] = hashlib.sha256(source).hexdigest()
    (checker / filename).write_bytes(source)
    (checker / filename).chmod(0o644)


def _stage_node(parent, root, updates, report, archive_cache, download, *, lookup_release=None):
    pnpm = _is_pnpm(root, updates, True)
    if not pnpm and (len(updates) != 1 or updates[0][0] != root / "package-lock.json"):
        raise _Blocked("requires_single_root_npm_lock")
    _stage_checker(parent, report, _NODE_CHECKER, "run.cjs")
    options = dict(archive_cache=archive_cache, download=download)
    if pnpm:
        from scripts.checked_pnpm import prepare_modules
        from scripts.pnpm_ci import supported_layout
        if not supported_layout(updates[0][0]) or not callable(lookup_release):
            raise _Blocked("unsupported_pnpm_project")
        source = _PNPM_CHECKER.read_bytes()
        report["pnpm_checker_sha256"] = hashlib.sha256(source).hexdigest()
        installer = parent / "checker" / "pnpm.cjs"
        installer.write_bytes(source)
        installer.chmod(0o644)
        options["lookup_release"] = lookup_release
    else:
        from scripts.checked_modules import prepare_modules
    manifest = parent / "before" / "package.json"
    if not manifest.is_file() or manifest.read_bytes() != (parent / "after" / "package.json").read_bytes():
        raise _Blocked("missing_or_changed_package_manifest")
    _, before, after = updates[0]
    evidence = prepare_modules(before, after, manifest.read_bytes(), parent / "modules", **options)
    report["module_preparation"] = evidence
    if evidence["status"] != "prepared":
        raise _Blocked("module_preparation_failed")


def _stage_python(parent, root, updates, report, lookup_release, wheelhouse, download, regression):
    from scripts.checked_wheels import prepare_wheels
    if regression is None and (len(updates) != 1 or updates[0][0] != root / "requirements.txt"):
        raise _Blocked("requires_single_root_requirements")
    _stage_checker(parent, report, _CHECKER, "run.py")
    if regression is not None:
        path = parent / "checker" / "regression.py"
        with path.open("xb") as stream:
            stream.write(regression)
        path.chmod(0o644)  # mounted read-only for both runs
    _, before, after = updates[0]
    evidence = prepare_wheels(before, after, parent / "wheels", lookup_release=lookup_release,
                              wheelhouse=wheelhouse, download=download)
    report["wheel_preparation"] = evidence
    if evidence["status"] != "prepared":
        raise _Blocked("wheel_preparation_failed")
    for side in ("before", "after"):
        path = parent / "wheels" / side / "locked.txt"
        if hashlib.sha256(path.read_bytes()).hexdigest() != evidence[side]["manifest_sha256"]:
            raise _Blocked("wheel_manifest_mismatch")


def run_checks(root: Path, updates: list[tuple[Path, bytes, bytes]], *, image: str,
               timeout: int = 300, exclude=(), python_profile=None, lookup_release=None,
               wheelhouse=None, download=False, node_profile=False, archive_cache=None,
               regression: bytes | None = None, go_inputs=None) -> dict:
    """Return bounded evidence, never output from a target or Docker daemon."""
    report = {"schema_version": 1, "image": None, "status": "blocked", "reasons": []}
    for side in ("before", "after"):
        report[side] = {"status": "not_run", "snapshot_sha256": None, "command": list(_COMMAND),
                        "exit_code": None}
    try:
        if (not isinstance(image, str) or len(image) > 320
                or not (_IMAGE.fullmatch(image) or _LOCAL_ID.fullmatch(image))):
            raise _Blocked("invalid_image_reference")
        report["image"] = image
        go_profile = go_inputs is not None
        if python_profile is not None or node_profile or go_profile:
            command = _command(python_profile, node_profile, go_profile=go_profile)
            if go_profile:
                _validate_go(go_inputs, image, download, regression, wheelhouse, archive_cache, lookup_release)
                report["go_profile"] = True
            elif node_profile:
                report["node_profile"] = True
            else:
                report["python_profile"] = python_profile
            for side in ("before", "after"):
                report[side]["command"] = list(command)
        if type(timeout) is not int or not 1 <= timeout <= 3600:
            raise _Blocked("invalid_timeout")
        report["timeout_seconds"] = timeout
        root = root.absolute()
        check_path(root)
        root = root.resolve(strict=True)
        module, expected = _migration(root, updates, regression, python_profile, node_profile)
        pnpm = _is_pnpm(root, updates, node_profile)
        if pnpm:
            for side in ("before", "after"):
                report[side]["command"] = list(_command(python_profile, node_profile, pnpm=True))
        if expected is not None:
            report["regression_sha256"] = expected
            for side in ("before", "after"):
                report[side]["command"] = list(_command(python_profile, module=module))
        if python_profile:
            # Inspect the original tree as well as both isolated snapshots.
            # A hidden competing config such as .pytest.ini is never copied.
            from scripts.check_python import pytest_source
            try:
                has_src = pytest_source(root, ()) is not None
            except (ValueError, OSError):
                raise _Blocked("unsupported_python_path") from None
            if has_src:
                if python_profile != "pytest" or regression is not None:
                    raise _Blocked("unsupported_python_path")
                report["python_source_root"] = "src"
        docker = _docker(root)
        base = Path(tempfile.gettempdir()).resolve()
        if base.is_relative_to(root.resolve()) or any(char in str(base) for char in ',"\r\n'):
            raise _Blocked("unsafe_temporary_directory")
        with tempfile.TemporaryDirectory(prefix="depreach-check-", dir=base) as folder:
            directories = [Path(folder) / side for side in ("before", "after")]
            hashes, omitted, inputs = _snapshots(root, updates, directories, {p.absolute() for p in exclude})
            report["excluded_entries"] = omitted
            for side, digest in zip(("before", "after"), hashes):
                report[side]["snapshot_sha256"] = digest
            if python_profile:
                if any((pytest_source(directory, ()) is not None) != has_src for directory in directories):
                    raise _Blocked("python_source_layout_changed")
                _stage_python(Path(folder), root, updates, report, lookup_release, wheelhouse, download, regression)
            if node_profile:
                _stage_node(Path(folder), root, updates, report, archive_cache, download, lookup_release=lookup_release)
            if go_profile:
                from scripts import checked_go
                proxy, receipts, output = go_inputs
                _stage_checker(Path(folder), report, _GO_CHECKER, "run.go")
                prepared = checked_go.prepare(root, updates, Path(folder) / "proxy",
                                              proxy=proxy, receipts=receipts, output=output)
                report["go_preparation"] = prepared
                if prepared["status"] != "prepared":
                    raise _Blocked("go_preparation_failed")
            for side, directory in zip(("before", "after"), directories):
                outcome = report[side]
                digest = None
                if pnpm:
                    digest = report["module_preparation"][side].get("manifest_sha256")
                    if not digest:
                        raise _Blocked("missing_registry_digest")
                _run(docker, directory, image, timeout, outcome, python_profile=python_profile,
                     node_profile=node_profile, module=module, regression_sha256=expected, registry_sha256=digest,
                     go_profile=go_profile)
                if outcome["status"] != "passed":
                    report["reasons"].append(f"{side}_{outcome['status']}")
                    if outcome.get("cleanup_confirmed") is False:
                        report["reasons"].append("container_cleanup_unconfirmed")
                    if side == "after" and outcome["status"] == "failed":
                        report["status"] = "failed"
                    return report
            if (python_profile or node_profile or go_profile) and not _matching_suites(report):
                raise _Blocked("test_suite_changed")
        report.update(status="passed", verified_inputs=inputs)
    except _Blocked as exc:
        report["reasons"].append(str(exc))
    except (OSError, ValueError):
        report.update(status="blocked", reasons=["snapshot_error"])
    return report
