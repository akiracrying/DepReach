"""Container-only checker, copied to /checker/run.py and launched with -I -B -S.

The trusted caller isolates project code in a disposable, offline Linux worker.
The output summarizes a test run. It is not an attestation from untrusted tests.
"""
import ast
import hashlib
import importlib.metadata
import importlib.util
import json
import keyword
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from email.parser import BytesHeaderParser
from pathlib import Path


_PYTHON = "/usr/local/bin/python"
_WHEELS = Path("/wheels")
_WORK = Path("/work")
_TMP = Path("/tmp")
_REGRESSION = Path("/checker/regression.py")
_REGRESSION_TIMEOUT = 30
_VERSION = r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*"
_PIN = re.compile(rf"([a-z0-9]+(?:-[a-z0-9]+)*)==({_VERSION}) --hash=sha256:([a-f0-9]{{64}})")
_WHEEL = re.compile(rf"([A-Za-z0-9._]+)-({_VERSION})(?:-[0-9][A-Za-z0-9._]*)?-(py2\.py3|py3)-none-any\.whl")
_IDENTIFIER = r"[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?"
_DEPENDENCY = re.compile(rf"({_IDENTIFIER})(?:\s*\[\s*({_IDENTIFIER}(?:\s*,\s*{_IDENTIFIER})*)\s*\])?")
_SPECIFIER = re.compile(r"(==|!=|>=|<=|~=|>|<)\s*((?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*)"
                        r"(\.\*|(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?)", re.ASCII | re.I)
_MARKERS = {"python_version", "python_full_version", "sys_platform", "os_name", "platform_release",
            "platform_system", "platform_version", "platform_machine", "platform_python_implementation",
            "implementation_name", "implementation_version", "extra"}
_MIB = 1024 * 1024
_TOOLS = {"pytest", "coverage", "mypy", "ruff", "black", "isort", "flake8", "pylint"}
_OTHER_CONFIGS = {"pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml", "tox.ini", "setup.cfg"}
_MODULE = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,127}")
_NON_SOURCE = (".pyc", ".pyo", ".pth", ".pyd", ".so", ".dll", ".dylib")


def _require(condition):
    if not condition:
        raise ValueError("Check did not complete")


def _name(value):
    _require(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9._-]+", value))
    return re.sub(r"[-_.]+", "-", value).lower()


def _identity(metadata):
    _require(len(metadata.get_all("Name", [])) == len(metadata.get_all("Version", [])) == 1)
    return _name(metadata["Name"]), metadata["Version"]


def _headers(archive, member):
    _require(archive.getinfo(member).file_size <= _MIB)
    headers = BytesHeaderParser().parsebytes(archive.read(member))
    _require(not headers.defects)
    return headers


def _marker(node):
    """Check a strict subset of marker syntax. Never evaluate project expressions."""
    if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
        return all(_marker(item) for item in node.values)
    if (not isinstance(node, ast.Compare) or len(node.ops) != 1
            or not isinstance(node.ops[0], (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn))):
        return False
    variable, value = node.left, node.comparators[0]
    if isinstance(variable, ast.Constant):
        variable, value = value, variable
    return (isinstance(variable, ast.Name) and variable.id in _MARKERS
            and isinstance(value, ast.Constant) and isinstance(value.value, str))


def _requirement(value, locked):
    """Permit named, single-line dependencies only, including inactive extras.

    pip in the target interpreter resolves the original specifiers, markers
    and requested extras together. No rewritten requirement is passed to pip.
    """
    _require(isinstance(value, str) and 0 < len(value) <= 4096 and value.isascii()
             and not re.search(r"[\x00-\x08\x0a-\x1f\x7f@:/\\#%]", value))
    spec, separator, marker = value.partition(";")
    match = _DEPENDENCY.match(spec)
    _require(match)
    name = _name(match[1])
    if separator:
        try:
            _require(_marker(ast.parse(marker.strip(), mode="eval").body))
        except SyntaxError:
            raise ValueError("Invalid dependency marker") from None
    else:
        _require(name in locked)
    if match[2] and name in locked:
        # pip can warn and ignore an unknown extra. Never silently drop one
        # referenced on a distribution present in this locked environment.
        extras = {_name(item.strip()) for item in match[2].split(",")}
        _require(extras <= locked[name])
    versions = spec[match.end():].strip()
    if not versions:
        return
    if versions.startswith("("):
        _require(versions.endswith(")"))
        versions = versions[1:-1].strip()
    for constraint in versions.removesuffix(",").split(","):
        part = _SPECIFIER.fullmatch(constraint.strip())
        _require(part and (part[3] != ".*" or part[1] in ("==", "!="))
                 and (part[1] != "~=" or "." in part[2]))


def _inspect(path, name, version, tag):
    """Check wheel metadata before pip sees a package. Do not extract anything."""
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        _require(len(entries) <= 50_000)
        paths = set()
        size = 0
        for item in entries:
            parts = item.filename.rstrip("/").split("/")
            size += item.file_size
            _require(size <= 512 * _MIB and item.filename not in paths
                     and not stat.S_ISLNK(item.external_attr >> 16)
                     and item.filename == item.orig_filename and "\\" not in item.filename
                     and all(part not in ("", ".", "..") for part in parts)
                     and not item.filename.lower().endswith((".pth", ".pyc", ".pyd", ".so", ".dll", ".dylib")))
            paths.add(item.filename)
        directories = {p.split("/")[0] for p in paths if p.split("/")[0].endswith(".dist-info")}
        _require(len(directories) == 1)
        directory, = directories
        owner, spelling = directory.removesuffix(".dist-info").rsplit("-", 1)
        _require((_name(owner), spelling) == (name, version))
        metadata = _headers(archive, directory + "/METADATA")
        _require(_identity(metadata) == (name, version))
        _require(not metadata.get_all("Requires"))
        wheel = _headers(archive, directory + "/WHEEL")
        _require(wheel.get_all("Wheel-Version") == ["1.0"]
                 and [item.lower() for item in wheel.get_all("Root-Is-Purelib", [])] == ["true"])
        tags = set(wheel.get_all("Tag", []))
        _require(tags == {f"{tag}-none-any"} or tags == {f"{part}-none-any" for part in tag.split(".")})
        return size, metadata.get_all("Provides-Extra", []), metadata.get_all("Requires-Dist", [])


def _regular_size(path, limit):
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit)
    return info.st_size


def _ordinary(path):
    info = path.lstat()
    _require(not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
             and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1))
    return info


def _src_requested(root):
    """Read data only. Keep the tool allowlist and size limit aligned with discovery."""
    path = root / "pyproject.toml"
    try:
        info = _ordinary(path)
    except FileNotFoundError:
        return False
    _require(stat.S_ISREG(info.st_mode) and info.st_size <= 256 * 1024)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        _require(os.path.samestat(info, os.fstat(stream.fileno())))
        raw = stream.read(info.st_size + 1)
        _require(len(raw) == info.st_size and os.fstat(stream.fileno()).st_mtime_ns == info.st_mtime_ns)
    if sys.version_info >= (3, 11):
        import tomllib
    else:  # Python 3.10 host profile detection only. The standalone worker uses 3.11.
        import tomli as tomllib
    try:
        data = tomllib.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid project configuration") from None
    tools = data.get("tool")
    _require(set(data) == {"tool"} and isinstance(tools, dict) and tools and tools.keys() <= _TOOLS
             and all(isinstance(value, dict) for value in tools.values()))
    runner = tools.get("pytest", {})
    options = runner.get("ini_options", {})
    _require("pythonpath" not in runner)
    if not isinstance(options, dict) or "pythonpath" not in options:
        # Without an explicit import path the existing clean configuration
        # still ignores project addopts and other runner settings.
        return False
    _require(runner.keys() == {"ini_options"} and options.keys() <= {"pythonpath", "testpaths"}
             and options["pythonpath"] == ["src"])
    if "testpaths" in options:
        _require(options["testpaths"] == ["tests"] and stat.S_ISDIR(_ordinary(root / "tests").st_mode))
    return True


def _occupied(folder, *, project):
    """Include actual import names, which can differ from installed distribution names."""
    _require(stat.S_ISDIR(_ordinary(folder).st_mode))
    names = set()
    with os.scandir(folder) as listing:
        for count, entry in enumerate(listing, 1):
            _require(count <= (25_000 if project else 50_000))
            name = entry.name.casefold()
            if project:
                _require(name not in _OTHER_CONFIGS)
                if name in {"pyproject.toml", "src", "tests"}:
                    _require(name == entry.name)
            if stat.S_ISDIR(_ordinary(Path(entry.path)).st_mode):
                names.add(name)
            elif name.endswith((".py", ".pyc", ".pyd", ".so")):
                names.add(name.partition(".")[0])
    return names


def _src_modules(source):
    """Require unambiguous top-level modules or regular packages, never namespace roots."""
    _require(stat.S_ISDIR(_ordinary(source).st_mode))
    pending = [(source, 1)]
    modules = set()
    visited = 0
    while pending:
        folder, depth = pending.pop()
        _require(depth <= 48)
        initializer = False
        with os.scandir(folder) as listing:
            for entry in listing:
                visited += 1
                _require(visited <= 25_000)
                path = Path(entry.path)
                info = _ordinary(path)
                _require(not entry.name.casefold().endswith(_NON_SOURCE))
                if stat.S_ISDIR(info.st_mode):
                    pending.append((path, depth + 1))
                    if depth > 1:
                        continue
                    module = entry.name
                elif entry.name == "__init__.py" and depth == 2:
                    initializer = True
                    continue
                elif depth == 1 and entry.name.endswith(".py"):
                    module = entry.name[:-3]
                else:
                    continue
                name = module.casefold()
                _require(_MODULE.fullmatch(module) and not keyword.iskeyword(module)
                         and not name.startswith("__") and name not in modules)
                modules.add(name)
        if depth == 2:
            _require(initializer)
    _require(modules)
    return modules


def pytest_source(root: Path, pins, *, target: Path | None = None) -> Path | None:
    """Shared host preflight and worker check. Never interpret a project-supplied path."""
    root = root.absolute()
    _require(".." not in root.parts)
    for parent in (*reversed(root.parents), root):
        _require(stat.S_ISDIR(_ordinary(parent).st_mode))
    if not _src_requested(root):
        return None
    source = root / "src"
    occupied = {name.casefold() for name in sys.stdlib_module_names}
    occupied.update({"pytest", "_pytest", "setup", "conftest", "sitecustomize", "usercustomize"})
    occupied.update(_name(name).replace("-", "_") for name in pins)
    occupied.update(_occupied(root, project=True))
    if target is not None:
        occupied.update(_occupied(target, project=False))
    _require(_src_modules(source).isdisjoint(occupied))
    return source


def _verified_pins():
    _require(stat.S_ISDIR(_WHEELS.lstat().st_mode))
    manifest = _WHEELS / "locked.txt"
    _regular_size(manifest, 32 * 1024)
    raw = manifest.read_bytes()
    _require(raw.endswith(b"\n"))
    lines = raw[:-1].decode("ascii").split("\n")
    _require(1 <= len(lines) <= 64)
    expected = {}
    for line in lines:
        match = _PIN.fullmatch(line)
        _require(match)
        name, version, digest = match.groups()
        _require(len(name) <= 200 and len(version) <= 80 and name not in expected)
        expected[name] = version, digest
    _require(list(expected) == sorted(expected))
    found, extras, requirements = {}, {}, []
    size = expanded = 0
    for path in _WHEELS.iterdir():
        if path == manifest:
            continue
        match = _WHEEL.fullmatch(path.name)
        _require(match and len(path.name) <= 255)
        owner, version, tag = match.groups()
        name = _name(owner)
        _require(name in expected and name not in found)
        size += _regular_size(path, 50 * _MIB)
        _require(size <= 180 * _MIB)
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(_MIB):
                digest.update(chunk)
        _require((version, digest.hexdigest()) == expected[name])
        length, provided, dependencies = _inspect(path, name, version, tag)
        expanded += length
        _require(expanded <= 512 * _MIB)
        extras[name] = {_name(item) for item in provided}
        requirements.extend(dependencies)
        found[name] = version
    _require(found.keys() == expected.keys())
    for requirement in requirements:
        _requirement(requirement, extras)
    return found


def _install(private, pins):
    target = private / "packages"
    command = [_PYTHON, "-I", "-m", "pip", "--isolated", "install", "--disable-pip-version-check",
               "--no-cache-dir", "--ignore-installed", "--no-compile", "--no-index", "--only-binary=:all:",
               "--require-hashes", f"--find-links={_WHEELS}", f"--target={target}",
               "-r", str(_WHEELS / "locked.txt")]
    subprocess.run(command, cwd=private, shell=False, check=True, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   env={"HOME": str(private), "TMPDIR": str(private), "PIP_CONFIG_FILE": os.devnull})
    _require(target.is_dir() and not target.is_symlink())
    _require(not any(p.is_symlink() or p.name.lower().endswith(".pth") for p in target.rglob("*")))
    installed = {}
    for dist in importlib.metadata.distributions(path=[str(target)]):
        name, version = _identity(dist.metadata)
        _require(name not in installed)
        installed[name] = version
    _require(installed == pins)
    return target


class _UnitResults(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.passed = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed.append(test.id())


def _unittest(start):
    loader = unittest.TestLoader()
    top = _WORK if (start / "__init__.py").is_file() else start
    suite = loader.discover(str(start), top_level_dir=str(top))
    _require(not loader.errors)
    return _run_unit(suite)


def _run_unit(suite):
    count = suite.countTestCases()
    _require(count > 0)
    outcome = _UnitResults()
    with warnings.catch_warnings():
        # A plain TestCase returning a coroutine is not a successful async test.
        warnings.filterwarnings("error", category=DeprecationWarning, module=r"unittest\.case")
        suite.run(outcome)
    _require(outcome.wasSuccessful() and not outcome.skipped and not outcome.expectedFailures
             and not outcome.unexpectedSuccesses and count == outcome.testsRun == len(outcome.passed))
    return outcome.passed


def _regression_digest():
    size = _regular_size(_REGRESSION, 16 * 1024)
    data = _REGRESSION.read_bytes()
    _require(len(data) == size)
    return hashlib.sha256(data).hexdigest()


def _regression(target, module):
    """Run before project discovery, in a fresh interpreter with no inherited streams."""
    digest = _regression_digest()
    command = [_PYTHON, "-I", "-B", "-S", "/checker/run.py", "--regression", module, str(target)]
    env = {"HOME": str(target.parent), "TMPDIR": str(target.parent), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    # A zero exit by itself (including an early os._exit(0)) proves nothing.
    # The worker redirects stdout/stderr before importing even the application.
    with tempfile.TemporaryFile(dir=target.parent) as proof:
        subprocess.run(command, cwd=_WORK, env=env, shell=False, close_fds=True, start_new_session=True,
                       check=True, timeout=_REGRESSION_TIMEOUT, stdin=subprocess.DEVNULL,
                       stdout=proof, stderr=subprocess.DEVNULL)
        proof.seek(0)
        _require(proof.read(65) == digest.encode("ascii"))
    return digest


def _regression_worker(module, target):
    """Load only the separately mounted TestCase. Never discover project tests here."""
    _require(_container() and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", module))
    _require(target.parent.parent == _TMP and target.name == "packages"
             and stat.S_ISDIR(target.parent.lstat().st_mode) and stat.S_ISDIR(target.lstat().st_mode))
    digest = _regression_digest()
    sys.argv = [str(_REGRESSION)]
    sys.path.extend((str(target), str(_WORK)))
    expected = _WORK / (module + ".py")
    _regular_size(expected, 16 * _MIB)
    _require(module not in sys.modules)
    project = importlib.util.find_spec(module)
    _require(project and project.origin == str(expected))
    spec = importlib.util.spec_from_file_location("_depreach_regression", _REGRESSION)
    _require(spec and spec.loader)
    example = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = example
    spec.loader.exec_module(example)
    cases = [item for item in vars(example).values() if isinstance(item, type)
             and item.__module__ == spec.name and issubclass(item, unittest.TestCase)]
    _require(len(cases) == 1)
    loader = unittest.TestLoader()
    _require(len(loader.getTestCaseNames(cases[0])) == 1)
    suite = loader.loadTestsFromTestCase(cases[0])
    _require(not loader.errors and len(_run_unit(suite)) == 1)
    _require(getattr(sys.modules.get(module), "__file__", None) == str(expected))
    return digest.encode("ascii")


class _PytestResults:
    def __init__(self):
        self.collected = []
        self.phases = {}
        self.failed = False

    def pytest_itemcollected(self, item):
        self.collected.append(item.nodeid)

    def pytest_collectreport(self, report):
        if report.outcome != "passed":
            self.failed = True

    def pytest_deselected(self, items):
        if items:
            self.failed = True

    def pytest_runtest_logreport(self, report):
        if report.outcome != "passed" or hasattr(report, "wasxfail"):
            self.failed = True
        self.phases.setdefault(report.nodeid, []).append(report.when)

    def passed(self):
        _require(not self.failed and self.collected and len(self.collected) == len(self.phases)
                 and set(self.collected) == self.phases.keys()
                 and all(v == ["setup", "call", "teardown"] for v in self.phases.values()))
        return self.collected


def _pytest(start, private, target, source=None):
    # Resolve the runner before adding project imports. Ignore project addopts
    # and third-party plugin discovery. Authored conftest fixtures still apply.
    import pytest
    _require(Path(pytest.__file__).resolve().is_relative_to(target))
    config = private / "pytest.ini"
    config.write_text("[pytest]\n", encoding="ascii")
    sys.path.append(str(_WORK))
    if source is not None:
        sys.path.append(str(source))
    outcome = _PytestResults()
    code = pytest.main(["-c", str(config), f"--rootdir={_WORK}", f"--confcutdir={_WORK}",
                        "--import-mode=importlib", "-p", "no:cacheprovider", "--capture=no", str(start)],
                       plugins=[outcome])
    _require(code == 0)
    return outcome.passed()


def _check(profile, module=None):
    _require(profile in ("pytest", "unittest"))
    pins = _verified_pins()
    _require(profile != "pytest" or "pytest" in pins)
    with tempfile.TemporaryDirectory(dir=_TMP) as directory:
        private = Path(directory)
        target = _install(private, pins)
        source = pytest_source(_WORK, pins, target=target)
        _require(source is None or profile == "pytest" and module is None)
        regression = _regression(target, module) if module is not None else None
        os.environ.clear()
        os.environ.update(HOME=directory, TMPDIR=directory, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
        # -S plus direct path insertion avoids site initialization and .pth execution.
        sys.path.append(str(target))
        sys.argv = [sys.argv[0]]
        start = _WORK / "tests" if (_WORK / "tests").is_dir() else _WORK
        if profile == "pytest":
            ids = _pytest(start, private, target, source)
        else:
            sys.path.append(str(_WORK))
            ids = _unittest(start)
        _require(0 < len(ids) <= 1_000_000 and all(isinstance(item, str) and item for item in ids)
                 and len(set(ids)) == len(ids))
        raw = json.dumps(sorted(ids), ensure_ascii=True, separators=(",", ":")).encode("ascii")
        result = {"tests": len(ids), "suite_sha256": hashlib.sha256(raw).hexdigest()}
        if regression is not None:
            result["regression_sha256"] = regression
        return result


def _container():
    return (sys.platform == "linux" and sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 11)
            and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize
            and os.geteuid() != 0 and Path(__file__) == Path("/checker/run.py") and Path.cwd() == _WORK
            and Path(sys.executable).samefile(_PYTHON))


def main():
    worker = len(sys.argv) == 4 and sys.argv[1] == "--regression"
    if (len(sys.argv) not in (2, 3) and not worker) or not _container():
        return 1
    # Redirect descriptors, not just Python streams. Keep them muted through
    # interpreter shutdown, including test atexit handlers and child processes.
    output = os.dup(1)
    try:
        with open(os.devnull, "wb") as silent:
            os.dup2(silent.fileno(), 1)
            os.dup2(silent.fileno(), 2)
        if worker:
            payload = _regression_worker(sys.argv[2], Path(sys.argv[3]))
        else:
            result = _check(*sys.argv[1:])
            payload = json.dumps(result, separators=(",", ":")).encode("ascii") + b"\n"
        _require(os.write(output, payload) == len(payload))
        return 0
    except BaseException:
        # A suite can call sys.exit(0) before reporting any successful test.
        return 1
    finally:
        os.close(output)


if __name__ == "__main__":
    raise SystemExit(main())
