"""Use trusted Debian tools with an isolated database of synthetic status records."""
from hashlib import sha256
from itertools import product
import os
from pathlib import Path
import subprocess

import pytest

from scripts import osv
from scripts.debian_version import key
from tests.deb_fixtures import BINARY, VERSION, prepare
from tests.test_ci import read, write


_DPKG = Path(os.environ.get("DEPREACH_DPKG_BINARY", ""))
_QUERY = Path(os.environ.get("DEPREACH_DPKG_QUERY_BINARY", ""))
pytestmark = pytest.mark.skipif(
    not (_DPKG.is_absolute() and _QUERY.is_absolute()),
    reason="requires explicitly provisioned dpkg and dpkg-query",
)


@pytest.fixture
def admin(tmp_path):
    directory = tmp_path / "admin"
    directory.mkdir()
    (directory / "updates").mkdir()
    (directory / "status").touch()
    return directory


def _run(admin, tool, *args, check=True):
    env = {"HOME": str(admin.parent), "TMPDIR": str(admin.parent), "PATH": "/usr/bin:/bin",
           "LC_ALL": "C", "DPKG_ADMINDIR": str(admin)}
    return subprocess.run(
        [tool, f"--admindir={admin}", *args], env=env, cwd=admin.parent,
        stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8", timeout=5, check=check,
    )


@pytest.mark.parametrize("versions", [
    ("1", "0:1", "0001:1", "1:1", "2:0", "999:0.1"),
    ("1", "1-0", "1-00", "1-01", "1-1", "1-10"),
    ("1.0~~", "1.0~", "1.0~rc1", "1.0~rc10", "1.0", "1.0+git"),
    ("1a", "1a0", "1a00", "1a~", "1a0~", "1a0b"),
    ("1A", "1a", "1Z", "1+", "1.", "1+0"),
    ("1-1-2", "1-1-10", "1-1", "1-10-2", "1+1-1", "1.1-1"),
    tuple(f"1:2.0-1+deb13u{n}" for n in ("1", "01", "2", "3", "9", "10")),
    tuple("1." + n for n in ("9", "10", "010", "9" * 100, "1" + "0" * 100, "0" * 200 + "9")),
    ("2.0-~", "2.0-0~", "2.0", "2.0-0a", "2.0-a", "2.0-+"),
    (VERSION, BINARY, BINARY + "0", VERSION + "+b01", "1:1.2.3-1", "1:1.2.3~rc1-2"),
], ids=["epoch", "revision", "prerelease", "zero", "ascii", "last-hyphen", "security-update",
        "numeric-runs", "revision-tilde", "binary-rebuild"])
def test_order_and_osv_boundaries(admin, versions):
    for version in versions:
        _run(admin, _DPKG, "--validate-version", version)
    for left, right in product(versions, repeat=2):
        a, b = key(left), key(right)
        relation = "lt" if a < b else "gt" if a > b else "eq"
        _run(admin, _DPKG, "--compare-versions", left, relation, right)
        for event, hit in (("fixed", a < b), ("last_affected", a <= b)):
            interval = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {event: right}]}
            fixes = [right] if event == "fixed" and hit else []
            assert osv._range(interval, "Debian:13", left) == (hit, fixes), (left, event, right)


def _scan(tmp_path):
    from scripts import dpkg_build

    selection = dpkg_build.Selection(tmp_path / "inventory" / "dpkg-status",
                                     tmp_path / "approval.json", tmp_path / "out")
    bom, inventory, _, _ = selection.scan()
    rows = []
    for item in bom["components"]:
        details = dpkg_build.details(item)
        source = dpkg_build.package(item)
        rows.append((details["binary"], details["architecture"], details["version"],
                     source.name, source.version))
    return sorted(rows), inventory["dpkg_counts"]


@pytest.mark.parametrize("case", ["transitive", "multiarch", "held", "excluded", "missing"])
def test_installed_source_selection(tmp_path, admin, case):
    prepare(tmp_path, case)
    (admin / "status").write_bytes((tmp_path / "inventory" / "dpkg-status").read_bytes())
    fields = ("Package", "Architecture", "Version", "source:Package", "source:Version",
              "binary:Package", "db:Status-Status", "db:Status-Eflag", "db:Status-Want")
    template = "\\t".join("${" + field + "}" for field in fields) + "\\n"
    result = _run(admin, _QUERY, "-W", f"--showformat={template}")
    records = result.stdout.splitlines()
    installed = []
    for line in records:
        package, arch, version, source, release, binary, status, error, want = line.split("\t")
        if status != "installed" or error != "ok":
            assert (package, status) == ("private-app", "config-files")
            continue
        if package == "libcodec1":
            assert binary == f"libcodec1:{arch}"
            assert want == ("hold" if case == "held" else "install")
        installed.append((package, arch, version, source, release))

    selected, counts = _scan(tmp_path)
    assert counts["records"] == len(records) == len(installed) + 1
    assert counts["installed"] == len(installed)
    assert counts["approved"] == len(selected)
    assert selected == sorted(row for row in installed if row[0] != "private-parent")
    assert ("libcodec1", "amd64", BINARY, "codec", VERSION) in selected
    if case == "multiarch":
        assert ("libcodec1", "i386", BINARY, "codec", VERSION) in selected
        assert ("codec-data", "all", VERSION, "codec", VERSION) in selected
    if case == "missing":
        assert counts["missing"] == 1


@pytest.mark.parametrize("symbol,operator", [("<<", "lt"), ("<=", "le"), ("=", "eq"),
                                             (">=", "ge"), (">>", "gt")])
def test_depends_uses_installed_binary_version(tmp_path, admin, symbol, operator):
    prepare(tmp_path)
    path = tmp_path / "inventory" / "dpkg-status"
    original = path.read_bytes()
    receipt = tmp_path / "approval.json"
    approval = read(receipt)
    for bound in (VERSION, VERSION + "+b01", VERSION + "+b2"):
        raw = original.replace(f"(>= {BINARY})".encode(), f"({symbol} {bound})".encode())
        path.write_bytes(raw)
        write(receipt, dict(approval, status_sha256=sha256(raw).hexdigest()))
        result = _run(admin, _DPKG, "--compare-versions", BINARY, operator, bound, check=False)
        assert result.returncode in (0, 1), result.stderr
        _, counts = _scan(tmp_path)
        fits = result.returncode == 0
        assert counts["edges"] == 1 + fits and counts["missing"] == int(not fits), (symbol, bound)
