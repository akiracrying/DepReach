"""Compare Alpine order, advisory boundaries and dependency constraints with apk-tools."""
from hashlib import sha256
from itertools import product
import os
from pathlib import Path
import subprocess
import sys

import pytest

from scripts import osv
from scripts.alpine_version import key
from tests.apk_fixtures import FIX, PURL, VERSION, prepare
from tests.test_ci import read, write


_IMAGE = "alpine@sha256:0f49f331d9212aff11b932863be4eb01cdf962969aa86dab7d1ee21ac6f5f52b"
pytestmark = pytest.mark.skipif(
    not {"DEPREACH_APK_DOCKER", "DEPREACH_APK_IMAGE"}.intersection(os.environ),
    reason="requires explicitly provisioned Docker and the pinned Alpine image",
)


_BOUNDS = ("1.2.3_pre1", "1.2.3_rc1", "1.2.3_rc1-r1", VERSION, "1.2.3_rc1-r02", "1.2.3_rc2-r0", FIX)
_GROUPS = {
    "initial": ("1", "01", "001", "10", "9", "10.1", "10.01"),
    "dotted": ("1.0", "1.00", "1.001", "1.010", "1.09", "1.9", "1.10"),
    "letter": ("1.0a", "1.0z", "1.0", "1.0.0", "1.0a_rc", "1.0a-r1", "1.0a_p"),
    "prerelease": ("2_alpha", "2_beta", "2_pre", "2_rc", "2", "2-r0", "2~f"),
    "postrelease": ("2", "2_cvs", "2_svn", "2_git", "2_hg", "2_p", "2a"),
    "compound": ("2_rc1", "2_rc1_p", "2_rc1_pre", "2_rc1_rc1", "2_rc1_p0", "2_rc1~f", "2_rc1-r1"),
    "suffix-number": ("3_p", "3_p0", "3_p00", "3_p01", "3_p2", "3_p10", "3_p_p"),
    "hash": ("4", "4~abc", "4~abcd", "4~1", "4~01", "4~abc-r1", "4-r2"),
    "revision": ("5", "5-r0", "5-r1", "5-r01", "5-r9", "5-r10", "5-r100"),
    "precedence": ("7_rc1", "7", "7-r0", "7~1", "7_p", "7a", "7.0"),
    "large": tuple("8." + n for n in ("1", "99", "100", "9" * 17, "1" + "0" * 17, "9" * 18, "0" * 18)),
    "installed": _BOUNDS,
}
_BAD = {
    "digits": ("v1.0", "1..0", "1.", "1a1"),
    "suffix": ("1_", "1_unknown", "1~", "1~gg"),
    "revision": ("1-r", "1-r-1", "1-r1-r2", "1-r1_p1"),
}

# Feed only authored version strings. No project, package archive or database enters Docker.
_COMPARE = r"""
while read -r left right; do
    if [ -n "$right" ]; then
        /sbin/apk version -t "$left" "$right" </dev/null
    elif /sbin/apk version -c "$left" </dev/null >/dev/null; then
        echo valid
    else
        echo invalid
    fi
done
"""


@pytest.fixture(scope="module")
def oracle(tmp_path_factory):
    assert sys.platform == "linux" and os.environ.get("DEPREACH_APK_IMAGE") == _IMAGE
    docker = Path(os.environ["DEPREACH_APK_DOCKER"])
    assert docker.is_absolute() and docker.is_file()
    versions = sorted({value for group in _GROUPS.values() for value in group})
    invalid = sorted({value for group in _BAD.values() for value in group})
    pairs = [pair for group in _GROUPS.values() for pair in product(group, repeat=2)]
    queries = versions + invalid + [f"{left} {right}" for left, right in pairs]
    client = tmp_path_factory.mktemp("apk-client")
    command = [
        docker, "run", "--rm", "-i", "--platform", "linux/amd64", "--pull=never",
        "--network", "none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--user", "65534:65534", "--pids-limit", "32", "--cpus", "1", "--memory", "128m",
        "--entrypoint", "/bin/sh", _IMAGE, "-eu", "-c", _COMPARE,
    ]
    result = subprocess.run(
        command, cwd=client, env={"HOME": str(client), "DOCKER_CONFIG": str(client)},
        input="\n".join(queries) + "\n", capture_output=True, encoding="utf-8", timeout=45,
    )
    assert result.returncode == 0, result.stderr[:2048]
    lines = result.stdout.splitlines()
    assert len(lines) == len(queries), (len(lines), lines[:5], result.stderr[:2048])
    syntax = dict(zip(versions + invalid, lines[:len(versions) + len(invalid)], strict=True))
    assert all(syntax[v] == "valid" for v in versions), [v for v in versions if syntax[v] != "valid"]
    relations = lines[len(syntax):]
    assert set(relations) == {"<", "=", ">"}
    return syntax, dict(zip(pairs, relations, strict=True))


@pytest.mark.parametrize("group", _GROUPS)
def test_order_and_osv_bounds(oracle, group):
    _, relations = oracle
    for left, right in product(_GROUPS[group], repeat=2):
        native = relations[left, right]
        a, b = key(left), key(right)
        assert ("<" if a < b else ">" if a > b else "=") == native, (left, right)
        for event, hit in (("fixed", native == "<"), ("last_affected", native != ">")):
            interval = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {event: right}]}
            fixes = [right] if event == "fixed" and hit else []
            assert osv._range(interval, "Alpine:v3.24", left) == (hit, fixes), (left, event, right)


@pytest.mark.parametrize("group", _BAD)
def test_invalid_versions(oracle, group):
    syntax, _ = oracle
    for version in _BAD[group]:
        assert syntax[version] == "invalid", version
        with pytest.raises(ValueError):
            key(version)


@pytest.mark.parametrize("operator", ["<", "<=", "=", ">=", ">"])
def test_direct_requirements_use_apk_version_order(tmp_path, oracle, operator):
    from scripts import apk_build

    _, relations = oracle
    prepare(tmp_path)
    path = tmp_path / "inventory" / "apk-installed"
    original = path.read_bytes()
    receipt = tmp_path / "approval.json"
    approval = read(receipt)
    for bound in _BOUNDS:
        raw = original.replace(f"D:codec-libs>={VERSION}".encode(), f"D:codec-libs{operator}{bound}".encode())
        path.write_bytes(raw)
        write(receipt, dict(approval, installed_sha256=sha256(raw).hexdigest()))
        bom, inventory, paths, _ = apk_build.Selection(path, receipt, tmp_path / "out").scan()
        fits = relations[VERSION, bound] in operator
        counts = inventory["apk_counts"]
        assert counts["edges"] == 1 + fits and counts["missing"] == int(not fits), (operator, bound)
        leaf, = [item for item in bom["components"] if item["purl"] == PURL]
        chain = paths.path(leaf["bom-ref"])
        assert chain["status"] == ("resolved" if fits else "unknown")
        assert len(chain["steps"]) == (3 if fits else 0)
