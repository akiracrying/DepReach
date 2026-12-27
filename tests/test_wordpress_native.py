"""Use PHP version_compare on synthetic dotted releases without loading any WordPress code."""
from itertools import product
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts.osv import OsvIndex
from scripts.wordpress_version import key, package
from tests.test_osv import interval, record


_PHP = Path(os.environ.get("DEPREACH_PHP_SMOKE_BINARY", ""))
pytestmark = pytest.mark.skipif(not _PHP.is_absolute(), reason="requires an explicitly provisioned PHP CLI")
_VERSIONS = (
    "0", "0.0", "0.0.0", "0.1", "0.999999999", "1", "1.0", "1.0.0", "1.0.0.0", "1.0.1",
    "1.2", "1.9", "1.10", "1.10.0", "1.11", "2", "2.0", "2.0.0", "2.0.0.0.0.0.0",
    "2.0.0.0.0.0.0.0", "2.0.0.0.0.0.0.1", "2.0.0.0.0.0.0.9", "2.0.0.0.0.0.0.10",
    "2.0.0.0.0.0.1", "10", "100000000", "999999999", "999999999.999999999",
)
_COMPARE = """
$versions = json_decode(stream_get_contents(STDIN), true, 4, JSON_THROW_ON_ERROR);
$order = [];
foreach ($versions as $left) {
    foreach ($versions as $right) {
        $order[] = version_compare($left, $right);
    }
}
echo json_encode($order, JSON_THROW_ON_ERROR);
"""


@pytest.fixture(scope="module")
def order(tmp_path_factory):
    assert _PHP.is_file()
    directory = tmp_path_factory.mktemp("php-versions")
    env = {"LANG": "C", "HOME": str(directory), "PATH": str(_PHP.parent),
           **{k: os.environ[k] for k in ("SystemRoot", "SystemDrive") if k in os.environ}}
    run = subprocess.run(
        [_PHP, "-n", "-d", "allow_url_fopen=0", "-d", "open_basedir=.", "-r", _COMPARE],
        cwd=directory, env=env, input=json.dumps(_VERSIONS).encode(), capture_output=True, timeout=15, check=True,
    )
    relations = json.loads(run.stdout)
    assert set(relations) == {-1, 0, 1}
    return dict(zip(product(_VERSIONS, repeat=2), relations, strict=True))


def test_numeric_release_order_matches_php(order):
    for (left, right), native in order.items():
        a, b = key(left), key(right)
        assert (a > b) - (a < b) == native, (left, right)


@pytest.mark.parametrize("kind", ["plugin", "theme"])
@pytest.mark.parametrize("start,event,end", [
    ("1.0.0", None, None),
    ("1.0", "fixed", "1.0.0"),
    ("1.9", "last_affected", "1.10"),
    ("1.9", "limit", "1.10"),
    ("0", "fixed", "0.0"),
    ("2.0.0.0.0.0.0.0", "fixed", "2.0.0.0.0.0.0.10"),
])
def test_php_release_boundaries(order, kind, start, event, end):
    events = [("introduced", start)]
    if event:
        events.append((event, end))
    index = OsvIndex([record(name="viewer", ecosystem="WordPress:" + kind.title(), ranges=[interval(*events)])])
    for version in _VERSIONS:
        affected = start == "0" or order[version, start] >= 0
        if event == "last_affected":
            affected &= order[version, end] <= 0
        elif end:
            affected &= order[version, end] < 0
        fixes = [end] if event == "fixed" else []
        rows, gaps = index.lookup(package(kind, "viewer", version).to_string())
        assert not gaps
        assert [row["osv_fix_versions"] for row in rows] == ([fixes] if affected else []), version


@pytest.mark.parametrize("kind", ["plugin", "theme"])
def test_disjoint_intervals_only_suggest_the_matching_fix(order, kind):
    bounds = interval(("introduced", "1.10"), ("fixed", "2"), ("introduced", "100000000"), ("fixed", "999999999"))
    index = OsvIndex([record(name="viewer", ecosystem="WordPress:" + kind.title(), ranges=[bounds])])
    for version in _VERSIONS:
        expected = []
        if order[version, "1.10"] >= 0 and order[version, "2"] < 0:
            expected = [["2"]]
        elif order[version, "100000000"] >= 0 and order[version, "999999999"] < 0:
            expected = [["999999999"]]
        rows, gaps = index.lookup(package(kind, "viewer", version).to_string())
        assert not gaps
        assert [row["osv_fix_versions"] for row in rows] == expected, version


@pytest.mark.parametrize("kind", ["plugin", "theme"])
def test_exact_release_respects_kind_and_trailing_segments(order, kind):
    other = "theme" if kind == "plugin" else "plugin"
    index = OsvIndex([record(name="viewer", ecosystem="WordPress:" + kind.title(), versions=["1.0"])])
    for version in _VERSIONS:
        rows, gaps = index.lookup(package(kind, "viewer", version).to_string())
        assert not gaps and bool(rows) == (order[version, "1.0"] == 0), version
        assert index.lookup(package(other, "viewer", version).to_string()) == ([], [])
