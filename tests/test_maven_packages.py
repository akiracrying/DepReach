"""Use only synthetic local POMs and inert, manifest-only JARs."""
import hashlib
import json
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from scripts import maven_packages as packages
from tests.maven_example import GROUP, build


_GAV = GROUP, "leaf", "1.0.1"


@pytest.fixture
def sample(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A Maven lookup must not open a JAR as an archive, run commands or contact a service")

    project, repo, manifest, _ = build(tmp_path)
    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request", "zipfile.ZipFile.__init__"):
        monkeypatch.setattr(operation, forbidden)
    base = repo.joinpath(*GROUP.split("."), "leaf", "1.0.1")
    return SimpleNamespace(repo=repo, manifest=manifest, outside=(project, tmp_path / "output"),
                           pom=base / "leaf-1.0.1.pom", jar=base / "leaf-1.0.1.jar")


def _feed(sample):
    return packages.Feed(sample.repo, sample.manifest, outside=sample.outside)


def test_snapshot_verifies_only_requested_pairs_and_preserves_input(sample):
    raw = sample.manifest.read_bytes()
    before = {path: path.read_bytes() for path in sample.repo.rglob("*") if path.is_file()}
    feed = _feed(sample)
    assert feed.info == {"mode": "snapshot", "sha256": hashlib.sha256(raw).hexdigest(), "records": 3}
    assert feed.lookup(*_GAV) == before[sample.pom]
    assert b"<artifactId>leaf</artifactId>" in feed.lookup(GROUP, "bridge", "1.0.0")
    assert feed.lookup(GROUP, "leaf", "1.0.0") != before[sample.pom]
    assert before == {path: path.read_bytes() for path in sample.repo.rglob("*") if path.is_file()}
    assert sample.manifest.read_bytes() == raw


@pytest.mark.parametrize("field,value", [
    ("groupId", "org..demo"), ("groupId", "org.con.demo"), ("artifactId", "Leaf"), ("artifactId", "lpt1.jar"),
    ("artifactId", "../outside"), ("version", "1.01.0"), ("version", "1.0.1-SNAPSHOT"), ("version", 1),
    ("pom_sha256", "a" * 63), ("jar_sha256", "A" * 64), ("jar_sha256", None), ("path", "private-file"),
])
def test_invalid_record_disqualifies_entire_manifest(sample, field, value):
    rows = json.loads(sample.manifest.read_bytes())
    rows[0][field] = value
    sample.manifest.write_bytes(json.dumps(rows).encode())
    with pytest.raises(ValueError, match="^maven_invalid_manifest$"):
        _feed(sample)


@pytest.mark.parametrize("case", ["empty", "object", "duplicate_key", "duplicate_gav", "missing", "number",
                                  "invalid_utf8", "size", "count"])
def test_manifest_shape_and_bounds(sample, case):
    raw = sample.manifest.read_bytes()
    rows = json.loads(raw)
    if case == "missing":
        rows[0].pop("pom_sha256")
    variants = {
        "empty": b"[]", "object": json.dumps({"packages": rows}).encode(),
        "duplicate_key": raw.replace(b'"artifactId":', b'"artifactId":"bridge","artifactId":', 1),
        "duplicate_gav": json.dumps(rows * 2).encode(), "missing": json.dumps(rows).encode(),
        "number": b"[NaN]", "invalid_utf8": b"\xff", "size": raw.ljust(1024 * 1024 + 1),
        "count": json.dumps([{**rows[0], "version": f"1.0.{i}"} for i in range(1025)]).encode(),
    }
    sample.manifest.write_bytes(variants[case])
    with pytest.raises(ValueError, match="^maven_invalid_manifest$"):
        _feed(sample)


def test_identifier_limits_and_portable_names():
    assert packages.valid_group("org.example") and packages.valid_artifact("demo-codec.core_1")
    assert packages.valid_version("0.12.999999999")
    assert not packages.valid_group("a" * 64) and not packages.valid_group("a." * 16 + "b")
    assert not packages.valid_artifact("a" * 128)
    for invalid in ("", "a.", "a..b", "demo~1", "a:b", "a\\b", "aux", "com0", "é", "a\n", True, None):
        assert not packages.valid_group(invalid) and not packages.valid_artifact(invalid)
    for invalid in ("1", "1.0", "v1.0.0", "1.2.3.4", "1.0.0-rc", "00.1.1", "1.1.1000000000", "1.0.١", None):
        assert not packages.valid_version(invalid)


def test_invalid_or_unlisted_gav_never_opens_a_file(sample, monkeypatch):
    feed = _feed(sample)
    monkeypatch.setattr(packages, "_read", lambda *_: pytest.fail("Unexpected file read"))
    with pytest.raises(ValueError, match="^maven_invalid_identity$"):
        feed.lookup(GROUP, "private-file/../leaf", "1.0.1")
    with pytest.raises(ValueError, match="^maven_package_missing$"):
        feed.lookup(GROUP, "leaf", "1.0.2")


@pytest.mark.parametrize("suffix", ["pom", "jar"])
def test_missing_or_damaged_file_stops_lookup(sample, suffix):
    path = getattr(sample, suffix)
    path.write_bytes(path.read_bytes() + b"private-data")
    feed = _feed(sample)
    with pytest.raises(ValueError, match=f"^maven_{suffix}_hash_mismatch$"):
        feed.lookup(*_GAV)
    path.unlink()
    with pytest.raises(ValueError, match="^maven_package_missing$"):
        _feed(sample).lookup(*_GAV)


def test_rehashed_non_jar_is_not_a_package(sample):
    sample.jar.write_bytes(b"not an archive")
    rows = json.loads(sample.manifest.read_bytes())
    rows[-1]["jar_sha256"] = hashlib.sha256(sample.jar.read_bytes()).hexdigest()
    sample.manifest.write_bytes(json.dumps(rows).encode())
    with pytest.raises(ValueError, match="^maven_invalid_jar$"):
        _feed(sample).lookup(*_GAV)


@pytest.mark.parametrize("field", ["_MAX_POM", "_MAX_JAR", "_MAX_TOTAL", "_MAX_PACKAGES"])
def test_budgets_are_charged_once_per_coordinate_before_reading(sample, monkeypatch, field):
    size = sample.pom.stat().st_size + sample.jar.stat().st_size
    monkeypatch.setattr(packages, field, size if field == "_MAX_TOTAL" else 1)
    feed = _feed(sample)
    if field in ("_MAX_TOTAL", "_MAX_PACKAGES"):
        assert feed.lookup(*_GAV) == feed.lookup(*_GAV)
    monkeypatch.setattr(packages, "_read", lambda *_: pytest.fail("Read past the budget"))
    with pytest.raises(ValueError, match="^maven_package_limit$"):
        feed.lookup(GROUP, "leaf", "1.0.0")


def test_missing_package_counts_towards_distinct_lookup_limit(sample, monkeypatch):
    monkeypatch.setattr(packages, "_MAX_PACKAGES", 1)
    sample.jar.unlink()
    feed = _feed(sample)
    for _ in range(2):
        with pytest.raises(ValueError, match="^maven_package_missing$"):
            feed.lookup(*_GAV)
    with pytest.raises(ValueError, match="^maven_package_limit$"):
        feed.lookup(GROUP, "bridge", "1.0.0")


@pytest.mark.parametrize("location", ["manifest_in_repo", "repo_in_source", "output_in_repo", "manifest_in_source"])
def test_locations_must_be_disjoint(sample, location):
    if location == "manifest_in_repo":
        sample.manifest = sample.manifest.rename(sample.repo / "private.json")
    elif location == "repo_in_source":
        sample.outside = (sample.repo.parent,)
    elif location == "output_in_repo":
        sample.outside = (sample.repo / "output",)
    else:
        sample.manifest = sample.manifest.rename(sample.outside[0] / "private.json")
    with pytest.raises(ValueError, match="^maven_unsafe_repository$"):
        _feed(sample)


@pytest.mark.parametrize("target", ["manifest", "pom", "jar", "ancestor", "special"])
def test_links_and_special_files_fail_before_open_on_every_platform(sample, target, monkeypatch):
    path = sample.jar.parent if target == "ancestor" else sample.pom if target == "special" else getattr(sample, target)
    original = Path.lstat

    def lstat(item):
        if item == path:
            mode = {"ancestor": stat.S_IFLNK, "special": stat.S_IFIFO}.get(target, stat.S_IFREG)
            return SimpleNamespace(st_mode=mode, st_nlink=2)
        return original(item)

    monkeypatch.setattr(Path, "lstat", lstat)
    with pytest.raises(ValueError, match="^maven_unsafe_repository$"):
        _feed(sample).lookup(*_GAV)


@pytest.mark.parametrize("target", ["manifest", "pom", "jar"])
@pytest.mark.parametrize("cached", [False, True])
def test_drift_during_read_or_before_cache_reuse(sample, monkeypatch, target, cached):
    read = packages._read
    changed = getattr(sample, target)

    def read_then_change(path, expected):
        data = read(path, expected)
        if path == changed:
            changed.write_bytes(data + b" ")
        return data

    if cached:
        feed = _feed(sample)
        feed.lookup(*_GAV)
        changed.write_bytes(changed.read_bytes() + b" ")
    else:
        monkeypatch.setattr(packages, "_read", read_then_change)
    with pytest.raises(ValueError, match="^maven_repository_changed$"):
        (feed if cached else _feed(sample)).lookup(*_GAV)
