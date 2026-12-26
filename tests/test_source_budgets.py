"""Synthetic archives only. No actual registry calls or package scripts."""
import hashlib
import io
import json
from pathlib import Path
import stat
import tarfile
import threading
from types import SimpleNamespace
import zipfile

import pytest

from scripts import npm_sources as sources
from scripts.source_store import extract_archive
from tests.test_npm_sources import archive, instance, inventory, network


@pytest.fixture(autouse=True)
def forbid_external(monkeypatch):
    def fail(*args, **kwargs):
        pytest.fail("Unexpected package execution or network call")
    monkeypatch.setattr("subprocess.Popen", fail)
    monkeypatch.setattr("requests.get", fail)
    monkeypatch.setattr("requests.Session.request", fail)
    monkeypatch.setattr("socket.socket.connect", fail)


def cache_file(root, item):
    key = hashlib.sha256(json.dumps([item[k] for k in ("purl", "resolved", "integrity")]).encode()).hexdigest()
    return root / "cache" / (key + ".tgz")


def cached(root, raw, name="demo"):
    item = instance(raw, "node_modules/" + name, name)
    path = cache_file(root, item)
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(raw)
    return item, path


def prepare(root, *items, offline=True, bind=True, jobs=1, output="out"):
    return sources.prepare_npm_sources(inventory(root, list(items)), root / output, archive_cache=root / "cache",
                                       offline=offline, bind_sources=bind, jobs=jobs)


def sizes(raw):
    with tarfile.open(fileobj=io.BytesIO(raw)) as bundle:
        members = bundle.getmembers()
        return {"compressed_bytes": len(raw), "extracted_bytes": sum(m.size for m in members),
                "members": len(members)}


def snapshot(root):
    return {path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in (root / "cache").iterdir()}


def test_default_limits_and_duplicate_instances_charge_once(tmp_path, monkeypatch):
    assert sources.MAX_BOUND_ARCHIVE_BYTES == 256 * 1024 * 1024
    assert sources.MAX_BOUND_EXTRACTED_BYTES == 512 * 1024 * 1024
    assert sources.MAX_BOUND_MEMBERS == 100_000
    raw = archive(extra={"package/assets/fixture.txt": b"demo"})
    first, _ = cached(tmp_path, raw)
    before = snapshot(tmp_path)
    usage = sizes(raw)
    monkeypatch.setattr(sources, "MAX_BOUND_ARCHIVE_BYTES", usage["compressed_bytes"])
    monkeypatch.setattr(sources, "MAX_BOUND_EXTRACTED_BYTES", usage["extracted_bytes"])
    monkeypatch.setattr(sources, "MAX_BOUND_MEMBERS", usage["members"])
    second = instance(raw, "node_modules/wrapper/node_modules/demo")
    report = prepare(tmp_path, first, second, jobs=8)
    assert report["complete"] is True
    assert report["metrics"]["bound_source_usage"] == usage
    assert report["metrics"]["artifacts"] == report["metrics"]["archive_cache_hits"] == 1
    a, b = report["sources"]
    assert a["location"] != b["location"] and a["source"] == b["source"]
    assert a["capture_sha256"] == b["capture_sha256"]
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize(("field", "metric", "reason"), [
    ("MAX_BOUND_ARCHIVE_BYTES", "compressed_bytes", "npm_aggregate_archive_limit"),
    ("MAX_BOUND_EXTRACTED_BYTES", "extracted_bytes", "npm_aggregate_extracted_limit"),
    ("MAX_BOUND_MEMBERS", "members", "npm_aggregate_member_limit"),
])
def test_combined_budget_stops_second_archive_and_cleans_partial_output(tmp_path, monkeypatch, field, metric, reason):
    left, right = archive(name="left"), archive(name="right")
    a, _ = cached(tmp_path, left, "left")
    b, _ = cached(tmp_path, right, "right")
    before = snapshot(tmp_path)
    limit = sizes(left)[metric] + sizes(right)[metric] - 1
    monkeypatch.setattr(sources, field, limit)
    report = prepare(tmp_path, a, b)
    assert not report["complete"]
    assert [issue["reason"] for issue in report["issues"]] == [reason]
    assert report["metrics"]["bound_source_usage"][metric] <= limit
    assert [item["location"] for item in report["sources"]] == [a["location"]]
    assert [path.name for path in (tmp_path / "out").iterdir()] == [report["sources"][0]["artifact_key"]]
    assert snapshot(tmp_path) == before


def test_worker_reservations_compete_for_one_compressed_budget(tmp_path, monkeypatch):
    left, right = archive("left"), archive("right")
    a, _ = cached(tmp_path, left, "left")
    b, _ = cached(tmp_path, right, "right")
    monkeypatch.setattr(sources, "MAX_BOUND_ARCHIVE_BYTES", max(len(left), len(right)))
    gate = threading.Barrier(2)
    original = sources._SourceBudget.archive

    def simultaneous(budget, size):
        gate.wait(timeout=10)
        original(budget, size)

    monkeypatch.setattr(sources._SourceBudget, "archive", simultaneous)
    report = prepare(tmp_path, a, b, jobs=2)
    assert not report["complete"] and len(report["sources"]) == 1
    assert report["issues"][0]["reason"] == "npm_aggregate_archive_limit"
    assert report["metrics"]["bound_source_usage"]["compressed_bytes"] == report["sources"][0]["archive_bytes"]


def test_parallel_member_reservations_are_atomic(tmp_path, monkeypatch):
    a, _ = cached(tmp_path, archive("left"), "left")
    b, _ = cached(tmp_path, archive("right"), "right")
    monkeypatch.setattr(sources, "MAX_BOUND_MEMBERS", 1)
    gate = threading.Barrier(2)
    local = threading.local()
    original = sources._SourceBudget.member

    def simultaneous(budget, size):
        if not getattr(local, "started", False):
            local.started = True
            gate.wait(timeout=10)
        original(budget, size)

    monkeypatch.setattr(sources._SourceBudget, "member", simultaneous)
    report = prepare(tmp_path, a, b, jobs=2)
    assert not report["complete"] and not report["sources"]
    assert [issue["reason"] for issue in report["issues"]] == ["npm_aggregate_member_limit"] * 2
    assert report["metrics"]["bound_source_usage"]["members"] == 1
    assert not list((tmp_path / "out").iterdir())


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE])
def test_materialized_tar_link_counts_target_bytes_before_writing(tmp_path, monkeypatch, kind):
    content = b"throw new Error('never execute');"
    manifest = b'{"name":"demo","version":"1.0.0"}'
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        for path, data in [("package/package.json", manifest), ("package/index.js", content)]:
            info = tarfile.TarInfo(path)
            info.size = len(data)
            bundle.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("package/copy.js")
        link.type = kind
        link.linkname = "index.js" if kind == tarfile.SYMTYPE else "package/index.js"
        bundle.addfile(link)
    raw = buffer.getvalue()
    item, path = cached(tmp_path, raw)
    expected_size = len(manifest) + 2 * len(content)
    assert prepare(tmp_path, item)["metrics"]["bound_source_usage"] == {
        "compressed_bytes": len(raw), "extracted_bytes": expected_size, "members": 3,
    }
    monkeypatch.setattr(sources, "MAX_BOUND_EXTRACTED_BYTES", expected_size - 1)
    report = prepare(tmp_path, item, output="second")
    assert report["issues"][0]["reason"] == "npm_aggregate_extracted_limit" and not report["sources"]
    assert not list((tmp_path / "second").iterdir())
    with pytest.raises(sources.SourceError):
        extract_archive(path, tmp_path / "direct", on_member=sources._SourceBudget().member)
    assert not (tmp_path / "direct/package/copy.js").exists()


@pytest.mark.parametrize("kind", ["zip", "tar"])
def test_counter_sees_directories_empty_files_and_payload(tmp_path, kind):
    path = tmp_path / "input"
    if kind == "zip":
        with zipfile.ZipFile(path, "w") as bundle:
            bundle.writestr("package/", b"")
            bundle.writestr("package/empty", b"")
            bundle.writestr("package/mod.py", b"pass")
    else:
        with tarfile.open(path, "w") as bundle:
            folder = tarfile.TarInfo("package")
            folder.type = tarfile.DIRTYPE
            bundle.addfile(folder)
            bundle.addfile(tarfile.TarInfo("package/empty"))
            member = tarfile.TarInfo("package/mod.py")
            member.size = 4
            bundle.addfile(member, io.BytesIO(b"pass"))
    charged = []
    extract_archive(path, tmp_path / "out", on_member=charged.append)
    assert charged == [0, 0, 4]
    assert (tmp_path / "out/package/mod.py").read_bytes() == b"pass"


def test_forward_links_do_not_eagerly_index_the_unbounded_archive(tmp_path, monkeypatch):
    path = tmp_path / "forward.tar.gz"
    with tarfile.open(path, "w:gz") as bundle:
        link = tarfile.TarInfo("package/copy.js")
        link.type = tarfile.SYMTYPE
        link.linkname = "index.js"
        bundle.addfile(link)
        member = tarfile.TarInfo("package/index.js")
        member.size = 4
        bundle.addfile(member, io.BytesIO(b"data"))
    monkeypatch.setattr(tarfile.TarFile, "getmember", lambda *a: pytest.fail("Unbounded lookup"))
    charged = []
    extract_archive(path, tmp_path / "out", on_member=charged.append)
    assert charged == [4, 4]
    copy = tmp_path / "out/package/copy.js"
    assert copy.read_bytes() == b"data" and not copy.is_symlink()


@pytest.mark.parametrize("kind", ["zip", "tar"])
def test_bound_mode_rejects_duplicate_destination_names(tmp_path, kind):
    path = tmp_path / "input"
    names = ("package/index.js", "package/./index.js")
    if kind == "zip":
        with zipfile.ZipFile(path, "w") as bundle:
            for name in names:
                bundle.writestr(name, b"")
    else:
        with tarfile.open(path, "w") as bundle:
            for name in names:
                bundle.addfile(tarfile.TarInfo(name))
    with pytest.raises(ValueError, match="Duplicate archive member"):
        extract_archive(path, tmp_path / "out", on_member=sources._SourceBudget().member)


@pytest.mark.parametrize("bind", [False, True])
def test_offline_miss_does_not_create_cache_or_fetch(tmp_path, bind):
    report = prepare(tmp_path, instance(archive()), bind=bind)
    assert not report["complete"] and not report["sources"]
    assert report["issues"][0]["reason"] == "npm_archive_cache_miss"
    assert not (tmp_path / "cache").exists() and not list((tmp_path / "out").iterdir())


@pytest.mark.parametrize("bind", [False, True])
def test_offline_bad_integrity_never_returns_a_hit_or_extracts_and_does_not_repair_cache(tmp_path, monkeypatch, bind):
    item, path = cached(tmp_path, archive())
    path.write_bytes(b"corrupt")
    before = snapshot(tmp_path)
    monkeypatch.setattr(sources, "extract_archive", lambda *a, **k: pytest.fail("Unverified archive extracted"))
    with pytest.raises(sources.SourceError) as error:
        sources._archive(item, path.parent, offline=True)
    assert error.value.reason == "npm_archive_integrity_mismatch"
    report = prepare(tmp_path, item, bind=bind)
    assert report["issues"][0]["reason"] == "npm_archive_integrity_mismatch"
    assert not report["sources"] and not report["metrics"]["archive_cache_hits"]
    assert snapshot(tmp_path) == before
    assert not list((tmp_path / "out").iterdir())


def test_offline_private_copy_is_verified_once_and_extraction_never_reopens_cache(tmp_path, monkeypatch):
    raw = archive()
    item, cache = cached(tmp_path, raw)
    before = snapshot(tmp_path)
    _, checked, metadata = sources._archive(item, cache.parent, offline=True)
    assert checked == cache and metadata["archive_sha256"] == hashlib.sha256(raw).hexdigest()
    opened, extract = Path.open, sources.extract_archive
    reads = []

    def checked_open(path, mode="r", *args, **kw):
        if path == cache:
            assert mode == "rb" and not reads
            reads.append(path)
        return opened(path, mode, *args, **kw)

    def private_only(path, *args, **kw):
        assert path != cache and path.is_relative_to(tmp_path / "out") and path.read_bytes() == raw
        return extract(path, *args, **kw)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", checked_open)
        patch.setattr(sources, "extract_archive", private_only)
        report = prepare(tmp_path, item)
    assert report["complete"] and reads == [cache]
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("case", ["symlink", "junction", "hardlink"])
def test_offline_rejects_linked_archives_before_open(tmp_path, monkeypatch, case):
    item, cache = cached(tmp_path, archive())
    original = Path.lstat
    before = snapshot(tmp_path)

    def fake_link(path):
        if path != cache:
            return original(path)
        return SimpleNamespace(st_mode=stat.S_IFLNK if case == "symlink" else stat.S_IFREG,
                               st_nlink=2 if case == "hardlink" else 1,
                               st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT if case == "junction" else 0)

    monkeypatch.setattr(Path, "lstat", fake_link)
    report = prepare(tmp_path, item)
    assert not report["sources"] and report["issues"][0]["reason"] == "npm_archive_cache_linked"
    assert snapshot(tmp_path) == before


def test_offline_never_places_sources_inside_read_only_cache(tmp_path):
    item, _ = cached(tmp_path, archive())
    before = snapshot(tmp_path)
    with pytest.raises(ValueError, match="outside"):
        prepare(tmp_path, item, output="cache/output")
    assert snapshot(tmp_path) == before


def test_offline_linked_cache_directory_is_refused_before_any_output(tmp_path, monkeypatch):
    item, path = cached(tmp_path, archive())
    before = snapshot(tmp_path)
    original = Path.lstat

    def fake_link(candidate):
        return SimpleNamespace(st_mode=stat.S_IFLNK) if candidate == path.parent else original(candidate)

    monkeypatch.setattr(Path, "lstat", fake_link)
    with pytest.raises(ValueError, match="Linked"):
        prepare(tmp_path, item)
    assert not (tmp_path / "out").exists() and snapshot(tmp_path) == before


def test_failed_digest_costs_bytes_even_when_online_repair_is_allowed(tmp_path, monkeypatch):
    raw = archive()
    item, path = cached(tmp_path, raw)
    bad = b"wrong bytes"
    path.write_bytes(bad)
    calls = network(monkeypatch, raw)
    monkeypatch.setattr(sources, "MAX_BOUND_ARCHIVE_BYTES", len(raw) + len(bad) - 1)
    failed = prepare(tmp_path, item, offline=False)
    assert failed["issues"][0]["reason"] == "npm_aggregate_archive_limit"
    assert failed["metrics"]["bound_source_usage"]["compressed_bytes"] == len(bad)
    assert path.read_bytes() == bad
    monkeypatch.setattr(sources, "MAX_BOUND_ARCHIVE_BYTES", len(raw) + len(bad))
    repaired = prepare(tmp_path, item, offline=False, output="second")
    assert repaired["complete"] and path.read_bytes() == raw and len(calls) == 2
    assert repaired["metrics"]["bound_source_usage"]["compressed_bytes"] == len(raw) + len(bad)


def test_bound_online_download_is_charged_once_and_cache_hit_charged_next_run(tmp_path, monkeypatch):
    raw = archive()
    monkeypatch.setattr(sources, "MAX_BOUND_ARCHIVE_BYTES", len(raw))
    calls = network(monkeypatch, raw)
    item = instance(raw)
    first = prepare(tmp_path, item, offline=False)
    again = prepare(tmp_path, item, offline=False, output="again")
    assert len(calls) == 1 and first["complete"] and again["complete"]
    assert first["metrics"]["bound_source_usage"] == again["metrics"]["bound_source_usage"] == sizes(raw)


def test_bound_download_over_budget_not_cached(tmp_path, monkeypatch):
    raw = archive()
    monkeypatch.setattr(sources, "MAX_BOUND_ARCHIVE_BYTES", len(raw) - 1)
    network(monkeypatch, raw)
    report = prepare(tmp_path, instance(raw), offline=False)
    assert not report["sources"] and report["issues"][0]["reason"] == "npm_aggregate_archive_limit"
    assert not list((tmp_path / "cache").iterdir())
