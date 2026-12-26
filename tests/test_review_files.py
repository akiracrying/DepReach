"""Check provenance file identities without installing or opening package contents."""
import hashlib
import os
from pathlib import Path
import shutil
from types import SimpleNamespace

import pytest

from scripts import review_files as review


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A file fingerprint must not run a process or use the network")
    for name in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect"):
        monkeypatch.setattr(name, forbidden)


def _file(root, name, data=b"x"):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _digest(data=b"x"):
    return hashlib.sha256(data).hexdigest()


def _artifact(root, ecosystem="npm"):
    _file(root, "reviewed.json", b"{}")
    _file(root, "archives/a.whl" if ecosystem == "pypi" else "archives/a.tgz", b"archive")
    return root


def _invalid(call, *args, **kwargs):
    with pytest.raises(ValueError, match="^invalid_review_files$") as exc:
        call(*args, **kwargs)
    assert exc.value.__suppress_context__


@pytest.mark.parametrize("ecosystem", ["pypi", "npm"])
def test_sorted_payload_excludes_its_manifest_and_preserves_installed_copies(tmp_path, ecosystem):
    root = _artifact(tmp_path / "external", ecosystem)
    archive = "archives/a.tgz" if ecosystem == "npm" else "archives/a.whl"
    basic = {archive: _digest(b"archive"), "reviewed.json": _digest(b"{}")}
    assert review.evidence_files(root, ecosystem) == basic
    _file(root, "provenance.json", b"previous")
    _file(root, "coverage.json", b'{"calls":2}')
    one = "installed/node_modules/pkg/core.js"
    two = "installed/node_modules/parent/node_modules/pkg/core.js"
    _file(root, two)
    _file(root, one)
    _file(root, "installed/pkg/__init__.py", b"")
    expected = {**basic, "coverage.json": _digest(b'{"calls":2}'),
                one: _digest(), two: _digest(), "installed/pkg/__init__.py": _digest(b"")}
    actual = review.evidence_files(root, ecosystem)
    assert list(actual) == sorted(expected) and actual == expected
    shutil.copytree(root, tmp_path / "restored")
    _file(tmp_path / "restored", "provenance.json", b"new")
    assert review.evidence_files(tmp_path / "restored", ecosystem) == expected
    _file(root, two, b"y")
    assert review.evidence_files(root, ecosystem) == {**expected, two: _digest(b"y")}


@pytest.mark.parametrize("case", [
    "catalog", "archives", "empty_archive", "empty_catalog", "empty_folder", "misplaced", "nested_archive",
    "wrong_type", "coverage_only", "installed_only", "empty_installed", "empty_coverage", "manifest_folder",
    "extra_file", "extra_directory", "backup", "catalog_directory", "installed_file", "unknown_ecosystem",
])
def test_malformed_layout_is_never_an_empty_or_partial_digest(tmp_path, case):
    root = _artifact(tmp_path / "review")
    if case in {"catalog", "catalog_directory"}:
        (root / "reviewed.json").rename(tmp_path / "disabled")
        if case == "catalog_directory":
            (root / "reviewed.json").mkdir()
    elif case == "archives":
        (root / "archives").rename(tmp_path / "disabled")
    elif case == "empty_folder":
        (root / "archives/a.tgz").rename(tmp_path / "disabled")
    elif case in {"empty_archive", "empty_catalog"}:
        _file(root, "archives/a.tgz" if case == "empty_archive" else "reviewed.json", b"")
    elif case in {"coverage_only", "installed_only", "empty_coverage", "empty_installed", "installed_file"}:
        if case != "installed_only":
            _file(root, "coverage.json", b"" if case == "empty_coverage" else b"{}")
        if case == "empty_installed":
            (root / "installed").mkdir()
        elif case == "installed_file":
            _file(root, "installed")
        elif case != "coverage_only":
            _file(root, "installed/module.py")
    elif case in {"manifest_folder", "extra_directory"}:
        (root / ("provenance.json" if case == "manifest_folder" else "extra")).mkdir()
    elif case != "unknown_ecosystem":
        _file(root, {"misplaced": "module.tgz", "nested_archive": "archives/pkg/b.tgz",
                     "wrong_type": "archives/b.whl", "extra_file": "bundle.json",
                     "backup": "archives/secret.tgz.old"}[case])
    _invalid(review.evidence_files, root, "other" if case == "unknown_ecosystem" else "npm")


@pytest.mark.parametrize("lock", ["npm-shrinkwrap.json", "package-lock.json"])
def test_node_input_covers_nested_manifests_source_variants_and_resolver_directories(tmp_path, lock):
    names = [lock, "package.json", "app.js", "src/a.cjs", "src/b.mjs", "lib/a.tsx", "lib/a.ts",
             "build/a.mts", "target/a.cts", "vendor/a.jsx", "src/package.json", ".cache/entry.js",
             "dist/compiled.js", "data/internal.json", "src/\u03b1.ts", "src/other.JS", "src/z.js"]
    for name in names + ["readme.md", ".git/stale.js", "node_modules/inner/a.js", "venv/s.js", ".venv/s.js",
                         "__pycache__/s.js", ".depreach-ci/earlier.json", ".depreach-ci/current/report.json"]:
        _file(tmp_path, name)
    names.append(".depreach-ci/earlier.json")
    output = tmp_path / ".depreach-ci/current"
    result = review.project_files(tmp_path, "npm", exclude=output)
    assert list(result) == sorted([*names, "readme.md"])
    assert result == {**dict.fromkeys(names, _digest()), "readme.md": _digest(b"")}
    _file(tmp_path, "dist/compiled.js", b"changed")
    assert review.project_files(tmp_path, "npm", exclude=output) == {
        **result, "dist/compiled.js": _digest(b"changed")}
    _invalid(review.project_files, tmp_path, "npm", exclude=tmp_path)
    _invalid(review.project_files, tmp_path, "npm", exclude=tmp_path / "app.js")


@pytest.mark.parametrize("filename", ["shim", "shim.node", "native.dat", ".env"])
def test_node_lookup_names_bound_without_reading_uncaptured_bytes(tmp_path, filename, monkeypatch):
    for path in ("package.json", "package-lock.json", "src/shim.js"):
        _file(tmp_path, path)
    _file(tmp_path, "src/main.cjs", b"require('./shim')")
    baseline = review.project_files(tmp_path, "npm")
    key = "src/" + filename
    digest = review._digest

    def guard(path, info):
        assert path.name != filename
        return digest(path, info)

    monkeypatch.setattr(review, "_digest", guard)
    _file(tmp_path, key, b"private bytes")
    names = review.project_files(tmp_path, "npm")
    assert names == {**baseline, key: _digest(b"")}
    _file(tmp_path, key, b"changed but still unobserved")
    assert review.project_files(tmp_path, "npm") == names
    monkeypatch.setattr(review, "MAX_FILES", len(baseline))
    with pytest.raises(ValueError, match="^review_file_limit$"):
        review.project_files(tmp_path, "npm")


def test_node_empty_directories_are_not_resolution_candidates(tmp_path):
    for path in ("package.json", "package-lock.json", "shim.js"):
        _file(tmp_path, path)
    baseline = review.project_files(tmp_path, "npm")
    (tmp_path / "shim").mkdir()
    assert review.project_files(tmp_path, "npm") == baseline
    _file(tmp_path, "shim/index.node")
    assert review.project_files(tmp_path, "npm") != baseline


def test_python_input_follows_python_reader_exclusions(tmp_path):
    files = ["requirements.txt", "pyproject.toml", "main.py", "src/lib/__init__.py", "src/lib/api.py"]
    for name in files + [".venv/pkg.py", "tests/app.py", "src/__pycache__/a.py", ".git/a.py",
                         "build/app.py", "dist/b.py", "docs/c.py", "reports/out.py", ".depreach-ci/app.py",
                         "src/.generated.py", "src/a.js", "README.md"]:
        _file(tmp_path, name)
    expected = {name: _digest() for name in files}
    assert review.project_files(tmp_path, "pypi") == expected
    _file(tmp_path, "pyproject.toml", b"[project.scripts]")
    assert review.project_files(tmp_path, "pypi") != expected


@pytest.mark.parametrize("eco,names", [
    ("npm", ["package.json"]), ("npm", ["package-lock.json"]), ("pypi", ["pyproject.toml"]),
    ("npm", ["package.json", "package-lock.json", "npm-shrinkwrap.json"]),
    ("pypi", ["requirements.txt", "package-lock.json"]),
    ("npm", ["package.json", "package-lock.json", "requirements.txt"]),
    ("npm", ["nested/package.json", "nested/package-lock.json"]), ("pypi", ["src/requirements.txt"]),
])
def test_ambiguous_or_missing_root_is_rejected(tmp_path, eco, names):
    for name in names:
        _file(tmp_path, name)
    _invalid(review.project_files, tmp_path, eco)


@pytest.mark.parametrize("limit,ok", [
    ("MAX_FILE", 7), ("MAX_TOTAL", 9), ("MAX_ENTRIES", 3), ("MAX_FILES", 2),
    ("MAX_DEPTH", 2), ("MAX_PATH", len("archives/a.tgz")),
])
def test_limits_are_inclusive(tmp_path, monkeypatch, limit, ok):
    root = _artifact(tmp_path / "review")
    monkeypatch.setattr(review, limit, ok)
    assert len(review.evidence_files(root, "npm")) == 2
    monkeypatch.setattr(review, limit, ok - 1)
    with pytest.raises(ValueError, match="^review_file_limit$"):
        review.evidence_files(root, "npm")


@pytest.mark.parametrize("name", ["reviewed.json", "provenance.json", "archives/a.tgz", "installed/a"])
def test_hardlinks_rejected_even_for_manifest(tmp_path, name):
    root = _artifact(tmp_path / "review")
    if name.startswith("installed"):
        _file(root, "coverage.json")
    file = _file(root, name)
    try:
        os.link(file, tmp_path / "other")
    except OSError:
        if os.name == "nt":
            pytest.skip("Filesystem hardlinks are unavailable")
        raise
    _invalid(review.evidence_files, root, "npm")


@pytest.mark.parametrize("kind", ["file", "directory", "root"])
def test_redirected_metadata_rejected_even_without_link_creation_rights(tmp_path, monkeypatch, kind):
    root = _artifact(tmp_path / "review")
    linked = {"root": root, "directory": root / "archives", "file": root / "archives/a.tgz"}[kind].lstat()
    normal = review.discovery.redirected
    monkeypatch.setattr(review.discovery, "redirected",
                        lambda info: os.path.samestat(info, linked) or normal(info))
    _invalid(review.evidence_files, root, "npm")


def test_changed_link_count_is_not_accepted(tmp_path, monkeypatch):
    root = _artifact(tmp_path / "review")
    original = os.fstat

    def linked(fd):
        info = original(fd)
        normal = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
        return SimpleNamespace(**{**normal, "st_nlink": 2})

    monkeypatch.setattr(os, "fstat", linked)
    _invalid(review.evidence_files, root, "npm")


@pytest.mark.parametrize("name", ["", "reviewed.json", "archives", "archives/a.tgz"])
def test_symlinks_rejected_before_hashing(tmp_path, name):
    root = _artifact(tmp_path / "review")
    path = root / name
    original = path.rename(tmp_path / "real")
    try:
        path.symlink_to(original, target_is_directory=original.is_dir())
    except OSError:
        if os.name == "nt":
            pytest.skip("Filesystem symlinks are unavailable")
        raise
    _invalid(review.evidence_files, root, "npm")


@pytest.mark.skipif(os.name == "nt", reason="POSIX special files and non-portable filenames")
@pytest.mark.parametrize("name", ["A.tgz", "a:stream.tgz", "a\\b.tgz", "LPT1.tgz", "bad\n.tgz", "fifo.tgz"])
def test_unsafe_or_colliding_names_fail_closed(tmp_path, name):
    root = _artifact(tmp_path / "review")
    if name == "fifo.tgz":
        os.mkfifo(root / "archives" / name)
    else:
        _file(root, "archives/" + name)
    _invalid(review.evidence_files, root, "npm")


def test_path_traversal_and_relative_roots_rejected(tmp_path, monkeypatch):
    root = _artifact(tmp_path / "review")
    monkeypatch.chdir(tmp_path)
    _invalid(review.evidence_files, Path("review"), "npm")
    _invalid(review.evidence_files, root / ".." / "review", "npm")


def test_replacement_after_read_is_not_reported_as_stable(tmp_path, monkeypatch):
    root = _artifact(tmp_path / "review")
    digest = review._digest

    def replace(path, info):
        value = digest(path, info)
        if path.name == "reviewed.json":
            _file(tmp_path, "replacement", b"{}").replace(path)
        return value

    monkeypatch.setattr(review, "_digest", replace)
    _invalid(review.evidence_files, root, "npm")


def test_replacement_before_open_is_not_reported_as_stable(tmp_path, monkeypatch):
    root = _artifact(tmp_path / "review")
    before = os.open

    def change(path, flags):
        if path.name == "reviewed.json":
            _file(tmp_path, "replacement", b"{}").replace(path)
        return before(path, flags)

    monkeypatch.setattr(os, "open", change)
    _invalid(review.evidence_files, root, "npm")
