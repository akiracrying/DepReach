"""Transfer only verified synthetic wheels. No installation, subprocesses or network."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import zipfile

import pytest

from scripts import offline_bundle as bundle, offline_install as install
from tests import test_release_check as artifacts
from tests.test_offline_bundle import _sha, wheels
from tests.test_wheelhouse import _wheel


def _parsers(directory, *, omit=None):
    headers = []
    for extra, grammars in (("node", ("javascript", "typescript")), ("php", ("php",)),
                            ("ruby", ("ruby",)), ("rust", ("rust",))):
        headers.append(f"Provides-Extra: {extra}")
        for grammar in grammars:
            if grammar != omit:
                _wheel(directory, f"tree-sitter-{grammar}", dependencies=("tree-sitter",))
                headers.append(f'Requires-Dist: tree-sitter-{grammar}; extra == "{extra}"')
    _wheel(directory, "tree-sitter")
    artifacts.wheel(directory, metadata=artifacts.METADATA.rstrip() + b"\n" + "\n".join(headers).encode() + b"\n\n",
                    extra={"scripts/offline_install.py": Path(install.__file__).read_bytes()})


def test_all_parsers_have_one_canonical_profile_for_directory_and_archive(wheels, tmp_path, capsys):
    _parsers(wheels)
    directory, archive = tmp_path / "all", tmp_path / "all.zip"
    args = ["--wheelhouse", str(wheels), "--all-parsers"]
    assert bundle.main([*args, "--output", str(directory)]) == 0
    expected = json.loads(capsys.readouterr().out)
    assert expected["wheels"] == 7 and "node" not in expected
    doc = json.loads((directory / "manifest.json").read_bytes())
    assert doc["schema_version"] == 2 and "node" not in doc
    assert doc["extras"] == expected["extras"] == ["node", "php", "ruby", "rust"]
    assert bundle.main([*args, "--archive", str(archive)]) == 0
    assert json.loads(capsys.readouterr().out) == {**expected, "archive_sha256": _sha(archive)}
    assert install.main(["--archive", str(archive), "--sha256", _sha(archive), "--check"]) == 0


def test_incomplete_grammar_metadata_cannot_claim_all_parsers(wheels, tmp_path):
    _parsers(wheels, omit="typescript")
    target = tmp_path / "incomplete"
    with pytest.raises(ValueError, match="missing_parser_wheel"):
        bundle.build(wheels, target, all_parsers=True)
    assert not target.exists()


def test_conflicting_parser_options_rejected_before_output(wheels, tmp_path):
    target = tmp_path / "unused" / "kit.zip"
    with pytest.raises(SystemExit) as exc:
        bundle.main(["--wheelhouse", str(wheels), "--archive", str(target), "--node", "--all-parsers"])
    assert exc.value.code == 2
    for invalid in ({"node": True, "all_parsers": True}, {"all_parsers": 1}, {"all_parsers": None}):
        with pytest.raises(ValueError, match="invalid_destination_or_profile"):
            bundle.build_archive(wheels, target, **invalid)
    assert not target.parent.exists()


@pytest.mark.parametrize("node", [False, True])
def test_stable_exact_zip_roundtrips_with_the_standalone_reader(wheels, tmp_path, capsys, node):
    if node:
        metadata = (artifacts.METADATA.rstrip() + b'\nProvides-Extra: node\n'
                    b'Requires-Dist: zz-example; extra == "node"\nRequires-Dist: aaa-example\n\n')
        artifacts.wheel(wheels, metadata=metadata,
                        extra={"scripts/offline_install.py": Path(install.__file__).read_bytes()})
        _wheel(wheels, "zz-example")
        _wheel(wheels, "aaa-example")
    reference = tmp_path / "ordinary"
    expected = bundle.build(wheels, reference, node=node)
    target = tmp_path / "new folder" / "kit.zip"
    args = ["--wheelhouse", str(wheels), "--archive", str(target)]
    if node:
        args.append("--node")
    assert bundle.main(args) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt == {**expected, "archive_sha256": _sha(target)}

    manifest = json.loads((reference / "manifest.json").read_bytes())
    names = ["install.py", "manifest.json", *("wheels/" + row["filename"] for row in manifest["wheels"])]
    with zipfile.ZipFile(target) as archive:
        assert not archive.comment and archive.namelist() == ["depreach/" + name for name in names]
        for info, name in zip(archive.infolist(), names):
            assert info.date_time == (1980, 1, 1, 0, 0, 0) and info.compress_type == zipfile.ZIP_STORED
            assert info.create_system == 3 and info.external_attr == 0o100644 << 16
            assert not (info.extra or info.comment or info.flag_bits)
            assert archive.read(info) == (reference / name).read_bytes()
    assert install.main(["--archive", str(target), "--sha256", receipt["archive_sha256"], "--check"]) == 0
    assert capsys.readouterr().out.strip() == "verified"
    for path in wheels.iterdir():
        os.utime(path, (1234567890, 1234567890))
    duplicate = tmp_path / "second.zip"
    assert bundle.build_archive(wheels, duplicate, node=node) == receipt
    assert duplicate.read_bytes() == target.read_bytes() and duplicate.stat().st_nlink == 1
    assert list(target.parent.iterdir()) == [target]


@pytest.mark.parametrize("options", [[], ["--archive", "kit.zip", "--output", "kit"]])
def test_choose_one_destination(wheels, tmp_path, monkeypatch, options):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exc:
        bundle.main(["--wheelhouse", str(wheels), *options])
    assert exc.value.code == 2 and list(tmp_path.iterdir()) == [wheels]


@pytest.mark.parametrize("name", ["kit.tgz", "source/kit.zip", "source/child/kit.zip", "source/../kit.zip"])
def test_reject_unsafe_destinations_before_build(wheels, tmp_path, name):
    with pytest.raises((ValueError, install._Rejected)):
        bundle.build_archive(wheels, tmp_path / name)
    assert list(tmp_path.iterdir()) == [wheels]
    assert [path.name for path in wheels.iterdir()] == [artifacts.WHEEL]


@pytest.mark.parametrize("location", ["source", "parent", "file"])
def test_reject_redirected_paths_even_without_symlink_privileges(wheels, tmp_path, monkeypatch, location):
    folder = tmp_path / "out"
    folder.mkdir()
    target = folder / "result.zip"
    linked = {"source": wheels, "parent": folder, "file": target}[location]
    original = Path.lstat

    def redirect(path):
        return SimpleNamespace(st_mode=stat.S_IFLNK) if path == linked else original(path)

    monkeypatch.setattr(Path, "lstat", redirect)
    with pytest.raises(ValueError):
        bundle.build_archive(wheels, target)
    assert not list(folder.iterdir())


@pytest.mark.parametrize("concurrent", [False, True])
def test_never_replace_an_existing_or_concurrently_created_file(wheels, tmp_path, monkeypatch, concurrent):
    target = tmp_path / "kit.zip"
    original = bundle._pack

    def race(*args):
        result = original(*args)
        target.write_bytes(b"other writer")
        return result

    if concurrent:
        monkeypatch.setattr(bundle, "_pack", race)
    else:
        target.write_bytes(b"other writer")
    with pytest.raises((FileExistsError, ValueError)):
        bundle.build_archive(wheels, target)
    assert target.read_bytes() == b"other writer" and set(tmp_path.iterdir()) == {wheels, target}


@pytest.mark.parametrize("change", ["wheel", "manifest", "archive", "after_check"])
def test_changes_before_delivery_never_publish_a_partial_file(wheels, tmp_path, monkeypatch, capsys, change):
    original_pack, original_check = bundle._pack, install._archive
    target = tmp_path / "private-path.zip"

    def alter(root, staged, receipt):
        if change == "wheel":
            (root / "wheels" / artifacts.WHEEL).write_bytes(b"foreign bytes")
        elif change == "manifest":
            # Valid in isolation but inconsistent with the original build receipt.
            path = root / "manifest.json"
            path.write_bytes(path.read_bytes() + b"\n")
            receipt = {**receipt, "manifest_sha256": _sha(path)}
        result = original_pack(root, staged, receipt)
        if change == "archive":
            staged.write_bytes(b"damaged")
        return result

    @contextmanager
    def late_change(staged, digest):
        with original_check(staged, digest) as verified:
            yield verified
        if change == "after_check":
            before = staged.stat()
            with staged.open("r+b") as stream:
                stream.write(b"bad")
            os.utime(staged, ns=(before.st_atime_ns, before.st_mtime_ns))

    monkeypatch.setattr(bundle, "_pack", alter)
    monkeypatch.setattr(install, "_archive", late_change)
    with pytest.raises(SystemExit) as exc:
        bundle.main(["--wheelhouse", str(wheels), "--archive", str(target)])
    output = capsys.readouterr()
    assert exc.value.code == 2 and not output.out and "private-path" not in output.err
    assert list(tmp_path.iterdir()) == [wheels]
