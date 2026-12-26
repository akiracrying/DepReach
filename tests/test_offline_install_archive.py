"""Black-box archive checks with inert wheel data and a simulated venv/pip."""
import json
import stat
import warnings
import zipfile

import pytest

from scripts import offline_install as installer
from tests.test_offline_install import _PRIVATE, _all_parsers, _link, _sha, _write, bundle as bundle


def _members(bundle):
    paths = [bundle.script, bundle.root / "manifest.json", *sorted(bundle.wheels.iterdir())]
    return [("depreach/" + path.relative_to(bundle.root).as_posix(), path.read_bytes()) for path in paths]


def _archive(bundle, entries=None, *, comment=b"", first=None):
    target = bundle.root.parent / f"{_PRIVATE}.zip"
    with zipfile.ZipFile(target, "w", allowZip64=False) as archive:
        archive.comment = comment
        for index, (name, data) in enumerate(entries or _members(bundle)):
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_STORED
            if index == 0 and first:
                for key, value in first.items():
                    setattr(info, key, value)
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", "Duplicate name:", UserWarning)
                archive.writestr(info, data)
    return target


def _args(path, digest=None):
    return ["--archive", str(path), "--sha256", digest or _sha(path.read_bytes())]


def _blocked(bundle, capsys, path, *, digest=None, reason=None):
    for mode in [("--check",), ("--venv", str(bundle.target))]:
        assert installer.main(_args(path, digest) + list(mode)) == 1
        out, err = capsys.readouterr()
        assert not out and err and _PRIVATE not in err and str(path.parent) not in err
        if reason:
            assert err == reason + "\n"
        assert not bundle.target.exists() and not bundle.calls


@pytest.mark.parametrize("all_parsers", [False, True])
def test_check_and_install_only_use_authenticated_files_without_running_embedded_script(bundle, capsys, all_parsers):
    if all_parsers:
        _all_parsers(bundle)
    bundle.script.write_bytes(b'raise AssertionError("archive installer must not run")\n')
    bundle.doc["installer_sha256"] = _sha(bundle.script.read_bytes())
    _write(bundle)
    path = _archive(bundle)
    before = path.read_bytes()
    # The loose inputs are deliberately stale. Only the trusted CLI should run.
    bundle.script.write_bytes(b"# different checkout copy\n")
    _write(bundle, b"{}")
    assert installer.main(_args(path) + ["--check"]) == 0
    assert capsys.readouterr() == ("verified\n", "")
    assert not bundle.calls and not bundle.target.exists()
    assert installer.main(_args(path) + ["--venv", str(bundle.target)]) == 0
    assert capsys.readouterr() == ("installed\n", "")
    assert len(bundle.calls) == 3 and not bundle.calls[0][1]["cwd"].exists()
    assert path.read_bytes() == before


def test_archive_rejects_an_incomplete_parser_set_before_install(bundle, capsys):
    _all_parsers(bundle, missing="tree-sitter-php")
    _blocked(bundle, capsys, _archive(bundle), reason="missing_parser_wheel")


def test_digest_gates_all_zip_parsing_even_when_manifest_digest_is_valid(bundle, monkeypatch, capsys):
    path = _archive(bundle)

    def unexpected(*args, **kwargs):
        pytest.fail("unverified archive reached ZIP parsing")

    monkeypatch.setattr(installer, "_archive_directory", unexpected)
    monkeypatch.setattr(zipfile, "ZipFile", unexpected)
    _blocked(bundle, capsys, path, digest=bundle.sha, reason="hash_mismatch")


def test_archive_replacement_after_verification_cannot_change_staged_wheels(bundle, monkeypatch, capsys):
    path = _archive(bundle)
    args = _args(path)
    original = installer._archive_directory
    changed = []

    def replace_before_parse(stream):
        path.write_bytes(b"replaced after hashing")
        changed.append(True)
        return original(stream)

    monkeypatch.setattr(installer, "_archive_directory", replace_before_parse)
    # The venv double checks each staged wheel and each requirements digest.
    assert installer.main(args + ["--venv", str(bundle.target)]) == 0
    assert capsys.readouterr() == ("installed\n", "")
    assert changed and len(bundle.calls) == 3 and path.read_bytes() == b"replaced after hashing"


@pytest.mark.parametrize("kind", ["archive_comment", "member_comment", "extra", "symlink", "fifo",
                                  "directory", "reparse", "compressed"])
def test_unsupported_archive_metadata_never_reaches_venv(bundle, kind, capsys):
    attributes = {
        "member_comment": {"comment": _PRIVATE.encode()},
        "extra": {"extra": b"\x99\x99\x00\x00"},
        "symlink": {"external_attr": (stat.S_IFLNK | 0o777) << 16},
        "fifo": {"external_attr": stat.S_IFIFO << 16},
        "directory": {"external_attr": 0x10},
        "reparse": {"external_attr": 0x400},
        "compressed": {"compress_type": zipfile.ZIP_DEFLATED},
    }
    comment = _PRIVATE.encode() if kind == "archive_comment" else b""
    path = _archive(bundle, comment=comment, first=attributes.get(kind))
    _blocked(bundle, capsys, path, reason="invalid_archive")


@pytest.mark.parametrize("header,offset", [
    ("local", 6), ("local", 8), ("local", 14), ("local", 18), ("local", 22), ("local", 30),
    ("central", 8), ("central", 10), ("central", 16), ("central", 20), ("central", 24),
    ("central", 42), ("central", 46), ("end", 4), ("end", 8), ("end", 12), ("end", 16),
])
def test_local_and_central_headers_must_agree(bundle, header, offset, capsys):
    path = _archive(bundle)
    raw = bytearray(path.read_bytes())
    # Corrupt flags, compression, CRC, size, offset, member name or EOCD metadata.
    start = raw.index({"local": b"PK\x03\x04", "central": b"PK\x01\x02", "end": b"PK\x05\x06"}[header])
    raw[start + offset] ^= 1
    path.write_bytes(raw)
    _blocked(bundle, capsys, path)


@pytest.mark.parametrize("kind", [
    "missing_installer", "missing_manifest", "missing_wheel", "duplicate_manifest",
    "duplicate_wheel", "case_alias", "extra_directory", "extra_wheel", "extra_file",
    "wrong_root", "nested", "traversal", "backslash", "absolute",
])
def test_archive_uses_exact_relative_names_and_the_full_wheel_set(bundle, kind, capsys):
    entries = _members(bundle)
    name, data = entries[-1]
    filename = name.rsplit("/", 1)[1]
    if kind.startswith("missing_"):
        entries.pop({"missing_installer": 0, "missing_manifest": 1, "missing_wheel": -1}[kind])
    elif kind.startswith("duplicate_"):
        entries.append(entries[1 if kind == "duplicate_manifest" else -1])
    elif kind == "case_alias":
        entries.append((name.replace(filename, filename.capitalize()), data))
    elif kind == "extra_directory":
        entries.append(("depreach/wheels/", b""))
    elif kind == "extra_wheel":
        entries.append(("depreach/wheels/extra-1.0-py3-none-any.whl", data))
    elif kind == "extra_file":
        entries.append((f"depreach/{_PRIVATE}.py", b"raise AssertionError()"))
    elif kind == "backslash":
        # ZipInfo normalizes native separators on Windows, so change both headers on disk.
        path = _archive(bundle, entries)
        path.write_bytes(path.read_bytes().replace(name.encode(), name.replace("/", "\\").encode()))
        return _blocked(bundle, capsys, path)
    else:
        entries[-1] = ({
            "wrong_root": "bundle/wheels/" + filename,
            "nested": f"depreach/wheels/{_PRIVATE}/{filename}",
            "traversal": f"depreach/wheels/../{filename}",
            "absolute": "/" + name,
        }[kind], data)
    _blocked(bundle, capsys, _archive(bundle, entries))


@pytest.mark.parametrize("kind,reason", [
    ("wheel", "hash_mismatch"), ("installer", "hash_mismatch"),
    ("platform", "platform_mismatch"), ("manifest", "invalid_manifest"),
])
def test_correct_archive_sha_cannot_replace_inner_checks(bundle, kind, reason, capsys):
    if kind == "platform":
        bundle.doc["platform"]["abi"] = _PRIVATE
        _write(bundle)
    elif kind == "manifest":
        _write(bundle, b'{"node":true,' + json.dumps(bundle.doc).encode()[1:])
    else:
        path = bundle.script if kind == "installer" else bundle.wheels / bundle.rows[0]["filename"]
        path.write_bytes(b"X" + path.read_bytes()[1:])
    _blocked(bundle, capsys, _archive(bundle), reason=reason)


def test_manifest_digest_bound_to_member_bytes_before_staged_file_verification(bundle, monkeypatch, capsys):
    path = _archive(bundle)
    verify = installer._verify

    def change(root, digest):
        assert digest == bundle.sha
        (root / "manifest.json").write_bytes(json.dumps({**bundle.doc, "node": True}).encode())
        return verify(root, digest)

    monkeypatch.setattr(installer, "_verify", change)
    _blocked(bundle, capsys, path, reason="hash_mismatch")


@pytest.mark.parametrize("kind", ["invalid", "truncated", "trailing", "crc"])
def test_outer_digest_alone_cannot_validate_corrupt_bytes(bundle, kind, capsys):
    path = _archive(bundle)
    raw = path.read_bytes()
    path.write_bytes({
        "invalid": _PRIVATE.encode(),
        "truncated": raw[:-1],
        "trailing": raw + b"\x00",
        "crc": raw.replace(b"inert fixture", b"other fixture", 1),
    }[kind])
    _blocked(bundle, capsys, path, reason="invalid_archive")


@pytest.mark.parametrize("kind", ["missing", "folder", "symlink", "hardlink"])
def test_archive_input_must_be_an_ordinary_file(bundle, kind, monkeypatch, capsys):
    path = _archive(bundle)
    digest = _sha(path.read_bytes())
    if kind == "missing":
        path = path.with_suffix(".missing")
    elif kind == "folder":
        path = bundle.root
    else:
        _link(monkeypatch, path, hard=kind == "hardlink")
    _blocked(bundle, capsys, path, digest=digest)


@pytest.mark.parametrize("kind", ["no_digest", "bad_digest", "repeat", "no_path", "no_mode", "both"])
def test_ambiguous_or_incomplete_arguments_do_not_start_verification(bundle, kind, capsys, monkeypatch):
    path = _archive(bundle)
    args = _args(path)
    argv = {
        "no_digest": args[:2] + ["--check"],
        "bad_digest": args[:3] + [_PRIVATE, "--check"],
        "repeat": args + args[:2] + ["--check"],
        "no_path": args[:1] + args[2:] + ["--check"],
        "no_mode": args,
        "both": args + ["--check", "--venv", str(bundle.target)],
    }[kind]
    monkeypatch.setattr(installer, "_archive", lambda *a: pytest.fail("unexpected archive read"))
    assert installer.main(argv) == 2
    assert capsys.readouterr() == ("", "invalid_arguments\n")
    assert not bundle.target.exists() and not bundle.calls
