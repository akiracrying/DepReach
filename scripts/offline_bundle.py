"""Build a self-contained wheel directory or ZIP for a matching Python runner. No network access."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import zipfile

from scripts import offline_install, release_check, wheelhouse
from scripts.discovery import check_path, declaration_bytes


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _capture(folder, row):
    data = declaration_bytes(folder / row["filename"], 64 * 1024 * 1024)
    if len(data) != row["size"] or _sha(data) != row["sha256"]:
        raise ValueError("wheel_changed")
    return data


def _write(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def _profile(node, all_parsers):
    if type(node) is not bool or type(all_parsers) is not bool or (node and all_parsers):
        raise ValueError("invalid_destination_or_profile")
    if all_parsers:
        return {"extras": list(offline_install.PARSER_EXTRAS)}
    return {"node": node}


def build(directory: Path, output: Path, *, node=False, all_parsers=False):
    """Emit the manifest last. The digest and installer identity travel separately."""
    profile = _profile(node, all_parsers)
    directory, output = directory.absolute(), output.absolute()
    check_path(directory)
    check_path(output, allow_missing=True)
    if output.resolve().is_relative_to(directory.resolve()):
        raise ValueError("invalid_destination_or_profile")
    platform = offline_install.platform_id()
    wheels = wheelhouse.inspect_wheels(directory, node=node, all_parsers=all_parsers)
    if all_parsers and not offline_install._PARSER_WHEELS.issubset(row["name"] for row in wheels):
        raise ValueError("missing_parser_wheel")
    root, = [row for row in wheels if row["name"] == "depreach"]
    if root["filename"] != f"depreach-{root['version']}-py3-none-any.whl":
        raise ValueError("expected_universal_wheel")
    raw = _capture(directory, root)
    release_check._wheel(raw, root["version"])
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        installer = archive.read("scripts/offline_install.py")
    if installer != Path(offline_install.__file__).read_bytes():
        raise ValueError("installer_revision_mismatch")
    manifest = {"schema_version": 2 if all_parsers else 1, "format": "depreach.offline", "platform": platform,
                **profile, "installer_sha256": _sha(installer), "wheels": wheels}
    encoded = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    check_path(output)
    target = output / "wheels"
    target.mkdir(mode=0o700)
    for row in wheels:
        _write(target / row["filename"], _capture(directory, row))
    _write(output / "install.py", installer)
    _write(output / "manifest.json", encoded)
    digest = _sha(encoded)
    offline_install._verify(output, digest)
    return {"platform": platform, **profile, "wheels": len(wheels), "version": root["version"],
            "manifest_sha256": digest, "installer_sha256": manifest["installer_sha256"]}


def _pack(root, target, receipt):
    """Stream only manifest-listed files and bind the digest to the bytes just written."""
    manifest = offline_install._verified(root / "manifest.json", receipt["manifest_sha256"])
    members = [("install.py", receipt["installer_sha256"], None),
               ("manifest.json", receipt["manifest_sha256"], None)]
    members.extend(("wheels/" + row["filename"], row["sha256"], row["size"])
                   for row in json.loads(manifest)["wheels"])
    with target.open("x+b") as stream:
        with zipfile.ZipFile(stream, "w", allowZip64=False) as archive:
            for name, digest, size in members:
                # Set host and mode explicitly. ZipInfo's fixed epoch ignores filesystem mtimes.
                info = zipfile.ZipInfo("depreach/" + name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                info.compress_type = zipfile.ZIP_STORED
                with archive.open(info, "w") as member:
                    offline_install._verified(root / name, digest, size=size, output=member)
        remaining = stream.tell()
        stream.seek(0)
        checksum = hashlib.sha256()
        while remaining:
            data = stream.read(min(remaining, 1024 * 1024))
            if not data:
                raise ValueError("archive_changed")
            remaining -= len(data)
            checksum.update(data)
        return checksum.hexdigest(), os.fstat(stream.fileno())


def build_archive(directory: Path, archive: Path, *, node=False, all_parsers=False):
    """Validate the finished transfer with the standalone installer before publishing it."""
    _profile(node, all_parsers)
    directory, archive = directory.absolute(), archive.absolute()
    offline_install._safe_path(archive)
    check_path(directory)
    check_path(archive, allow_missing=True)
    if (archive.suffix.lower() != ".zip" or archive.exists()
            or archive.resolve().is_relative_to(directory.resolve())):
        raise ValueError("invalid_destination_or_profile")
    archive.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = offline_install._ordinary(archive.parent, directory=True)
    with TemporaryDirectory(prefix=".depreach-", dir=archive.parent) as temp:
        root, staged = Path(temp) / "bundle", Path(temp) / "bundle.zip"
        receipt = build(directory, root, node=node, all_parsers=all_parsers)
        digest, before = _pack(root, staged, receipt)
        with offline_install._archive(staged, digest) as (verified, _):
            offline_install._verified(verified / "manifest.json", receipt["manifest_sha256"])
        # The reader checked a private snapshot. Confirm the file being moved still matches.
        offline_install._verified(staged, digest, size=before.st_size, limit=offline_install._MAX_ARCHIVE)
        if not os.path.samestat(parent, archive.parent.lstat()) or not os.path.samestat(before, staged.lstat()):
            raise ValueError("archive_changed")
        # Both operations fail if a competing writer has claimed the destination.
        if os.name == "nt":
            staged.rename(archive)
        else:
            os.link(staged, archive, follow_symlinks=False)
            staged.unlink()
    return {**receipt, "archive_sha256": digest}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--wheelhouse", type=Path, required=True, help="Pre-populated local directory of wheels")
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument("--output", type=Path, help="New directory for the portable bundle")
    destination.add_argument("--archive", type=Path, help="New .zip file for the portable bundle")
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--node", action="store_true", help="Include the Node parsers")
    profile.add_argument("--all-parsers", action="store_true",
                         help="Include every optional parser (%s)" % ", ".join(offline_install.PARSER_EXTRAS))
    args = parser.parse_args(argv)
    try:
        builder = build_archive if args.archive is not None else build
        result = builder(args.wheelhouse, args.archive or args.output, node=args.node, all_parsers=args.all_parsers)
    except (OSError, ValueError, KeyError, RuntimeError, zipfile.BadZipFile, offline_install._Rejected) as exc:
        # Keep untrusted paths, metadata and archive entries out of CI logs.
        code = str(exc) if isinstance(exc, (wheelhouse._Rejected, offline_install._Rejected)) else "invalid_inputs"
        parser.error(f"Could not build offline bundle ({code})")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
