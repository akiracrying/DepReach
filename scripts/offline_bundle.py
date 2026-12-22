"""Build a self-contained wheel directory for a matching Python runner. No network access."""
import argparse
import hashlib
import io
import json
from pathlib import Path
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


def build(directory: Path, output: Path, *, node=False):
    """Emit the manifest last. The digest and installer identity travel separately."""
    directory, output = directory.absolute(), output.absolute()
    check_path(directory)
    check_path(output, allow_missing=True)
    if output.resolve().is_relative_to(directory.resolve()) or type(node) is not bool:
        raise ValueError("invalid_destination_or_profile")
    platform = offline_install.platform_id()
    wheels = wheelhouse.inspect_wheels(directory, node=node)
    root, = [row for row in wheels if row["name"] == "depreach"]
    if root["filename"] != f"depreach-{root['version']}-py3-none-any.whl":
        raise ValueError("expected_universal_wheel")
    raw = _capture(directory, root)
    release_check._wheel(raw, root["version"])
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        installer = archive.read("scripts/offline_install.py")
    if installer != Path(offline_install.__file__).read_bytes():
        raise ValueError("installer_revision_mismatch")
    manifest = {"schema_version": 1, "format": "depreach.offline", "platform": platform,
                "node": node, "installer_sha256": _sha(installer), "wheels": wheels}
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
    return {"platform": platform, "node": node, "wheels": len(wheels), "version": root["version"],
            "manifest_sha256": digest, "installer_sha256": manifest["installer_sha256"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--wheelhouse", type=Path, required=True, help="Pre-populated local directory of wheels")
    parser.add_argument("--output", type=Path, required=True, help="New directory for the portable bundle")
    parser.add_argument("--node", action="store_true", help="Require the optional JavaScript parser dependencies")
    args = parser.parse_args(argv)
    try:
        result = build(args.wheelhouse, args.output, node=args.node)
    except (OSError, ValueError, KeyError, RuntimeError, zipfile.BadZipFile, offline_install._Rejected) as exc:
        # Keep untrusted paths, metadata and archive entries out of CI logs.
        code = str(exc) if isinstance(exc, (wheelhouse._Rejected, offline_install._Rejected)) else "invalid_inputs"
        parser.error(f"Could not build offline bundle ({code})")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
