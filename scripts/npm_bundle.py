"""Build a private npm preview or a GitHub Release tarball from a checked wheel."""
import argparse
import gzip
import hashlib
import io
import json
import re
import tarfile
import zipfile
from pathlib import Path

from scripts.check_preview import _ordinary
from scripts.release_check import _MAX_ARCHIVE, _TAG, _regular, _wheel


def _contents(wheel, *, release=False):
    n = r"(?:0|[1-9][0-9]*)"
    match = re.fullmatch(rf"depreach-({n}\.{n}\.{n}(?:\.post{n})?(?:\.dev{n})?)-py3-none-any\.whl", wheel.name)
    if not match:
        raise ValueError("Expected the universal DepReach wheel")
    version = match[1]
    if release and not _TAG.fullmatch("v" + version):
        raise ValueError("A release archive requires a stable X.Y.Z wheel")
    raw = _regular(wheel, _MAX_ARCHIVE)
    _wheel(raw, version)
    digest = hashlib.sha256(raw).hexdigest()
    package = {
        "name": "depreach" if release else "depreach-local-preview",
        "version": version if version.count(".") == 2 else "0.0.0-dev.sha-" + digest[:12],
        "private": True, "license": "MIT", "engines": {"node": ">=22"},
        "description": "DepReach CLI with a bundled wheel. Use uv with Python 3.11 or an existing matching venv.",
        "bin": {"depreach": "cli.cjs"}, "files": ["cli.cjs", wheel.name],
        "depreach": {"wheel": wheel.name, "version": version, "sha256": digest},
    }
    template = Path(__file__).with_name("npm_cli.cjs").read_text(encoding="utf-8")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        bundled = archive.read("scripts/npm_cli.cjs").decode("utf-8").replace("\r\n", "\n")
    if bundled != template:
        raise ValueError("The reviewed launcher and the wheel must match")
    return package, {
        "package.json": (json.dumps(package, indent=2) + "\n").encode("utf-8"),
        "cli.cjs": template.encode("utf-8"),
        wheel.name: raw,
    }


def build(wheel, output):
    package, files = _contents(wheel)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, body in files.items():
        (output / name).write_bytes(body)
    (output / "cli.cjs").chmod(0o755)
    return package


def release_archive(wheel, output):
    """Package only the three verified payloads with fixed metadata and no lifecycle hooks."""
    package, files = _contents(wheel, release=True)
    if output.name != f"depreach-{package['version']}.tgz" or ".." in output.parts:
        raise ValueError("Expected depreach-X.Y.Z.tgz matching the wheel")
    _ordinary(output.absolute().parent, folder=True)
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0, compresslevel=9) as stream:
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, body in files.items():
                member = tarfile.TarInfo("package/" + name)
                member.mode = 0o755 if name == "cli.cjs" else 0o644
                member.size = len(body)
                archive.addfile(member, io.BytesIO(body))
    with output.open("xb") as target:
        target.write(buffer.getbuffer())
    return package


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--wheel", type=Path, required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--output", type=Path, help="New directory for an npm preview")
    target.add_argument("--release-archive", type=Path, help="New depreach-X.Y.Z.tgz in an existing directory")
    args = parser.parse_args(argv)
    package = release_archive(args.wheel, args.release_archive) if args.release_archive else build(args.wheel, args.output)
    print(json.dumps(package["depreach"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
