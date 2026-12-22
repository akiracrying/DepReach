"""Build a private npm distribution directory from a checked DepReach wheel."""
import argparse
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path

from scripts.release_check import _MAX_ARCHIVE, _regular, _wheel


def build(wheel, output):
    n = r"(?:0|[1-9][0-9]*)"
    match = re.fullmatch(rf"depreach-({n}\.{n}\.{n}(?:\.post{n})?(?:\.dev{n})?)-py3-none-any\.whl", wheel.name)
    if not match:
        raise ValueError("Expected the universal DepReach wheel")
    version = match[1]
    raw = _regular(wheel, _MAX_ARCHIVE)
    _wheel(raw, version)
    digest = hashlib.sha256(raw).hexdigest()
    package = {
        "name": "depreach-local-preview", "version": version if version.count(".") == 2 else "0.0.0-dev.sha-" + digest[:12],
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
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (output / "package.json").write_text(json.dumps(package, indent=2) + "\n", encoding="utf-8")
    (output / "cli.cjs").write_text(template, encoding="utf-8", newline="\n")
    (output / "cli.cjs").chmod(0o755)
    (output / wheel.name).write_bytes(raw)
    return package


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    print(json.dumps(build(args.wheel, args.output)["depreach"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
