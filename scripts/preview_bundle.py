"""Verify a stamped DepReach wheel and its private npm preview without installing either."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import tempfile
import zlib

from scripts import action_pin, check_preview, npm_bundle, release_check


_MAX_JSON = 32 * 1024


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def _verify_npm(raw, package, launcher, wheel):
    # One gzip stream. Bound expansion before inspecting any tar headers.
    limit = len(wheel) + len(launcher) + _MAX_JSON + 3 * 1024 + 1024 + tarfile.RECORDSIZE
    stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
    data = stream.decompress(raw, limit + 1)
    if len(data) > limit or not stream.eof or stream.unused_data or stream.unconsumed_tail:
        raise ValueError

    # Read exactly three ordinary USTAR records. No PAX or GNU overrides,
    # extraction, path normalization, or second archive after the end marker.
    expected = {"package/package.json": None, "package/cli.cjs": launcher,
                "package/" + package["depreach"]["wheel"]: wheel}
    cursor = 0
    while expected:
        block = data[cursor:cursor + 512]
        member = tarfile.TarInfo.frombuf(block, "ascii", "strict")
        if (block[257:265] != tarfile.POSIX_MAGIC or member.type != tarfile.REGTYPE
                or member.name not in expected or block[:100] != member.name.encode("ascii").ljust(100, b"\0")
                or any(block[157:257]) or any(block[345:]) or not 0 <= member.mode <= 0o777
                or not re.fullmatch(rb"[0-7]+[ \0]*", block[124:136])):
            raise ValueError
        start = cursor + 512
        end = start + member.size
        cursor = end + (-member.size % 512)
        if cursor > len(data) or any(data[end:cursor]):
            raise ValueError
        contents = expected.pop(member.name)
        if contents is None:
            if member.size > _MAX_JSON:
                raise ValueError
            actual = json.loads(data[start:end].decode("utf-8"), object_pairs_hook=_unique)
            # Compare JSON types too. In Python the integer 1 equals True.
            if json.dumps(actual, sort_keys=True, allow_nan=False) != json.dumps(package, sort_keys=True):
                raise ValueError
        elif memoryview(data)[start:end] != contents:
            raise ValueError
    # npm and pnpm use two zero blocks. Standard tar writers can also pad
    # those blocks to the next full record.
    padded = 1024 + (-(cursor + 1024) % tarfile.RECORDSIZE)
    if len(data) - cursor not in (1024, padded) or any(data[cursor:]):
        raise ValueError


def build(wheel, npm, sha, output):
    if not action_pin._valid(sha) or any(
        not path.is_absolute() or ".." in path.parts or not str(path).isprintable()
        or str(path).startswith(("\\\\", "//"))
        or any(":" in part or part.endswith((" ", ".")) for part in path.parts[1:])
        for path in (wheel, npm, output)
    ):
        raise _Arguments
    check_preview._ordinary(output.parent, folder=True)
    wheel_bytes = release_check._regular(wheel, release_check._MAX_ARCHIVE)
    check_preview._check_stamp(io.BytesIO(wheel_bytes), sha)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        # npm_bundle applies release_check._wheel to these same bytes and
        # verifies the launcher. Never reopen the original after checking it.
        staged = Path(temp) / wheel.name
        with staged.open("xb") as target:
            target.write(wheel_bytes)
        reference = Path(temp) / "reference"
        package = npm_bundle.build(staged, reference)
        version = package["depreach"]["version"]
        if npm.name != f"{package['name']}-{package['version']}.tgz":
            raise ValueError
        npm_bytes = release_check._regular(npm, release_check._MAX_ARCHIVE)
        _verify_npm(npm_bytes, package, (reference / "cli.cjs").read_bytes(), wheel_bytes)

    artifacts = [(wheel.name, wheel_bytes), (npm.name, npm_bytes)]
    sums = "".join(f"{_sha(data)}  {name}\n" for name, data in artifacts).encode("ascii")
    output.mkdir(mode=0o700)
    for name, data in [*artifacts, ("SHA256SUMS", sums)]:
        with (output / name).open("xb") as target:
            target.write(data)
    return {"sha": sha, "version": version, "wheel": wheel.name, "npm": npm.name, "checksums_sha256": _sha(sums)}


class _Arguments(ValueError):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise _Arguments


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    for name in ("wheel", "npm", "sha", "output"):
        parser.add_argument("--" + name, type=str if name == "sha" else Path, required=True, action="append")
    try:
        options = vars(parser.parse_args(argv))
        if any(len(values) != 1 for values in options.values()):
            raise _Arguments
        result = build(**{key: values[0] for key, values in options.items()})
    except _Arguments:
        print("Invalid preview bundle arguments.", file=sys.stderr)
        return 2
    except Exception:
        # Archive and filesystem errors can contain private paths or untrusted strings.
        print("Could not verify or create the preview bundle.", file=sys.stderr)
        return 4
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
