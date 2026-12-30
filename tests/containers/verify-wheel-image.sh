#!/usr/bin/env bash
# Run from a trusted checkout. The caller authenticates the wheel and all three pins.
set -euo pipefail
export LC_ALL=C
mode=${5-}
destination=${6-}
if [[ $# != 4 && ( $# != 6 || ( $mode != --receipt && $mode != --export ) || -z $destination ) ]]; then
  echo 'Usage: verify-wheel-image.sh WHEEL SHA256 VERSION REVISION [--receipt PATH | --export DIRECTORY]' >&2
  exit 2
fi
input=$1
wheel_sha=$2
version=$3
revision=$4
readonly PYTHON_IMAGE=docker.io/library/python@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254

test "$(uname -s)" = Linux
test "$(uname -m)" = x86_64
test "$(id -u)" -ne 0
test "$(git rev-parse --verify HEAD)" = "$revision"
git diff --quiet HEAD -- Dockerfile.release Dockerfile.release.dockerignore scripts/offline_install.py \
  scripts/release_check.py tests/test_container.py tests/containers/verify-wheel-image.sh
[[ "$RUNNER_TEMP" = /* && "$RUNNER_TEMP" != *","* ]]
work="$(mktemp -d "$RUNNER_TEMP/wheel-image.XXXXXXXX")"
context="$work/context"
mkdir -p "$work/dist" "$work/wheels" "$work/kit" "$context/scripts"
cp Dockerfile.release Dockerfile.release.dockerignore "$context/"
cp scripts/offline_install.py scripts/release_check.py "$context/scripts/"

# Only the exact verified bytes enter /dist. Never import or rebuild the supplied wheel.
python -I -S -B - "$input" "$wheel_sha" "$version" "$revision" "$work/dist" "$destination" "$mode" <<'PY'
import hashlib
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path.cwd() / "scripts"))
import offline_install
import release_check

source, digest, version, revision, output, destination, mode = sys.argv[1:]
if destination:
    target = Path(destination)
    try:
        offline_install._safe_path(target)
        offline_install._ordinary(target.parent, directory=True)
        if os.path.lexists(target) or destination.endswith(("/", "/.")):
            raise ValueError
    except Exception:
        sys.exit("Invalid local export destination" if mode == "--export" else "Invalid local smoke receipt destination")

wheel = Path(source)
try:
    if (len(version) > 63 or not release_check._TAG.fullmatch("v" + version) or version == "0.0.0"
            or not release_check._SHA.fullmatch(revision) or revision == "0" * 40
            or not offline_install._SHA.fullmatch(digest)
            or wheel.name != f"depreach-{version}-py3-none-any.whl"):
        raise ValueError
    raw = bytes(offline_install._verified(wheel, digest, limit=release_check._MAX_ARCHIVE))
    sources = release_check._wheel(raw, version)
    stamp = b'{"repository":"akiracrying/DepReach","sha":"' + revision.encode("ascii") + b'"}\n'
    if sources["scripts/action_commit.json"] != hashlib.sha256(stamp).hexdigest():
        raise ValueError
except Exception:
    sys.exit("Invalid DepReach release wheel")
(Path(output) / wheel.name).write_bytes(raw)
PY

wheel="depreach-$version-py3-none-any.whl"
# Only binary dependency provisioning uses the index. Use the same Bookworm base throughout.
runner=(docker run --rm --pull=never --platform linux/amd64 --user "$(id -u):$(id -g)"
        --read-only --cap-drop=ALL --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=2g -e HOME=/tmp)
"${runner[@]}" --mount "type=bind,src=$work/dist,dst=/dist,readonly" \
  --mount "type=bind,src=$work/wheels,dst=/wheels" "$PYTHON_IMAGE" \
  python -I -m pip --disable-pip-version-check download --only-binary=:all: --no-cache-dir \
    --dest /wheels "/dist/$wheel[node,php,ruby,rust]"
echo "$wheel_sha  $work/wheels/$wheel" | sha256sum --strict -c -
"${runner[@]}" --network=none --mount "type=bind,src=$work/wheels,dst=/wheels,readonly" \
  --mount "type=bind,src=$work/kit,dst=/kit" "$PYTHON_IMAGE" sh -ec '
    python -I -m venv /tmp/builder
    /tmp/builder/bin/python -I -m pip --disable-pip-version-check install --no-index --no-cache-dir \
      --only-binary=:all: --find-links /wheels "/wheels/$1" >&2
    /tmp/builder/bin/python -I -m scripts.offline_bundle --all-parsers \
      --wheelhouse /wheels --output /kit/portable
  ' builder "$wheel" > "$work/receipt.json"
manifest_sha="$(python -I -S -c 'import json,sys; print(json.load(sys.stdin)["manifest_sha256"])' < "$work/receipt.json")"
[[ "$manifest_sha" =~ ^[0-9a-f]{64}$ ]]
cp -a "$work/kit/portable" "$context/"
echo "$manifest_sha  $context/portable/manifest.json" | sha256sum --strict -c -
DOCKER_BUILDKIT=1 docker build --platform linux/amd64 --network=none --pull=false \
  --file "$context/Dockerfile.release" --iidfile "$work/image.id" \
  --build-arg DEPREACH_VERSION="$version" --build-arg DEPREACH_REVISION="$revision" \
  --build-arg DEPREACH_WHEEL_SHA256="$wheel_sha" --build-arg DEPREACH_MANIFEST_SHA256="$manifest_sha" \
  "$context"
image="$(cat "$work/image.id")"
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ ]]
# Reject the same single-digit placeholders as the receiver and preview.
[[ ! "$image" =~ ^sha256:${image:7:1}{64}$ ]]
unset DEPREACH_CLI_RELEASE DEPREACH_CLI_PIN DEPREACH_CLI_MANIFEST DEPREACH_CLI_SMOKE_ID
unset PYTEST_ADDOPTS PYTEST_PLUGINS PYTEST_DEBUG_TEMPROOT PYTHONPATH PYTHONHOME PYTHONOPTIMIZE
export PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
DEPREACH_CLI_IMAGE="$image" DEPREACH_CLI_VERSION="$version" \
  DEPREACH_CLI_REVISION="$revision" DEPREACH_CLI_WHEEL_SHA256="$wheel_sha" \
  DEPREACH_CLI_KIT_MANIFEST_SHA256="$manifest_sha" \
  python -B -m pytest -p no:cacheprovider -q -rs --junitxml="$work/smoke.xml" \
    tests/test_container.py::test_linux_cli_smoke
python -I -S - "$work/smoke.xml" <<'PY'
import sys
import xml.etree.ElementTree as ET
case, = ET.parse(sys.argv[1]).iter("testcase")
if case.get("name") != "test_linux_cli_smoke" or any(case.find(k) is not None for k in ("skipped", "failure", "error")):
    sys.exit("The release image smoke test did not pass")
PY

archive=
if [[ "$mode" == --export ]]; then
  # Stage next to the destination for exclusive hard links on the same filesystem.
  umask 077
  staging="$(mktemp -d -- "${destination%/*}/.depreach-image.XXXXXXXX")"
  archive="$staging/image.tar"
  trap 'rm -f -- "$archive"; rmdir -- "$staging"' EXIT
  docker image save "$image" > "$archive"
fi

if [[ -n "$destination" ]]; then
  python -I -S -B - "$destination" "$version" "$revision" "$wheel_sha" "$manifest_sha" "$image" "$archive" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path.cwd() / "scripts"))
import offline_install

target = Path(sys.argv[1])
record = {
    "schema": "depreach.local-image-smoke.v1", "smoke": "passed", "platform": "linux/amd64",
    "version": sys.argv[2], "revision": sys.argv[3], "wheel_sha256": sys.argv[4],
    "kit_manifest_sha256": sys.argv[5], "image_config_id": sys.argv[6],
}
try:
    offline_install._ordinary(target.parent, directory=True)
    archive = Path(sys.argv[7]) if sys.argv[7] else None
    if archive:
        before = offline_install._ordinary(archive)
        if not before.st_size:
            raise ValueError
        digest = hashlib.sha256()
        size = 0
        with archive.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                size += len(chunk)
                if size > before.st_size:
                    raise ValueError
                digest.update(chunk)
        if size != before.st_size:
            raise ValueError
        # Reserve the new directory exclusively, then check the actual transfer file.
        target.mkdir(mode=0o700)
        os.link(archive, target / "image.tar")
        archive.unlink()
        after = offline_install._ordinary(target / "image.tar")
        if (not os.path.samestat(before, after) or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns):
            raise ValueError
        record = {"schema": "depreach.local-image-export.v1", "smoke": record,
                  "archive": {"size": size, "sha256": digest.hexdigest()}}
        target = target / "receipt.json"
    pending = tempfile.NamedTemporaryFile(dir=target.parent, delete=False)
    try:
        with pending:
            pending.write((json.dumps(record, sort_keys=True) + "\n").encode("utf-8"))
        # Link the complete receipt last. An archive alone never signals success.
        os.link(pending.name, target)
    finally:
        os.unlink(pending.name)
except Exception:
    sys.exit("Cannot create local image export" if sys.argv[7] else "Cannot create local smoke receipt")
PY
fi
printf 'Verified image %s (manifest %s)\n' "$image" "$manifest_sha"
