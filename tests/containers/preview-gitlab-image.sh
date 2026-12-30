#!/usr/bin/env bash
# Run from the trusted release checkout against a separately approved, pre-pulled image.
set -euo pipefail
umask 077
usage() {
  echo 'Usage: preview-gitlab-image.sh PIN VERSION REVISION WHEEL_SHA256 (SMOKE_RECEIPT | --from-export DIRECTORY RECEIPT_SHA256) MANIFEST_FILE APP_ROOT [--oci-config PATH]' >&2
  exit 2
}
for arg in "$@"; do [[ -n "$arg" ]] || usage; done
(( $# >= 7 )) || usage
count=7
if [[ $5 == --from-export ]]; then count=9; fi
oci_config=
if (( $# == count + 2 )); then
  [[ ${@: -2:1} == --oci-config ]] || usage
  oci_config=${!#}
  set -- "${@:1:count}"
fi
(( $# == count )) || usage
manifest=${@: -2:1}
app=${!#}
pin=$1
version=$2
revision=$3
wheel_sha=$4

test "$(uname -s)" = Linux
test "$(uname -m)" = x86_64
test "$(id -u)" -ne 0
test "$(git rev-parse --verify HEAD)" = "$revision"
git diff --quiet HEAD -- depreach.py scripts tests
unset DEPREACH_CLI_IMAGE DEPREACH_CLI_OCI_CONFIG PYTEST_ADDOPTS PYTEST_PLUGINS PYTEST_DEBUG_TEMPROOT PYTHONPATH PYTHONHOME PYTHONOPTIMIZE
export PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 TMPDIR=/tmp

evidence="$(python -I -B - "$@" "$oci_config" <<'PY'
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path.cwd()))
from scripts import offline_install, release_check, verify_release_image

pin, version, revision, wheel, *source, manifest, app, config = sys.argv[1:]
from_export = source[0] == "--from-export"
receipt = source[1] if from_export else source[0]
try:
    verify_release_image.validate_approval(pin, version, revision)
    if not offline_install._SHA.fullmatch(wheel):
        raise ValueError
    root = Path(app)
    offline_install._ordinary(root, directory=True)
    checkout = Path.cwd()
    if root.is_relative_to(checkout) or checkout.is_relative_to(root) or Path("/tmp").is_relative_to(root):
        raise ValueError
    files = [Path(manifest)]
    if config:
        files.append(Path(config))
    if len(set(files + [Path(receipt)])) != len(files) + 1:
        raise ValueError
    for path in (Path(receipt), *files):
        offline_install._safe_path(path)
        if path.is_relative_to(root) or path.is_relative_to(checkout):
            raise ValueError
    for path in files:
        offline_install._ordinary(path)
    if from_export and any(path.is_relative_to(Path(receipt)) for path in (root, checkout, *files)):
        raise ValueError
except Exception:
    sys.exit("Invalid release inputs or checkout")


def local_evidence():
    raw = release_check._regular(Path(receipt), 4096)
    record = json.loads(raw.decode("utf-8"), object_pairs_hook=offline_install._unique)
    image = record.pop("image_config_id")
    kit = record.pop("kit_manifest_sha256")
    expected = {
        "schema": "depreach.local-image-smoke.v1", "smoke": "passed", "platform": "linux/amd64",
        "version": version, "revision": revision, "wheel_sha256": wheel,
    }
    if record != expected or not offline_install._SHA.fullmatch(kit):
        raise ValueError
    verify_release_image._require_digest(image)
    return image, kit


try:
    if from_export:
        import runpy

        receiver = runpy.run_path(str(checkout / "tests/containers/verify-image-export.py"))
        image, kit = receiver["verify_evidence"](receipt, source[2], version, revision, wheel)
    else:
        image, kit = local_evidence()
except Exception:
    sys.exit("Invalid image export" if from_export else "Invalid local smoke receipt")
print(image, kit)
PY
)"
read -r smoke_id kit_sha <<< "$evidence"

# Finish cleaning up the private smoke report before any preview can be emitted.
(
  if [[ -n $oci_config ]]; then export DEPREACH_CLI_OCI_CONFIG="$oci_config"; fi
  work="$(mktemp -d)"
  trap 'rm -f -- "$work/smoke.xml"; rmdir -- "$work"' EXIT
  DEPREACH_CLI_RELEASE=1 DEPREACH_CLI_PIN="$pin" \
    DEPREACH_CLI_VERSION="$version" DEPREACH_CLI_REVISION="$revision" \
    DEPREACH_CLI_WHEEL_SHA256="$wheel_sha" DEPREACH_CLI_SMOKE_ID="$smoke_id" \
    DEPREACH_CLI_MANIFEST="$manifest" DEPREACH_CLI_KIT_MANIFEST_SHA256="$kit_sha" \
    python -B -m pytest -p no:cacheprovider -q -rs --junitxml="$work/smoke.xml" \
      tests/test_container.py::test_linux_cli_smoke > /dev/null 2>&1 || {
        echo 'Release image smoke failed' >&2
        exit 1
      }
python -I -S - "$work/smoke.xml" <<'PY'
import sys
import xml.etree.ElementTree as ET
case, = ET.parse(sys.argv[1]).iter("testcase")
if case.get("name") != "test_linux_cli_smoke" or any(case.find(k) is not None for k in ("skipped", "failure", "error")):
    sys.exit("The release image smoke test did not pass")
PY
)

# Bind the kit to the same fresh inspection verified against the registry manifest.
verified="$(docker image inspect "$pin" | python -B -c '
import sys
from scripts import verify_release_image as verifier
from tests.test_container import _require_kit

pin, version, revision, manifest, image, kit, config = sys.argv[1:]
try:
    record = verifier.verified_pull(manifest, pin, version, revision, image,
                                    inspect=lambda _: sys.stdin.buffer.read(verifier._MAX_BYTES + 1),
                                    oci_config=config or None)
    _require_kit(record, kit)
except (AttributeError, OSError, ValueError, RecursionError):
    print("DepReach release image verification failed.", file=sys.stderr)
    sys.exit(4)
print(pin)
' "$pin" "$version" "$revision" "$manifest" "$smoke_id" "$kit_sha" "$oci_config")"
test "$verified" = "$pin"

# Withhold even partial CLI output until init succeeds and the rendered job matches.
preview="$(python -B -m depreach init "$app" --platform gitlab --sca --image "$verified" 2>/dev/null)" || {
  echo 'GitLab preview failed' >&2
  exit 4
}
python -I -B -c '
import sys
import yaml
try:
    job = yaml.safe_load(sys.stdin.buffer)["depreach-sca"]
    if job["image"]["name"] != sys.argv[1]:
        raise ValueError
except Exception:
    sys.exit("Invalid GitLab image preview")
' "$pin" <<< "$preview"
printf '%s\n' "$preview"
