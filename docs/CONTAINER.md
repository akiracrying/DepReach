# DepReach CLI container

This checkout builds a local Linux amd64 image. No registry login is needed
to run it. The default command is `depreach ci /workspace`. It discovers the
project inputs and writes a new report directory for each run.

For a first GitLab job, [preview the public Linux amd64 image](GITLAB.md#preview-your-first-gitlab-job)
with CLI 0.3.26. The verified Docker Hub manifest pin is
`docker.io/akiracry/depreach@sha256:285dc0c032c36ce9b83ab506ce928d623c4f9162024e86e48afbf194d91000b4`.
Use the following build instructions for your own image or for features
that require a newer scanner.

## Build once from a trusted scanner checkout

Use the DepReach repository as the build context. Keep the application being
scanned in a separate directory. Run these commands on a Linux amd64 runner
with Docker and a non-root runner account.

```bash
docker build --platform linux/amd64 --tag depreach-cli:local .
image="$(docker image inspect --format '{{.Id}}' depreach-cli:local)"
test -n "$image"
```

The [Dockerfile](../Dockerfile) pins the Python 3.11 slim Bookworm image by
its [official manifest digest](https://github.com/docker-library/repo-info/blob/master/repos/python/remote/3.11-slim-bookworm.md).
The build needs access to the base image and Python package indexes. The
package inputs are allowlisted in [.dockerignore](../.dockerignore). The
source version defaults to `0.0.0.dev0` with an empty revision label, so
development builds work without Git. Python requirements use the ranges
in [pyproject.toml](../pyproject.toml), so separate builds can resolve
different dependency versions. Use the same image ID for repeat runs.

## Build offline from one approved release wheel

Use [Dockerfile.release](../Dockerfile.release) to install the exact wheel
that passed [release checks](DELIVERY.md). The default Dockerfile builds
from source and cannot establish this wheel's identity.

Use a trusted Linux amd64 BuildKit worker with the pinned Python base
already available locally. Block external access for the worker as well
as for build steps. Use a disposable, reviewed DepReach checkout with
the test environment outside it. Place the approved [offline directory](OFFLINE.md#prepare-once-with-index-access)
at `portable/` in that checkout. Prepare this directory separately with
`--all-parsers` for the **same Python patch version, ABI, architecture and
libc** as the pinned base. Include exactly one DepReach wheel and the
reviewed binary dependency closure. Keep the receipt outside the context.

Supply the following values through trusted CI configuration. Never
derive the approvals from the files being built.

| Variable | Independently approved value |
| --- | --- |
| `RELEASE_VERSION` | Stable `X.Y.Z`, without a tag prefix or leading zeros, excluding `0.0.0` |
| `RELEASE_SHA` | Full nonzero lowercase commit ID from the release checks |
| `WHEEL_SHA256` | Lowercase SHA-256 of `depreach-X.Y.Z-py3-none-any.whl` from the release artifact record |
| `MANIFEST_SHA256` | Lowercase `manifest_sha256` from the trusted all-parser directory receipt |

Run this Bash step from the checkout root as a non-root runner. Use a
fresh local daemon or builder with the base image preloaded. Require a
passing smoke test. A skip gives no release evidence.

```bash
set -eu
test "$(git rev-parse --verify HEAD)" = "$RELEASE_SHA"
git diff --quiet HEAD -- Dockerfile.release Dockerfile.release.dockerignore \
  scripts/offline_install.py scripts/release_check.py
test -f Dockerfile.release.dockerignore
test -d portable/wheels
work="$(mktemp -d)"
DOCKER_BUILDKIT=1 docker build --platform linux/amd64 --pull=false --network=none \
  --file Dockerfile.release --iidfile "$work/image.id" \
  --build-arg DEPREACH_VERSION="$RELEASE_VERSION" \
  --build-arg DEPREACH_REVISION="$RELEASE_SHA" \
  --build-arg DEPREACH_WHEEL_SHA256="$WHEEL_SHA256" \
  --build-arg DEPREACH_MANIFEST_SHA256="$MANIFEST_SHA256" .
SMOKE_ID="$(cat "$work/image.id")"
[[ "$SMOKE_ID" =~ ^sha256:[0-9a-f]{64}$ ]]
unset DEPREACH_CLI_RELEASE DEPREACH_CLI_PIN DEPREACH_CLI_MANIFEST DEPREACH_CLI_SMOKE_ID
DEPREACH_CLI_IMAGE="$SMOKE_ID" DEPREACH_CLI_VERSION="$RELEASE_VERSION" \
  DEPREACH_CLI_REVISION="$RELEASE_SHA" DEPREACH_CLI_WHEEL_SHA256="$WHEEL_SHA256" \
  DEPREACH_CLI_KIT_MANIFEST_SHA256="$MANIFEST_SHA256" \
  python -B -m pytest -p no:cacheprovider -q -rs tests/test_container.py::test_linux_cli_smoke
```

The [release allowlist](../Dockerfile.release.dockerignore) admits the
two reviewed validators, the bundle metadata and the wheels. The build
uses a read-only context mount. Before installation it validates the
manifest, exact file set, parser profile, wheel hashes, package metadata,
runtime resources and embedded Action commit. The installer checks hashes
again while staging the wheels, uses no index and runs `pip check`.
There is no source fallback. Only the installed environment crosses into
the runtime stage, with the same entrypoint and UID/GID 10001 as the
development image. Retain the successful local `SMOKE_ID` separately
from any subsequent registry digest. This step does not publish an image.

### Verify a pre-built release wheel

A trusted Linux amd64 job can run the
[shared image helper](../tests/containers/verify-wheel-image.sh) directly.
Use a clean checkout of the approved commit, a non-root runner with Bash,
Python 3.11 and the project's test dependencies, and a disposable Docker
worker with the exact Bookworm base in `Dockerfile.release` preloaded.
Set `RUNNER_TEMP` to a private absolute scratch directory without commas.
Use a regular single-link wheel file at an absolute path. Supply the digest,
stable version and full revision from independent release approval records.

```bash
set -euo pipefail
bash tests/containers/verify-wheel-image.sh \
  "$RELEASE_WHEEL" "$WHEEL_SHA256" "$RELEASE_VERSION" "$RELEASE_SHA"
```

The helper checks the checkout revision, wheel filename, digest, metadata,
RECORD and embedded Action commit before provisioning. It stages only the
validated bytes in a fresh directory. It never builds the scanner wheel.
The first container needs index access to download binary dependencies.
The helper checks the downloaded scanner wheel again, then assembles the
all-parser kit, builds the image and runs the smoke containers offline.
For a worker without index access, use the
[pre-provisioned directory](#build-offline-from-one-approved-release-wheel).

For an automated handoff, run the following variant instead. Choose a new
absolute `SMOKE_RECEIPT` filename in a trusted, private directory outside
both checkouts. Use a local filesystem supporting hard links. Keep the
directory under the runner's exclusive control throughout the job.

```bash
set -euo pipefail
bash tests/containers/verify-wheel-image.sh \
  "$RELEASE_WHEEL" "$WHEEL_SHA256" "$RELEASE_VERSION" "$RELEASE_SHA" \
  --receipt "$SMOKE_RECEIPT"
```

Only after validation and exactly one passing smoke does the helper create
the UTF-8 JSON file. It refuses to overwrite an existing destination.
The exact string fields are `schema` (`depreach.local-image-smoke.v1`),
`smoke` (`passed`), `platform` (`linux/amd64`), `version`, `revision`,
`wheel_sha256`, `kit_manifest_sha256` and `image_config_id`. The two file
digests use 64 lowercase hex digits. The config ID adds the `sha256:` prefix.
The generated kit digest describes this run. It cannot replace independent
approval of a pre-provisioned kit. Neither invocation tags or uploads an
image. The local receipt is unsigned and grants no registry approval.

### Export the smoke-tested image to a separate publisher

When the build worker is disposable, use `--export` instead of `--receipt`.
Choose a new absolute `EXPORT_DIR` under a private, trusted parent outside
the checkout. Keep control of that parent until transfer completes. Use
a local filesystem with hard links and space for the complete image.

```bash
set -euo pipefail
bash tests/containers/verify-wheel-image.sh \
  "$RELEASE_WHEEL" "$WHEEL_SHA256" "$RELEASE_VERSION" "$RELEASE_SHA" \
  --export "$EXPORT_DIR"
```

After the smoke passes, the helper runs `docker image save` with that exact
local configuration ID. It accepts no caller-supplied image reference.
It stages the archive privately, refuses an existing destination and
creates two files in a new private directory.

| File | Contents |
| --- | --- |
| `image.tar` | Exact bytes from the local save |
| `receipt.json` | UTF-8 JSON with `schema` equal to `depreach.local-image-export.v1`, the complete local smoke record under `smoke`, and `archive.size` in bytes and `archive.sha256` in lowercase hex |

Require a successful command and both files. The helper creates the
receipt last. Discard incomplete transfers and retry with a new directory.
Transfer the pair through a trusted channel. Before using the archive,
the publisher must authenticate the receipt, check the exact size and
SHA-256, and confirm the smoke record against the approved release.
The archive digest identifies these transport bytes. It grants no
permission to publish and cannot serve as a registry manifest digest.
The export step performs no registry operations or network transfers.

### Verify a received transfer offline

On the receiving host, use a trusted copy of the
[standalone verifier](../tests/containers/verify-image-export.py) with
Python 3.10 or later. Keep the two files in a private, stable directory
at the absolute path `EXPORT_DIR`. Obtain `RECEIPT_SHA256` for the exact
bytes of `receipt.json` through an independently authenticated approval
channel. Obtain the expected release version, revision and wheel digest
from approved release records. Computing these inputs from the received
files would let a replacement transfer verify itself.

```bash
set -euo pipefail
CONFIG_ID="$(python -I -S -B tests/containers/verify-image-export.py \
  "$EXPORT_DIR" "$RECEIPT_SHA256" "$RELEASE_VERSION" "$RELEASE_SHA" "$WHEEL_SHA256")"
```

The verifier requires exactly two regular, unlinked files. It checks
the receipt digest, strict UTF-8 JSON (at most 4096 bytes), smoke fields
and release inputs. It streams the opaque archive to check its byte count
and SHA-256 without extracting it, loading it or contacting Docker.
Success prints only the configuration ID recorded in the verified receipt.
Failure exits with code 4, a generic diagnostic and empty stdout.

This verifies integrity at read time. Keep the files protected after
verification. Recheck them if custody changes. The verifier cannot
establish which image a later load will produce or authorize publication.

### How the release build verifies its wheel

The read-only `build` job in the [release workflow](../.github/workflows/release.yml)
runs the same helper before sealing the artifacts. After building once,
it reads the verified `preflight.json` for the selected tag and commit.
It requires one version-matched wheel and one source archive. A missing
or duplicate wheel record, mismatched digest, size, tag or revision stops
the job before it provisions the wheel environment or the image base.

The installation check, npm packaging and image check use the same path.
The job installs pytest in the release environment and pulls the same
digest-pinned Linux amd64 base as the test workflow. Provisioning needs
network access. Kit assembly, the image build and smoke containers run
offline. The helper rechecks the supplied wheel against the preflight
digest. A skipped or failed smoke test blocks sealing and publication.

The existing seal step checks the current main commit and compares the
final manifest byte for byte with the preflight record. The local image
stays on the disposable runner. This gate does not publish a container
or produce a registry pin.

### What the Ubuntu workflow verifies

The [test workflow](../.github/workflows/tests.yml) keeps the development
image check and runs a separate wheel build on the Python 3.11 matrix leg.
It exports the tested Git commit to a temporary directory, stamps that
revision into a disposable `0.0.1` fixture and builds a real wheel. This
version is synthetic. Only this fixture step builds a wheel and computes
its own test digest. It passes both to the same helper used above.

The job exports the single smoke-tested wheel image in a fresh directory
under the runner's temporary directory. It records the SHA-256 of that
build's receipt before running the
[offline receiver](#verify-a-received-transfer-offline) with the original
fixture version, revision and wheel digest. A local inspection by the
returned configuration ID must yield exactly that ID.
This checks consistency within one run. A separate publisher still needs
independently authenticated approval. The test never loads, caches
or uploads the archive, tags the image or logs in to a registry.

The Ubuntu distribution kit is tied to the host Python and libc. The
fixture resolves binary wheels inside the pinned Linux amd64 Bookworm
base so that the offline installer can enforce the same platform. Preparing
the wheel and downloading its dependencies require index access. Kit
assembly, image installation and smoke containers run with networking
disabled. The original wheel digest and the separate kit receipt supply
the expected hashes before the restricted build context is assembled.

The release build records the validated kit manifest SHA-256 in the
`io.github.akiracrying.depreach.kit-manifest-sha256` image label.
The wheel smoke requires both `DEPREACH_CLI_WHEEL_SHA256` and
`DEPREACH_CLI_KIT_MANIFEST_SHA256`. It matches the latter against this
label before starting a container. The source-build smoke needs neither.
The wheel check compares pip's installed archive digest, the recorded
Action revision and the package version with the expected values.
It checks UID and GID 10001, runs CLI
help and exercises the installed parser grammars as the default image
user. The scan and GitLab checks use the non-root runner's UID for bind
mounts. All runs use the same local image ID. CI requires one passing
`test_linux_cli_smoke` case in the fresh JUnit report. Missing, skipped
or duplicate results fail the step.

## From a verified wheel image to GitLab

This optional walkthrough covers an operator-managed registry and a
trusted release process. The local build verifies the image. Your
publisher supplies the registry reference and upload receipt.

1. On a trusted Linux amd64 worker, [verify the approved wheel](#verify-a-pre-built-release-wheel).
   Before upload, use `--receipt "$SMOKE_RECEIPT"` to retain local evidence
   or [export the tested image](#export-the-smoke-tested-image-to-a-separate-publisher)
   with `--export "$EXPORT_DIR"` for a separate publisher. Protect the
   evidence alongside the approved release inputs. Each build needs its
   own receipt.
2. Have the authorized publisher upload that exact image. Independently
   authenticate its receipt through your release process. Check the
   publisher, destination registry and repository, Linux amd64 platform,
   version, revision and link to that passing image. Obtain
   `APPROVED_PIN` from the receipt, for example
   `registry.example/team/depreach@sha256:<64 lowercase hex digits>`.
   A tag, a local inspection or a digest computed from a download cannot
   authorize the destination or authenticate the upload.
3. Obtain the [exact manifest bytes](#bind-a-single-image-manifest-to-the-smoke-test-offline)
   for that pin in a private, absolute `MANIFEST_FILE` outside both
   checkouts. Preserve the response body byte for byte. For a multi-platform
   release, require separate approval of the Linux amd64 **child manifest**
   and its repository pin. Stop if only an index or manifest list is approved.

| Value | What it identifies |
| --- | --- |
| `WHEEL_SHA256` | Exact approved Python wheel bytes |
| `kit_manifest_sha256` in the local receipt | Local offline kit's `portable/manifest.json` |
| `image_config_id` in the local receipt | Local image configuration, equal to the registry manifest's `config.digest` |
| Digest in `APPROVED_PIN` | Exact single-platform registry manifest bytes, including config and layer descriptors |

Use a clean image store on a trusted non-root Linux amd64 runner. Have the
host pull only `APPROVED_PIN` for that platform. Keep the same protected
daemon and client configuration throughout this check. In a clean DepReach
checkout at `RELEASE_SHA` with its test environment active, run the
[preview helper](../tests/containers/preview-gitlab-image.sh). Set
`APP_ROOT` to the separate application's absolute directory. Use absolute
paths outside both checkouts for the evidence and manifest. Keep registry
credentials out of the pin and application.

For a flat local smoke receipt, run the seven-argument command.

```bash
bash tests/containers/preview-gitlab-image.sh \
  "$APPROVED_PIN" "$RELEASE_VERSION" "$RELEASE_SHA" "$WHEEL_SHA256" \
  "$SMOKE_RECEIPT" "$MANIFEST_FILE" "$APP_ROOT"
```

For a [received export](#verify-a-received-transfer-offline), supply the
transfer directory and its independently approved receipt SHA-256.
Keep `MANIFEST_FILE` outside the transfer directory. The registry pin
still needs separate approval and the image must already be present.

```bash
bash tests/containers/preview-gitlab-image.sh \
  "$APPROVED_PIN" "$RELEASE_VERSION" "$RELEASE_SHA" "$WHEEL_SHA256" \
  --from-export "$EXPORT_DIR" "$RECEIPT_SHA256" "$MANIFEST_FILE" "$APP_ROOT"
```

This mode verifies the archive and takes the image ID and kit digest
from a single read of the authenticated receipt. It never loads the
archive, writes a temporary receipt or falls back to a flat receipt.
Both modes check the release label against the kit digest during smoke
and again on the final inspection.
A missing label or a different kit digest stops the preview even if the
wheel, version and commit match. This binds the kit to the inspected image.
It does not establish independent approval of the kit or the upload.

For an OCI image, append `--oci-config "$CONFIG_FILE"` to either command
to require the [raw config check](#check-raw-oci-config-bytes-offline).
Use a separate absolute path outside the application, release checkout
and export directory. Keep both evidence files private and unchanged.

```bash
bash tests/containers/preview-gitlab-image.sh \
  "$APPROVED_PIN" "$RELEASE_VERSION" "$RELEASE_SHA" "$WHEEL_SHA256" \
  "$SMOKE_RECEIPT" "$MANIFEST_FILE" "$APP_ROOT" --oci-config "$CONFIG_FILE"
```

```bash
bash tests/containers/preview-gitlab-image.sh \
  "$APPROVED_PIN" "$RELEASE_VERSION" "$RELEASE_SHA" "$WHEEL_SHA256" \
  --from-export "$EXPORT_DIR" "$RECEIPT_SHA256" "$MANIFEST_FILE" "$APP_ROOT" \
  --oci-config "$CONFIG_FILE"
```

The helper checks the config against the smoke ID and approved manifest
before running any container and again during the fresh inspection before
preview. A missing, repeated or invalid config argument stops the command.
The two original forms continue to work without a config file.

The helper runs the [post-pull smoke](#include-the-pre-upload-smoke-id-and-registry-manifest)
including the installed wheel check, then verifies a fresh inspection against
the manifest. It prints YAML only after `depreach init` succeeds and
`depreach-sca.image.name` matches the entire approved pin. It leaves the
application untouched and performs no login, pull, upload or deployment.
Stop on any failure. Continue with
[GitLab setup](GITLAB.md#use-the-published-image-reference) after review.

## Check a release build locally

This source-build example checks the version and revision labels. For a
release artifact, use the [offline wheel build](#build-offline-from-one-approved-release-wheel).

Use a fresh, trusted Linux amd64 checkout with test dependencies in a
separate environment. Obtain `RELEASE_VERSION` (canonical `X.Y.Z` without
the `v`) and `RELEASE_SHA` (the approved commit) independently from
[release checks](DELIVERY.md). Use a non-root runner. Run the following
as a Bash script from the scanner repository root.

```bash
set -eu
export LC_ALL=C
[[ "$RELEASE_VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
[[ "$RELEASE_SHA" =~ ^[0-9a-f]{40}$ && ! "$RELEASE_SHA" =~ ^0{40}$ ]]
head_sha="$(git rev-parse --verify HEAD)"
changes="$(git status --porcelain --untracked-files=all --ignored)"
[[ "$head_sha" == "$RELEASE_SHA" && -z "$changes" ]]
docker build --platform linux/amd64 --tag depreach-cli:review \
  --build-arg DEPREACH_VERSION="$RELEASE_VERSION" \
  --build-arg DEPREACH_REVISION="$RELEASE_SHA" .
image="$(docker image inspect --format '{{.Id}}' depreach-cli:review)"
test -n "$image"
DEPREACH_CLI_IMAGE="$image" DEPREACH_CLI_VERSION="$RELEASE_VERSION" \
  DEPREACH_CLI_REVISION="$RELEASE_SHA" \
  python -B -m pytest -p no:cacheprovider -q -rs tests/test_container.py::test_linux_cli_smoke
```

Check for a passing smoke test. The build rejects an explicitly empty,
abbreviated, uppercase or all-zero revision. The full value must contain
40 lowercase hexadecimal digits. Omit the argument for development.
The build also checks that the installed package version matches
`DEPREACH_VERSION`. Keep credentials out of build arguments and labels.
Only the installed virtual environment crosses into the runtime stage.
The checkout and `.git` stay outside the runtime image.

The smoke test checks the inspected `org.opencontainers.image.source`
against the project URL and `org.opencontainers.image.version` against
the installed package inside the isolated container. It checks the
format of any nonempty `org.opencontainers.image.revision`. Supplying
both expected values as above also requires an exact match to the
approved version and commit. Labels alone cannot authenticate a build.

The local ID `sha256:<64 hex digits>` identifies the image configuration
on this Docker host. For [GitLab setup](GITLAB.md#prepare-a-trusted-runner),
obtain the published manifest digest from the trusted release process
and use `registry.example/team/depreach@sha256:<64 hex digits>`. Never
substitute the local ID for the registry digest. This example does not
publish an image.

## Compare a future GitLab release with a local inspection

Use a trusted Linux amd64 release host and a clean image store. Obtain
the approved fully qualified `APPROVED_PIN` (registry and repository
followed by `@sha256:` and 64 lowercase hex digits), `RELEASE_VERSION`
and `RELEASE_SHA` independently from the release owner. Keep these
values separate from image metadata and application-controlled files.

After the trusted host pulls that exact pin, have it capture the complete
output of `docker image inspect "$APPROVED_PIN"` in a private file.
Use the same daemon and approve the snapshot's chain of custody before
relying on it. Inspection data can include environment settings. Keep
the file outside the repository and logs.

Set `INSPECT_JSON` to that file's path. Run this local comparison from
the trusted DepReach checkout with its Python dependencies installed.

```bash
set -eu
DEPREACH_IMAGE="$(python -B -m scripts.verify_release_image \
  --pin "$APPROVED_PIN" --version "$RELEASE_VERSION" \
  --revision "$RELEASE_SHA" < "$INSPECT_JSON")"
test "$DEPREACH_IMAGE" = "$APPROVED_PIN"
```

On success stdout contains only the matching pin, ready for the
[GitLab preview](GITLAB.md#use-the-published-image-reference). A rejected
comparison returns 4 with a fixed error on stderr and empty stdout.
Stop on failure and obtain fresh evidence. Never retry with a tag or
the local ID.

The [offline checker](../scripts/verify_release_image.py) accepts up to
1 MiB of UTF-8 JSON with one image in the inspection array. It requires
a distinct local configuration ID and exactly one `RepoDigests` entry
matching the approved pin. Include an explicit registry host with a
dot or port, or use `localhost`. Single-digit digest placeholders and
version `0.0.0` are rejected. The checker compares Linux amd64 and the
source, version and revision labels above. Any descriptor digest and
platform must agree with the approval and image record. A shared
image store can collect multiple digest aliases. Repeat the trusted pull
in a clean store if the result is ambiguous. Do not edit the evidence.

This comparison neither contacts Docker nor checks a registry. Supplied
JSON can be forged. A match cannot establish publication, authenticate
the publisher, prove a pull occurred or replace the runtime smoke test.

## Run the release smoke test after a trusted pull

Use the trusted non-root Linux amd64 host and the independently approved
values from the [inspection comparison](#compare-a-future-gitlab-release-with-a-local-inspection).
The exact pinned image must already be present in a clean local Docker
store. Keep the same trusted daemon and client configuration throughout
the check. Run from the trusted DepReach checkout.

```bash
set -eu
DEPREACH_CLI_RELEASE=1 DEPREACH_CLI_PIN="$APPROVED_PIN" \
  DEPREACH_CLI_VERSION="$RELEASE_VERSION" DEPREACH_CLI_REVISION="$RELEASE_SHA" \
  python -B -m pytest -p no:cacheprovider -q -rs tests/test_container.py::test_linux_cli_smoke
```

The test inspects the approved repository digest once and verifies that
record using the offline checker. It takes the full local `Id` directly
from the verified record. Every container runs by that ID with pulls and
networking disabled. The test compares the installed package version
with the approved version, runs the [local checks](#local-image-smoke-test)
and checks that the generated GitLab YAML contains the exact approved pin.
The test does not use a saved inspection file or resolve a tag.

Leave `DEPREACH_CLI_IMAGE` unset unless you have an expected local ID
from this same host. If set, it must match the verified ID. Setting
either `DEPREACH_CLI_RELEASE` or `DEPREACH_CLI_PIN`, even to an empty
value, requests the release check. Both are required along with the
version and revision. Missing inputs, unsupported hosts, unavailable
images and conflicting records fail the check. Require a passing test
before using the pin. This check does not publish or sign an image.

### Include the pre-upload smoke ID and registry manifest

For a single post-pull check, use this invocation in place of the one above.
Retain `SMOKE_ID` from the exact image that passed the
[local release smoke test](#build-offline-from-one-approved-release-wheel) **before upload**.
Obtain the [raw manifest file](#bind-a-single-image-manifest-to-the-smoke-test-offline)
independently for the approved pin. Keep the same trusted Linux amd64
environment and local image store for the entire post-pull test.

```bash
set -eu
DEPREACH_CLI_RELEASE=1 DEPREACH_CLI_PIN="$APPROVED_PIN" \
  DEPREACH_CLI_VERSION="$RELEASE_VERSION" DEPREACH_CLI_REVISION="$RELEASE_SHA" \
  DEPREACH_CLI_MANIFEST="$MANIFEST_FILE" DEPREACH_CLI_SMOKE_ID="$SMOKE_ID" \
  python -B -m pytest -p no:cacheprovider -q -rs tests/test_container.py::test_linux_cli_smoke
```

Setting either extra variable requests both, even if the value is empty.
Leave both unset for ordinary runs. The test validates the manifest before
inspecting the approved pin once. It rechecks the file after inspection and
requires the inspected `Id`, manifest `config.digest` and pre-upload ID to
agree before starting a container. Every run uses that same immutable ID.
No saved inspection or separate CLI invocation is needed.

Require a passing test result. Incomplete inputs and skips inside the
extended smoke test fail the check. A test skipped by the runner before
execution provides no evidence. The host must authenticate the earlier
smoke result and the manifest source.

## Bind a single image manifest to the smoke test offline

Run the [offline checker](../scripts/verify_release_image.py) with
`--manifest` and `--smoke-id` together to compare all three records.
Omit both for the inspection-only check. Neither mode publishes anything.

1. Supply the approved repository pin, release version, commit and private
   inspection file from the [inspection comparison](#compare-a-future-gitlab-release-with-a-local-inspection).
2. Set `SMOKE_ID` to the full local configuration ID used by the passing
   [pre-upload smoke test](#verify-a-pre-built-release-wheel). Retain the ID
   only after that test passes. Never infer it from the manifest.
3. Set `MANIFEST_FILE` to the absolute path of a private, regular local file
   containing the exact registry response body for that pin. Reformatting
   JSON or adding a newline changes the digest. Keep registry credentials
   and response headers out of the file. Use a trusted directory without
   links or redirects, a single file link and no `..` path components.

```bash
set -eu
DEPREACH_IMAGE="$(python -B -m scripts.verify_release_image \
  --pin "$APPROVED_PIN" --version "$RELEASE_VERSION" --revision "$RELEASE_SHA" \
  --manifest "$MANIFEST_FILE" --smoke-id "$SMOKE_ID" < "$INSPECT_JSON")"
test "$DEPREACH_IMAGE" = "$APPROVED_PIN"
```

The combined check requires the exact approved repository pin in the
inspection, a matching SHA-256 over the raw manifest bytes and the same
configuration ID in `config.digest`, the inspection's `Id` and `SMOKE_ID`.
It rechecks the file identity and digest after reading stdin. Success
prints only the approved pin. Missing or repeated arguments, unsafe files
and conflicting evidence return 4 with a fixed diagnostic and empty stdout.
Stop on failure. Dropping the optional pair would skip this check.

The manifest is limited to 1 MiB of UTF-8
JSON with unique keys, integer `schemaVersion` 2, explicit matching media
types, a config descriptor and at least one layer. Descriptors require
positive signed 64-bit sizes and lowercase SHA-256 digests. Repeated
single-digit placeholders are rejected.

| Manifest | Accepted layers |
| --- | --- |
| OCI image manifest v1 | OCI tar, gzip or zstd |
| Docker distribution manifest v2 | Docker gzip root filesystem layers |

The supported subset permits string annotations on OCI manifests and
descriptors. Indexes, manifest lists, artifact fields, external URLs,
embedded data and other extra fields are rejected.

The check compares identities only. Identical bytes can appear in multiple
repositories. The host must authenticate the repository and publisher,
verify the platform and release labels, and retain the actual smoke result.
This check cannot verify blob contents or sizes, prove a successful
push or pull, check signatures, or establish that a registry serves the pin.

### Check raw OCI config bytes offline

A trusted Python caller can also verify the config blob for one approved
Linux amd64 OCI child manifest. Supply the same externally approved repository
pin and pre-upload smoke ID as above. Keep the two unmodified response bodies
as bytes. Bound each to 1 MiB while collecting it. The helper performs no I/O.

```python
from scripts.verify_release_image import verified_oci_config

verified_pin = verified_oci_config(manifest_bytes, config_bytes, approved_pin, smoke_id)
```

The helper verifies the manifest as above, checks the byte count against
`config.size` and requires the SHA-256 of the config bytes to match both
`config.digest` and the independent smoke ID. The digest of `image.tar`
identifies only the local transfer. It cannot replace either approval.
Success returns the unchanged pin. A mismatch raises `ValueError`. Stop
on failure.

This helper accepts OCI image media types only. It requires unique UTF-8
JSON keys, integer-only numbers with at most 20 characters, `os=linux`,
`architecture=amd64` and a `rootfs` of type `layers` with one SHA-256
DiffID per descriptor. Only `created`, `author`, `config` and `history`
are optional top-level fields. Uncompressed tar descriptors must match
their DiffIDs. Compressed descriptors identify different bytes.

To check the config alongside a local inspection, supply `--oci-config`
once with both `--manifest` and `--smoke-id`. Set `CONFIG_FILE` to the
absolute path of a separate, private regular file containing the exact
config bytes. Apply the same path and link restrictions as for the manifest.
Use a trusted directory that other processes cannot modify.

```bash
set -eu
DEPREACH_IMAGE="$(python -B -m scripts.verify_release_image \
  --pin "$APPROVED_PIN" --version "$RELEASE_VERSION" --revision "$RELEASE_SHA" \
  --manifest "$MANIFEST_FILE" --smoke-id "$SMOKE_ID" --oci-config "$CONFIG_FILE" \
  < "$INSPECT_JSON")"
test "$DEPREACH_IMAGE" = "$APPROVED_PIN"
```

The CLI verifies both files before reading the inspection from stdin.
It checks both file identities, sizes and digests again after that single
inspection. Success prints only the approved pin. Missing companion flags,
aliases, repeated arguments or changed evidence fail with exit code 4 and
empty stdout. Stop on failure. Omitting `--oci-config` retains the existing
inspection and manifest modes.

The config check does not verify layer contents, signatures or release labels.
Keep the [post-pull smoke test](#include-the-pre-upload-smoke-id-and-registry-manifest)
and fresh inspection. The [GitLab preview helper](#from-a-verified-wheel-image-to-gitlab)
also accepts the optional config file.

## Scan a checkout

Set `project` to an absolute path. Keep both writable directories outside
the application. The example uses the runner UID and GID so the report
files belong to the runner. The image defaults to UID and GID 10001.

```bash
project=/absolute/path/to/application
state="$HOME/.local/state/depreach"
mkdir -p "$state/out" "$state/cache"
test "$(id -u)" -ne 0 || exit 1

run_depreach_scan() {
  docker run --rm --pull=never --read-only --cap-drop=ALL \
    --security-opt=no-new-privileges --pids-limit=128 \
    --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --mount "type=bind,src=$project,dst=/workspace,readonly" \
    --mount "type=bind,src=$state/out,dst=/out" \
    --mount "type=bind,src=$state/cache,dst=/cache" \
    "$@"
}

run_depreach_scan "$image"
```

The first default run downloads the VDB snapshot when needed. Its data and
index are stored in `$state/cache/vdb` and the provider cache is stored in
`$state/cache/vdb-cache`. Allow sufficient free disk space for the database
and its refresh. Use a separate trusted cache per trust boundary. A missing
or invalid database is a scan error. After a successful refresh, run
`run_depreach_scan --network=none "$image" ci /workspace --offline` to
reuse that database without a network connection.

Find the run ID in the printed report path. Files under `/out` in the
container appear under `$state/out` on the host. The default location
is `$state/out/.depreach-ci/<run-id>/summary.json`. Read `coverage`,
`errors`, `skipped` and the per-project findings together. Use the
[CI guide](CI.md) for supported formats, policy exit codes and update plans.

## Fully offline scan with local OSV data

Supply a trusted OSV JSON record, array or `vulns` envelope as a separate
read-only file. This mode works with an empty cache. It checks only the
supplied advisory snapshot. Choose a new output directory for each run.

```bash
snapshot=/absolute/path/to/advisories.json
run_depreach_scan --network=none \
  --mount "type=bind,src=$snapshot,dst=/advisories.json,readonly" \
  "$image" ci /workspace --offline --advisories /advisories.json \
  --fail-on high --output /out/run-001
```

The entrypoint runs the installed CLI with Python isolated mode. The scan
does not install the application's dependencies or run its scripts.
Keep this job read-only. Use a separate trusted job with a disposable copy
for applying and verifying proposals. Do not mount the Docker socket or
pass registry or GitHub credentials into the scanner.

## Local image smoke test

Use a non-root account on Ubuntu amd64 with the reviewed image already
available locally. Set `$image` to its full local ID (`sha256:` and 64
lowercase hex digits). From the trusted checkout with the development
dependencies installed, run the [container fixture](../tests/test_container.py).

```bash
test -n "$image" && DEPREACH_CLI_IMAGE="$image" python -B -m pytest -p no:cacheprovider -q -rs tests/test_container.py::test_linux_cli_smoke
```

The smoke test checks the packaged entrypoint against a read-only Python
checkout. It expects exit 1, one High finding and retained reports.
It then runs the image's `depreach init` for [GitLab SCA](GITLAB.md)
with `--application-calls`. The sample registry reference only serves
as generator input. Every container uses the local image ID with
`--pull=never` and `--network=none`.

The test adds `--offline --advisories /advisories.json` to the generated
scan command and runs the job script with the image's `/bin/sh`.
Disposable npm checkouts on `/out` allow GitLab's job-specific report
directory to be created while `/workspace` stays read-only. A dependent
`echo` runs only on success.

| Synthetic input | Exit | Expected outcome |
| --- | --- | --- |
| Critical version installed directly and under a wrapper | 1 | Both locations appear in the brief. The echo stays blocked. |
| Both installations updated | 0 | No findings. The echo runs. |
| Reuse of the successful job's output directory | 4 | The echo stays blocked and the previous reports remain byte-identical. |

The test checks the retained JSON, SARIF, HTML and Markdown files,
the brief's summary digest and the workflow revision. It uses no
credentials or publishing step. GitLab scheduling and artifact upload
require a separate runner check. Only the optional local mode skips
when the image ID is missing or the host is outside Linux. Check the
pytest result for a pass.
