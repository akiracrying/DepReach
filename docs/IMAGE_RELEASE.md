# Publish one verified Linux image

[Publish verified Linux image](../.github/workflows/publish-image.yml) is a
manual GHCR workflow for `linux/amd64`. It runs separately from
[Release](../.github/workflows/release.yml). A tag push, a Python release
or a passing local build cannot start it.

## Retain the exact Release build

Release exports the same Linux amd64 image that passed the checked wheel
smoke test. The build verifies the archive and receipt before sealing the
packages. A missing export or skipped smoke blocks the build. The separate
Actions artifact `release-linux-amd64-<attempt>` contains only `image.tar`
and `receipt.json` and requests two days of retention. It is absent from
`release-artifacts`, PyPI and GitHub Release assets.

**Wait for the entire Release workflow to succeed**, including registry
verification and GitHub Release creation. A build artifact can exist even
if later jobs fail. Authenticate the repository, workflow revision, run ID,
build attempt, tag and commit. Record the artifact ID and receipt SHA-256
from the trusted build (`image-artifact-id` and `image-receipt-sha256`).
The build summary also records the receipt hash alongside the wheel hash.
Check the wheel hash against the independently authenticated sealed manifest.
Never use a checksum taken only from the downloaded transfer.

Download that artifact by ID into a fresh private directory. Use the
trusted release checkout and independently recorded values before loading
or handing off either file. Set `EXPORT_DIR` to the absolute directory path.

```bash
python -I -S -B tests/containers/verify-image-export.py "$EXPORT_DIR" \
  "$RECEIPT_SHA256" "${RELEASE_TAG#v}" "$RELEASE_SHA" "$WHEEL_SHA256"
```

Withhold delivery on missing evidence, expiry, failure or mismatch. Preserve
the verified pair and authenticated run record separately if needed for
later registry delivery. The printed image ID and receipt hash are not
registry pins. This transfer grants no publication authority. The manual
GHCR workflow below continues to build and verify its own image.

## Read verified publication input offline

Use the [transfer API](../scripts/release_image_transfer.py) from a trusted
checkout or an authenticated wheel containing the packaged
[receipt verifier](../scripts/image_export_receiver.py) and
[OCI resolver](../scripts/oci_export.py). The wheel needs no test files.
The isolated checkout command above loads the same verifier by its fixed
checkout path. Keep the checkout intact when using that command.
Run installed code with a trusted interpreter in isolated mode (`python -I`).
Keep the transfer directory
private and immutable. Supply the authenticated values above independently
of its files, using the version without the leading `v`.

```python
from hashlib import sha256
from scripts.release_image_transfer import verify_transfer


def inspect_transfer(directory, receipt_sha256, version, revision, wheel_sha256):
    image = verify_transfer(directory, receipt_sha256, version, revision, wheel_sha256)
    for digest in image.layer_digests:
        actual = sha256()
        for block in image.iter_layer(digest):
            actual.update(block)
        if "sha256:" + actual.hexdigest() != digest:
            raise ValueError("Unexpected layer digest")
    return image
```

For supported Docker save exports the smoke ID in the historical
`image_config_id` receipt field identifies the OCI **index**. The API
returns that value as `index_digest`. It selects the sole Linux amd64
child, verifies the configuration user `10001:10001`, source, version,
revision and kit label, and validates compressed and uncompressed layers.
The optional linked attestation stays outside the publication input.

Use `manifest` and `config` as original bytes with `manifest_digest` and
`config_digest` respectively. Do not reserialize them. Read each compressed
layer by its manifest digest in blocks of at most 64 KiB. Each block is
checked before delivery. Consume every iterator to completion to include
the final file checks. Discard partial results on any failure.

The API performs no filesystem extraction, image execution, network access
or publication. A separate trusted publisher still needs authorization and
independent verification of the remote manifest before distributing a pin.

## Optional Docker Hub host API

A trusted release host can call [publish](../scripts/docker_hub_publish.py)
explicitly after authenticating the successful release and pins above.
No workflow invokes this API. The host supplies credentials and approval
explicitly when opting in to the HTTPS adapter below.

```python
from scripts.docker_hub_publish import publish

pin = publish(directory, receipt_sha256, version, revision, wheel_sha256,
              approve=approve, registry=registry, anonymous=anonymous)
```

The host supplies three independent capabilities:

- `approve(repository, version, revision, wheel_sha256, receipt_sha256, child_digest)`
  must return exactly `True` for a separately authenticated publication
  decision covering all six values. Never derive approval from the archive.
- Scope the writer exclusively to Docker Hub `akiracry/depreach`.
  `lookup(repository, tag)` returns a digest or `None` only on confirmed
  absence. Raise on errors. For missing tags, `upload(repository, digest, blocks)`
  must consume each iterator through exhaustion, confirm storage by digest
  and return that digest. Abort partial streams on error.
  `create(repository, tag, manifest)` must store the original OCI child
  bytes as `application/vnd.oci.image.manifest.v1+json` and return the stored
  digest. Require immutable tags or equivalent atomic create-only enforcement.
  Refuse publication if unavailable. A lookup followed by unconditional
  replacement is unsafe. Identical tags skip writes. Conflicts fail closed.
- Use an independent public reader without writer credentials or cached
  responses. `anonymous(repository, reference)` returns the registry digest
  and bounded raw OCI manifest bytes for each anonymous pull by digest and
  by version tag. Raise on any failure. Keep requests on trusted endpoints
  with timeouts and never forward authorization across redirects.

Only `vX.Y.Z` is eligible. No `latest` promotion occurs. Both public reads
must match the verified child exactly before the host receives
`docker.io/akiracry/depreach@sha256:<digest>`. Failure can leave blobs or
a tag behind. Reconcile or retry the same verified release without deleting
anything. The offline double proves the contract only. Live permissions,
immutability and anonymous access still need independent verification.

### Inspect a freshly authenticated policy snapshot offline

The [policy helper](../scripts/docker_hub_policy.py) classifies a narrow
projection of repository GET metadata for the public `akiracry/depreach`
repository. The operator must independently authenticate the source,
freshness and completeness of the settings. Preserve the entire rule list,
reject duplicate keys before projecting and withhold the snapshot if any
other settings could change its meaning. PATCH inputs cannot establish
the current policy.

This synthetic example shows the complete accepted JSON shape.

```python
import json
from scripts.docker_hub_policy import recognize_rule

snapshot = json.dumps({
    "namespace": "akiracry",
    "name": "depreach",
    "is_private": False,
    "immutable_tags_settings": {
        "enabled": True,
        "rules": [r"^v?0\.3\.27$", r"^v?0\.3\.28$"],
    },
}).encode("utf-8")
assert recognize_rule("akiracry/depreach", "v0.3.27", snapshot) == "exact"
assert recognize_rule("akiracry/depreach", "0.3.28", snapshot) == "exact"
assert recognize_rule("akiracry/depreach", "v0.3.29", snapshot) is None
```

Supply at most 4096 bytes of UTF-8 JSON. The helper compares literal
templates without evaluating regular expressions. It recognizes 1–32
nonoverlapping exact rules. A literal `^v1\.2\.3$` covers only `v1.2.3`.
The `^v?` form also covers the corresponding bare version. Only canonical
three-part release versions up to 63 characters qualify, excluding `0.0.0`.
The sole accepted family rule must appear alone and covers prefixed
release tags only. It returns `family` for a match.

```text
^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$
```

Any ambiguity, unknown rule, disabled setting, private repository or
unmatched tag (including `latest`) returns `None`. A match describes only
the supplied snapshot. It cannot authorize publication or prove continued
atomic enforcement. Never use it as the writer's `immutable` callback.

### Opt in to the fixed Docker Hub transport

The [HTTPS adapter](../scripts/docker_hub_transport.py) supplies the writer
and public reader for the API above. Use it only from a separately authorized
trusted host after the successful release and transfer checks.

```python
from scripts.docker_hub_transport import publish

pin = publish(directory, receipt_sha256, version, revision, wheel_sha256,
              approve=approve, immutable=immutable,
              repository_bearer=repository_bearer,
              anonymous_bearer=anonymous_bearer)
```

The host supplies short-lived bearer values in memory. Scope the writer to
pull and push for `akiracry/depreach` only. Obtain a distinct pull-only
bearer from an anonymous session with no account credentials. The host
must establish scope, independence and expiry. The adapter does not obtain
or refresh credentials. Protect audit hooks and disable request logging.

Provide a trusted `immutable(repository, tag)` capability. It must attest
that Docker Hub already enforces atomic immutability for this exact
repository and version tag through completion of the write. It must
return exactly `True` on the connected manifest PUT boundary. A tag lookup,
local lock or release approval cannot establish this guarantee. Withhold
the capability if enforcement is uncertain. No setting changes occur.

Requests use verified HTTPS on `registry-1.docker.io` under
`/v2/akiracry/depreach/`. Only an explicit `MANIFEST_UNKNOWN` permits blob
uploads. The adapter starts each upload and streams its verified bytes in
a chunked PUT to a same-origin upload location. It rejects redirects,
unexpected locations and conflicting responses. There is no retry or
mutable alias update. Allow for a 30-second socket timeout and enforce an
independent total deadline. Reconcile interrupted attempts before proceeding.
Blobs can remain if enforcement is revoked before manifest creation.

Offline HTTP doubles exercise the wire format and both public reads.
Live registry support for these request and response forms, tag enforcement
and public visibility require independent confirmation.

## Before dispatch

1. Confirm the GitHub Release and PyPI publication from the successful
   [release run](DELIVERY.md). Record the stable lightweight tag
   `vX.Y.Z`, its full lowercase commit SHA and the SHA-256 of the exact
   sealed `manifest.json` from that run's `release-artifacts`. Authenticate
   this record independently of the files served by the release page.
2. The repository owner must protect the `ghcr` environment with required
   reviewers, prevent self-review and restrict deployments to `main`.
   Confirm the repository has GHCR package write access and check the
   intended package visibility and GitLab pull access. The workflow
   cannot enforce those external settings. An environment name alone
   provides no review guarantee.
3. After approval, the owner sets the repository variable
   `DEPREACH_GHCR_MANIFEST_SHA256` to the 64 lowercase hex digits from
   step 1. Leave it unset to disable verification. A change to this
   variable does not revoke a queued run. Cancel superseded runs and
   reject their deployment requests.
4. Dispatch on current `main` in `akiracrying/DepReach` with
   `release_tag` and `release_sha` from the same record. The release
   commit must be in the history of this main revision. It can predate
   this workflow if it already supports the wheel image export.

## Review the transfer

The read-only job checks the published GitHub Release, tag and main
refs, the approved manifest and both Python distributions. The wheel
and source archive must match the two active PyPI records. The job
checks committed notes, package metadata, runtime files and embedded
Action revision against the release checkout. It never rebuilds either
Python distribution.

The [wheel image helper](CONTAINER.md#verify-a-pre-built-release-wheel)
provisions dependencies, builds once and requires the Linux CLI smoke
test to pass. This manual build resolves its own dependencies and gets a
new receipt. The [export](CONTAINER.md#export-the-smoke-tested-image-to-a-separate-publisher)
contains `image.tar` and `receipt.json`. Its requested retention is two
days. Review the run, release SHA, wheel checksum, receipt checksum and
smoke evidence before approving the `ghcr` job. Archive the authenticated
pair separately if needed for later GitLab previews.

Only the publisher requests `packages: write`. On a fresh runner it
downloads this run's artifact by ID and checks the receipt against
the separate job outputs before loading the archive. It requires the
tested configuration ID and platform, then repeats the public release
and ref checks. Moved refs, unavailable services, a skipped smoke or an
expired transfer block publication. Start a new reviewed run if needed.

## Record the GitLab pin

The publisher tags the tested ID as
`ghcr.io/akiracrying/depreach:vX.Y.Z-<run-id>-<attempt>`. It uses
the job token and pushes only Linux amd64. It takes the single manifest
digest from the push, verifies the exact remote manifest bytes and
configuration ID and pulls by digest to check that ID again.

Use the successful job summary's
`ghcr.io/akiracrying/depreach@sha256:<64 lowercase hex digits>` for
[GitLab preview](CONTAINER.md#from-a-verified-wheel-image-to-gitlab).
Keep the run URL, release record, export receipt and pin together.
The archive hash and local image ID identify different bytes. Neither
can replace the registry digest. A failure after upload can leave a
tag in GHCR. Withhold the pin and reconcile that run before retrying.
A successful push alone does not establish GitLab runner access.

## Offline checks

Run the following from the scanner checkout with the test environment active.

```bash
python -B -m pytest -p no:cacheprovider -q -rs tests/test_release_workflow.py tests/test_publish_image.py
python -B -m pytest -p no:cacheprovider -q -rs tests/test_release_image_transfer.py tests/test_oci_export.py tests/test_docker_hub_publish.py
python -B -m pytest -p no:cacheprovider -q -rs tests/test_docker_hub_transport.py tests/test_docker_hub_publish.py
git diff --check
```

These tests use authored release archives, simulated public responses
and a Docker stub. Hosted environment protection, real registry
permissions, network provisioning and the published digest require
separate live evidence.
