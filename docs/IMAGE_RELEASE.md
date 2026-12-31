# Publish one verified Linux image

[Publish verified Linux image](../.github/workflows/publish-image.yml) is a
manual GHCR workflow for `linux/amd64`. It runs separately from
[Release](../.github/workflows/release.yml). A tag push, a Python release
or a passing local build cannot start it.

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
test to pass. The original Python release job only tested a local
image. This new build resolves its own dependencies and gets a new
receipt. The [export](CONTAINER.md#export-the-smoke-tested-image-to-a-separate-publisher)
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
python -B -m pytest -p no:cacheprovider -q -rs tests/test_publish_image.py
git diff --check
```

These tests use authored release archives, simulated public responses
and a Docker stub. Hosted environment protection, real registry
permissions, network provisioning and the published digest require
separate live evidence.
