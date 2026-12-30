# DepReach CLI container

This checkout builds a local Linux amd64 image. No registry login is needed
to run it. The default command is `depreach ci /workspace`. It discovers the
project inputs and writes a new report directory for each run.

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

## Check a release build locally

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
require a separate runner check. A missing image ID or a non-Linux host
skips the image test. Check the pytest result for a pass.
