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
source version defaults to `0.0.0.dev0` so the build works without Git
metadata. A release build can pass a verified numeric version through
`--build-arg DEPREACH_VERSION=1.2.3`. Python requirements use the ranges
in [pyproject.toml](../pyproject.toml), so separate builds can resolve
different dependency versions. Use the same image ID for repeat runs.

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

With the same image ID and the development test dependencies installed in
the trusted checkout, run the [container fixture](../tests/test_container.py).

```bash
DEPREACH_CLI_IMAGE="$image" python -m pytest tests/test_container.py::test_linux_cli_smoke -q
```

The test uses an authored package pin and a local advisory. A policy exit
code of 1, the expected finding and exported reports, and an unchanged
source tree are the success criteria. The container runs with networking
disabled. The smoke test is skipped when the explicit image ID is absent
or the host is outside Linux.
