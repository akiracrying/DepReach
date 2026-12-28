# Local npm CLI package

## Install from a GitHub Release

Use Node 22 or later with [a prepared venv](#run-with-an-existing-python-environment)
or [uv and Python 3.11](#run-with-uv). Install the npm tarball marked `private: true` from
[GitHub Release v0.3.5](https://github.com/akiracrying/DepReach/releases/tag/v0.3.5)
in a clean tooling directory outside the application. This release has no
install hooks. The project distributes this package through GitHub Releases.
There is no official npm registry release. Avoid
`npm install depreach` and bare `npx depreach`, which can resolve a registry package.

```bash
npm install --prefix . --ignore-scripts --no-audit --no-fund https://github.com/akiracrying/DepReach/releases/download/v0.3.5/depreach-0.3.5.tgz
```

Before running the launcher, authenticate the archive separately and obtain
[manifest.json](https://github.com/akiracrying/DepReach/releases/download/v0.3.5/manifest.json)
from the verified release. Save the manifest in the tooling directory.
It covers the Python artifacts only. Check the installed wheel against
the expected filename, size and SHA-256 after checking the release tag and
commit in the manifest. This example uses Python 3.11.

```bash
python3.11 -I - <<'PY'
import hashlib
import json
from pathlib import Path

manifest = json.loads(Path("manifest.json").read_bytes())
if (manifest["tag"] != "v0.3.5" or
        manifest["sha"] != "ac3418805724166463a55cc0d6ede94fb480ab30"):
    raise SystemExit("Unexpected release")
name = "depreach-0.3.5-py3-none-any.whl"
entries = [a for a in manifest["artifacts"] if a["name"] == name]
wheel = (Path("node_modules/depreach") / name).read_bytes()
if (len(entries) != 1 or entries[0]["size"] != len(wheel) or
        entries[0]["sha256"] != hashlib.sha256(wheel).hexdigest()):
    raise SystemExit("Wheel verification failed")
print("Verified", name)
PY
```

Stop on any error. The wheel check does not authenticate the Node launcher.
With the runtime prepared, smoke-test the local command in a POSIX shell.
The second command prints a workflow preview for the current directory
without writing any files. The release wheel supplies the pinned GitHub
Action revision. An unstamped source checkout requires an explicit
`--action-sha` with a reviewed full commit SHA.

```bash
UV_OFFLINE=1 ./node_modules/.bin/depreach --help
UV_OFFLINE=1 ./node_modules/.bin/depreach init . --sca
```

The [generated GitHub check](AUTOPILOT.md) installs its own parsers on
Ubuntu. Upgrading the CLI leaves existing workflow pins unchanged.
For a project-specific preview, replace `.` with the checkout path and
compare the result with your committed workflows.

## Preview a development build

To try a checked package from CI without building it, follow the
[preview installation guide](PREVIEW.md#npm).

Build a private npm archive from the same checked universal wheel used by
Python consumers. The archive has no lifecycle scripts. It includes a Node
launcher and the DepReach wheel. It has no public registry name.

Use Node 22 or later. Choose an installed Python environment or uv.

## Run with an existing Python environment

Set `DEPREACH_PYTHON` to the absolute path of a trusted CPython 3.10–3.12
virtual environment's interpreter, outside the application and any
`node_modules` tree. Install the exact wheel and its dependencies in that
environment in advance. An [offline bundle](OFFLINE.md) can provision it.

```bash
export DEPREACH_PYTHON=/opt/scanner/bin/python
./node_modules/.bin/depreach doctor . --advisories /data/osv.json
./node_modules/.bin/depreach ci . --offline --advisories /data/osv.json
```

The launcher verifies the bundled wheel SHA-256, runtime source files,
resources and installed metadata before dispatch. Editable installs
are unsupported. The Python process starts in isolation with site startup
hooks disabled. A missing interpreter or mismatched installation exits 4
without a fallback installation. Prepare the `node` extra for reviewed
JavaScript and TypeScript targets.

## Run with uv

Leave `DEPREACH_PYTHON` unset and provide Python 3.11 and
[uv](https://docs.astral.sh/uv/guides/tools/) on the runner.
The launcher verifies the bundled wheel's SHA-256, then calls `uv tool run`
in an isolated environment. On first use uv can fetch Python dependencies
from configured package indexes. The launcher disables Python downloads
and source builds. The target platform must have compatible wheels for all
dependencies. A cached offline run uses `--offline`. Cache preparation and
npm installation are separate operations.

When `ci` receives `--npm-reviewed-targets`, the launcher requests
the `node` extra from the same local wheel. Cache those additional
parser wheels before running a [reviewed target check](NPM.md#reviewed-targets)
offline. The standard inventory and built-in Node test workflow do not
need this extra.

## Troubleshoot startup offline

Run these checks in a trusted tooling directory outside the application.
For a local install, substitute `./node_modules/.bin/depreach` for `depreach`.
Even `--help` starts the Python runtime. In a POSIX shell, keep uv offline
while checking startup.

```bash
node --version
UV_OFFLINE=1 depreach --help
```

| Symptom | Next step |
| --- | --- |
| Missing `node` or Node older than 22 | Put Node 22 or 24 on the runner's trusted PATH before starting the CLI. |
| `Install uv and Python 3.11` (exit 4) | With `DEPREACH_PYTHON` unset, provide uv and Python 3.11 outside the working directory and `node_modules`. Use an absolute PATH entry for uv. |
| `Set DEPREACH_PYTHON` (exit 4) | Point it to an existing absolute venv interpreter path. To switch to uv, run `unset DEPREACH_PYTHON`. An empty value still selects the explicit interpreter. |
| `requires a trusted CPython 3.10-3.12 venv with this exact wheel` (exit 4) | Provision a fresh venv from the bundled wheel and its dependencies. Check the Action revision as well as the version. The launcher will not retry with uv. |
| uv reports missing Python or uncached wheels | Provision Python 3.11 and cache compatible dependency wheels, including the requested parser extras, before the offline job. uv cannot download Python or build from source here. The launcher forwards the tool's exit status. |
| `checksum mismatch` (exit 4) | Discard the altered bundle and verify a fresh release archive before retrying. Keep the original digest intact. |

## Build and install a local archive

Use a trusted checkout. The following commands assume a fresh output directory,
a POSIX shell and a single wheel in `dist/`.

```bash
python -m pip install build
python -m build
python -m scripts.npm_bundle --wheel dist/*.whl --output reports/npm-preview
(cd reports/npm-preview && npm pack --ignore-scripts)
mkdir reports/consumer
cd reports/consumer
npm install --ignore-scripts --no-audit --no-fund ../npm-preview/*.tgz
./node_modules/.bin/depreach ci /path/to/checkout --output run
```

The local archive can also be installed using pnpm. Run the package manager
from a trusted tooling directory and pass the project path to `ci`. Use the
installed executable directly to avoid package-manager fallback to registry
names. Keep the executable, Python and uv outside the untrusted checkout.

## What this checks

The builder validates universal wheel metadata and its RECORD before copying
the wheel. The launcher checks the digest again before executing uv. This
detects a changed wheel relative to its local manifest. Authenticate the
whole archive independently. The executable preserves the Python scanner
exit status and defaults to `ci` when invoked without arguments.

Before any future npm registry publication, confirm ownership of
the npm package name, choose a signing and provenance strategy, and verify
clean installs on every supported platform. No npm publishing workflow is
enabled.
