# Local npm CLI package

## Install from a GitHub Release

With Node 22 or later, use the versioned tarball attached to a verified
release. It contains the same Python wheel published to PyPI. Have uv
and Python 3.11 available, or set `DEPREACH_PYTHON` as described below.

```bash
npm install -g --ignore-scripts https://github.com/akiracrying/DepReach/releases/download/v0.3.5/depreach-0.3.5.tgz
depreach --help
depreach init . --sca
```

This installs directly from GitHub. The package has no install hooks.
Do not assume the same name on the public npm registry belongs to DepReach.

The [generated GitHub check](AUTOPILOT.md) installs its own parsers on
Ubuntu. Upgrading the CLI leaves existing workflow pins unchanged.
Compare the preview above with your committed workflows to update them.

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

This is a distribution experiment. Before publication, confirm ownership of
the npm package name, choose a signing and provenance strategy, and verify
clean installs on every supported platform. No npm publishing workflow is
enabled.
