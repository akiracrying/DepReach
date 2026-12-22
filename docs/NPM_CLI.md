# Local npm CLI package

Build a private npm archive from the same checked universal wheel used by
Python consumers. The archive has no lifecycle scripts. It includes a Node
launcher and the DepReach wheel. It has no public registry name.

The prototype requires Node 22 or later, Python 3.11 and
[uv](https://docs.astral.sh/uv/guides/tools/) installed on the runner.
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
