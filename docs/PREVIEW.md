# Try a development build

The [Tests workflow](../.github/workflows/tests.yml) prepares two separate
downloads for a push to the default branch or a `codex/ci-` branch of
`akiracrying/DepReach`. The Linux kit contains the scanner and its Python
dependencies, including the JavaScript, TypeScript, PHP, Ruby and Rust
parsers. The smaller [wheel and npm
preview](#choose-a-build) suits other platforms. Both use the same DepReach
wheel. The workflow requests seven days of retention. A preview does not
create a tag, a GitHub Release or a package registry entry.

## Linux offline installation

The workflow builds two kits from the same checked universal wheel. Each
uses binary dependencies resolved on its own architecture. The ARM64 build
also checks that the authenticated x86-64 archive fails before installation.

| Linux machine (`uname -m`) | Builder | Clean install | Actions artifact |
|---|---|---|---|
| `x86_64` | `distribution` | `linux_preview` | `depreach-offline-linux-x86_64-COMMIT-ATTEMPT` |
| `aarch64` (ARM64) | `arm_distribution` | `linux_arm_preview` | `depreach-offline-linux-aarch64-COMMIT-ATTEMPT` |

These are previews for matching glibc environments. Neither kit targets
Alpine Linux or macOS. Check the [GitHub runner specifications](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
when choosing an Ubuntu runner.

1. Choose a successful [Tests run](https://github.com/akiracrying/DepReach/actions/workflows/tests.yml)
   for a trusted commit. Confirm that the builder and clean installation
   for your architecture both passed. The second job downloads the exact upload by ID, checks that
   a changed ZIP fails before creating a virtual environment and installs
   the original archive on a fresh Ubuntu runner.
2. Read **Verified Linux offline kit** for your architecture in the run summary. Record the full
   commit, artifact ID, SHA-256 of `portable.zip`, exact CPython patch
   version, ABI, platform and glibc version. Use a matching Linux
   machine with `venv` and `ensurepip`. The installer checks all these
   platform fields, including the exact glibc version.
3. Download the matching artifact from the table with that ID.
   Extract the outer Actions download into an empty private folder. Keep
   the inner `portable.zip` intact. Its digest comes from the trusted run
   summary. The digest of the outer download is different.

Use the reviewed, clean checkout of DepReach at that commit for the
installer. Set `COMMIT`, `DEPREACH_ARCHIVE_SHA256` and `ARCHIVE` to the
recorded commit, inner ZIP digest and absolute path of `portable.zip`.
Start with unused destinations outside the application checkout.

```bash
set -eu
test "$(git rev-parse HEAD)" = "$COMMIT"
target="$HOME/depreach-offline"
python3.11 -I -S scripts/offline_install.py --archive "$ARCHIVE" \
  --sha256 "$DEPREACH_ARCHIVE_SHA256" --check
python3.11 -I -S scripts/offline_install.py --archive "$ARCHIVE" \
  --sha256 "$DEPREACH_ARCHIVE_SHA256" --venv "$target"
"$target/bin/python" -I -m pip --disable-pip-version-check check
"$target/bin/depreach" demo --extended --ai-preview -o "$HOME/depreach-demo"
```

Open `$HOME/depreach-demo/index.html`. The demo uses local fixtures and
previews model inputs without contacting a provider. For application scans
provision a trusted [advisory source](CI.md#data-providers) separately.
The kit excludes application dependencies and Docker checker images.
If the runtime differs, prepare a [matching bundle](OFFLINE.md) on a
trusted machine. Repacking or modifying the ZIP invalidates the digest.

## Choose a build

Open a successful [Tests run](https://github.com/akiracrying/DepReach/actions/workflows/tests.yml)
for a commit you trust. Confirm that `distribution` and `windows_preview`
both passed. In the distribution job summary copy the full commit SHA and
the **SHA256SUMS digest**. Download the matching
`depreach-preview-COMMIT-ATTEMPT` artifact while it is retained.
Extract it into an empty private folder
outside the application checkout.

The folder holds exactly a universal wheel, a `.tgz` file and `SHA256SUMS`.
The builder checks the wheel's embedded revision and compares the npm
archive with the expected private package manifest, launcher and exact
wheel bytes. The Linux job also installs these archives. A Windows job
downloads them by artifact ID, checks both hashes, installs them and
compares the Python and npm scan results on a synthetic input.

## Check before installation

Run the verifier from a separate trusted checkout of DepReach. Supply
the digest from the job summary independently of the files you downloaded.
Keep the verified directory private and unchanged until installation
finishes. Hashes alone cannot authenticate a build or its publisher.

```bash
export KIT=/absolute/path/to/preview
export COMMIT=REVIEWED_FULL_COMMIT_SHA
export CHECKSUM=SHA256SUMS_DIGEST_FROM_THE_JOB
python3 -I -S scripts/check_preview.py "$KIT" --commit "$COMMIT" --sha256 "$CHECKSUM"
```

The checker needs only Python's standard library. It checks the external
digest, both file hashes, names, exact directory contents and the Action
revision in the wheel. Stop on any nonzero exit. The JSON result names
both packages. The preview excludes third-party dependencies. To prepare
a disconnected installation, see the [offline bundle guide](OFFLINE.md).

## Python

On Linux, use a separate Python 3.11 environment and a trusted package
index for dependencies. The optional `node` extra provides JS parsers.

```bash
python3.11 -m venv "$HOME/.venvs/depreach-preview"
export DEPREACH_PYTHON="$HOME/.venvs/depreach-preview/bin/python"
"$DEPREACH_PYTHON" -I -m pip install --only-binary=:all: "$KIT"/depreach-*.whl
"$DEPREACH_PYTHON" -I -m pip check
"$DEPREACH_PYTHON" -I -m depreach demo --extended --output ./preview-demo
```

On Windows, run from a trusted checkout in PowerShell with Python 3.11.
Set `$env:KIT`, `$env:COMMIT` and `$env:CHECKSUM` as above.

```powershell
$kit = python -I -S scripts/check_preview.py $env:KIT --commit $env:COMMIT --sha256 $env:CHECKSUM
if ($LASTEXITCODE) { throw 'Preview verification failed' }
$files = $kit | ConvertFrom-Json
python -I -m venv "$HOME\depreach-preview"
if ($LASTEXITCODE) { throw 'Environment creation failed' }
$env:DEPREACH_PYTHON = "$HOME\depreach-preview\Scripts\python.exe"
& $env:DEPREACH_PYTHON -I -m pip install --only-binary=:all: (Join-Path $env:KIT $files.wheel)
if ($LASTEXITCODE) { throw 'Installation failed' }
& $env:DEPREACH_PYTHON -I -m pip check
if ($LASTEXITCODE) { throw 'Dependency check failed' }
& $env:DEPREACH_PYTHON -I -m depreach demo --extended --output .\preview-demo
```

## npm

With Node 22 or later, use a fresh tools directory outside the application
and keep `DEPREACH_PYTHON` set to the absolute interpreter path above. This
avoids an extra resolver and keeps the launcher's version check enabled.
The [npm CLI guide](NPM_CLI.md) also covers the uv option.

```bash
mkdir depreach-tools && cd depreach-tools
npm install --offline --ignore-scripts --no-audit --no-fund "$KIT"/*.tgz
./node_modules/.bin/depreach init /path/to/app --daily --new-only
```

The equivalent commands for PowerShell are

```powershell
New-Item -ItemType Directory -Path depreach-tools | Out-Null
Set-Location depreach-tools
npm.cmd install --offline --ignore-scripts --no-audit --no-fund (Join-Path $env:KIT $files.npm)
if ($LASTEXITCODE) { throw 'npm installation failed' }
& .\node_modules\.bin\depreach.cmd init C:\path\to\app --daily --new-only
```

`init` previews the [pipeline](CI.md#generate-a-pipeline) with the exact
Action revision stored in this build. Add `--write` only when you are ready
to create the workflow files.
