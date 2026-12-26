# Install DepReach on a disconnected runner

Prepare the bundle on a trusted machine matching the intended runner.
Use a trusted CPython 3.10–3.12 installation with `venv` and `ensurepip`.
Keep the builder, receipt and installation outside the application checkout.
The example uses a POSIX shell and a single verified development wheel in
`dist`. It assumes the same wheel is installed in the builder environment.

## Prepare once with index access

```bash
wheel="$(realpath dist/*.whl)"
python -I -m pip download --only-binary=:all: --dest wheels "$wheel[node,php,ruby,rust]"
python -I -m scripts.offline_bundle --all-parsers --wheelhouse wheels \
  --output portable > receipt.json
```

`pip download` is the only step here that needs package index access.
See the [pip download reference](https://pip.pypa.io/en/stable/cli/pip_download/).
Choose the same profile when downloading and bundling wheels.

| Profile | Wheel argument | Builder option | Manifest |
|---|---|---|---|
| Base scanner | `"$wheel"` | Omit both flags | 1, `node: false` |
| JavaScript and TypeScript parsers | `"$wheel[node]"` | `--node` | 1, `node: true` |
| All optional parsers | `"$wheel[node,php,ruby,rust]"` | `--all-parsers` | 2, ordered `extras` |

Use the matching installer from the same commit for the new manifest.
The complete kit adds PHP, Ruby and Rust parsing to the Node profile.
Run `depreach capabilities --calls` for [adapter prerequisites](CAPABILITIES.md).
The command describes support and limits. It does not check the installed
grammars. Source archives, reviewed targets, build exports and SDKs are
separate inputs. A working parser alone cannot establish a call path.

Always start with an empty wheel directory. The builder checks tags, versions,
active requirements including extras and the complete dependency graph.
It refuses source archives, duplicate versions, missing packages and
unexpected distributions. A bundle can contain up to 256 wheels, 64 MiB
each and 512 MiB in total.

Review the resolved versions and approve the source of every wheel.
A matching hash proves that an approved file arrived unchanged. It says
nothing about the behavior of code in that file. Keep `receipt.json` in a
separate trusted channel. Distribute the whole `portable` directory without
adding files or changing line endings. Only redistribute third-party wheels
under their respective licenses.

## Transfer one ZIP

For a single file, use `--archive` in place of `--output` on the builder.
The same approved wheel bytes and platform produce identical ZIP bytes.
An existing archive is never overwritten.

```bash
python -I -m scripts.offline_bundle --all-parsers --wheelhouse wheels \
  --archive depreach.zip > archive.json
```

Transfer `depreach.zip` to the runner. Obtain `archive_sha256` from the
trusted builder independently of the ZIP. Keep a trusted copy of
[offline_install.py](../scripts/offline_install.py) from the reviewed
checkout. It uses only Python's standard library. Run the following from
that checkout with the trusted digest in `DEPREACH_ARCHIVE_SHA256`.

```bash
python -I -S scripts/offline_install.py --archive /data/depreach.zip \
  --sha256 "$DEPREACH_ARCHIVE_SHA256" --venv "$HOME/depreach-env"
"$HOME/depreach-env/bin/depreach" demo --extended --ai-preview -o .depreach-ci/demo
```

For PowerShell, use the matching Python interpreter and a new destination.

```powershell
$target = Join-Path $HOME 'depreach-env'
python -I -S .\scripts\offline_install.py --archive C:\data\depreach.zip --sha256 $env:DEPREACH_ARCHIVE_SHA256 --venv $target
if ($LASTEXITCODE) { throw 'Offline install failed' }
& "$target\Scripts\depreach.exe" demo --extended --ai-preview -o .depreach-ci\demo
```

Replace `--venv` and its path with `--check` to verify the transfer and
interpreter without creating an environment. The installer hashes a
private snapshot before parsing the ZIP, accepts only the builder's
uncompressed layout, verifies the manifest and all wheels and never
executes the enclosed `install.py`. Allow temporary disk space for the
snapshot, staged files and installation. Repacking the archive changes
its digest and can change the layout.

## Verify and install without network access

Use the trusted receipt to check `install.py` **before executing it**.
This example assumes the trusted copy of `receipt.json` and the transferred
`portable` directory are both present in the working directory.

```bash
set -eu
python -I - <<'PY'
import hashlib, json
from pathlib import Path
receipt = json.loads(Path("receipt.json").read_text())
actual = hashlib.sha256(Path("portable/install.py").read_bytes()).hexdigest()
if actual != receipt["installer_sha256"]:
    raise SystemExit("Installer checksum mismatch")
PY
digest="$(python -I -c 'import json; print(json.load(open("receipt.json"))["manifest_sha256"])')"
python -I portable/install.py --sha256 "$digest" --check
python -I portable/install.py --sha256 "$digest" --venv "$PWD/scanner"
"$PWD/scanner/bin/depreach" doctor /work/app --advisories /data/osv.json
"$PWD/scanner/bin/depreach" ci /work/app --offline --advisories /data/osv.json
```

On Windows use PowerShell in a trusted working directory.

```powershell
$receipt = Get-Content -Raw -LiteralPath .\receipt.json | ConvertFrom-Json
$actual = (Get-FileHash .\portable\install.py -Algorithm SHA256).Hash
if ($actual -ne $receipt.installer_sha256) { throw 'Installer checksum mismatch' }
$target = Join-Path (Get-Location) 'scanner'
python -I .\portable\install.py --sha256 $receipt.manifest_sha256 --venv $target
if ($LASTEXITCODE) { throw 'Install failed' }
& "$target\Scripts\depreach.exe" --help
```

The installer matches the exact interpreter patch version, platform, native
ABI, CPU architecture and runtime. It checks the complete manifest and all
SHA-256 digests before creating the environment, then installs local files
with [pip hash checking](https://pip.pypa.io/en/stable/topics/secure-installs/)
and runs `pip check`. The target must be an absolute, new path with an
existing parent. A failed installation may leave the new directory in place
for diagnosis. Use a fresh path for a retry.

The bundle includes the scanner and its Python dependencies. Provision
advisory data, approved project dependencies, Docker checker images or
the optional uv cache separately. A [local npm package](NPM_CLI.md)
built from the same wheel can use this environment without uv.
